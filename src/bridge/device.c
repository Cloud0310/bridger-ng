// clang-format off
#include <netinet/in.h> /* musl must define IPv6 types before Linux UAPI headers. */
// clang-format on
#include "bridger.h"
#include <linux/if.h>
#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

enum { VID_LIMIT = VID_MASK }; /* The all-ones VID is reserved. */

static struct device *devices;
static size_t count, capacity;
static uint32_t generation;
static bool syncing;

struct device *device_list(size_t *length) {
  *length = count;
  return devices;
}

struct device *device_get(uint32_t ifindex) {
  if (!ifindex)
    return NULL;
  for (size_t i = 0; i < count; i++)
    if (devices[i].id.ifindex == ifindex)
      return &devices[i];
  return NULL;
}

struct device *device_resolve(struct dev_ref ref) {
  struct device *d = device_get(ref.ifindex);

  return d && same_dev(d->id, ref) ? d : NULL;
}

struct device *device_bridge(const struct device *dev) {
  if (!dev || dev->bridge)
    return (struct device *)dev;
  struct device *br = device_get(dev->master_ifindex);

  return br && br->bridge ? br : NULL;
}

bool device_same_switch(const struct device *a, const struct device *b) {
  return a->phys_switch_id_len &&
         a->phys_switch_id_len == b->phys_switch_id_len &&
         !memcmp(a->phys_switch_id, b->phys_switch_id, a->phys_switch_id_len);
}

/* Sorted, disjoint runs. PVID is a property of the port, not a run
 * boundary. The first run ending at or after vid may start after a gap. */
enum { MEMBER = 1, UNTAG = 2, BLOCKED = 4 };

static size_t vlan_pos(const struct vlan *v, size_t n, uint16_t vid) {
  size_t lo = 0;

  while (lo < n) {
    size_t mid = lo + (n - lo) / 2;
    if (v[mid].last < vid)
      lo = mid + 1;
    else
      n = mid;
  }
  return lo;
}

static const struct vlan *device_vlan(const struct device *dev, uint16_t vid) {
  size_t i = vlan_pos(dev->vlans, dev->n_vlans, vid);
  if (i == dev->n_vlans || dev->vlans[i].first > vid ||
      (dev->vlans[i].flags & BLOCKED))
    return NULL;
  return &dev->vlans[i];
}

static uint32_t vlan_demux_lower(const struct device *upper) {
  return upper->vlan && upper->vlan_proto == ETH_P_8021Q ? upper->lower_ifindex
                                                         : 0;
}

static bool device_vlan_upper(const struct device *dev, uint16_t vid) {
  /* vlan_do_receive() consumes matching frames even if the upper is down. */
  for (size_t i = 0; i < count; i++) {
    const struct device *upper = &devices[i];

    if (vlan_demux_lower(upper) == dev->id.ifindex && upper->vlan_id == vid)
      return true;
  }
  return false;
}

int device_vid(const struct device *dev, const struct bridger_flow_key *key) {
  struct device *br = device_bridge(dev);

  /* MST can change per-VLAN forwarding without a VLANDB member event.
   * We cannot safely cache a decision on such a bridge. */
  if (!br || br->mst || !bridge_vlan_supported(br) || dev->vlan_tunnel)
    return -1;
  /* After TC, VLAN uppers get first claim. */
  if (key->path == PATH_PORT && key->tag && device_vlan_upper(dev, key->vid))
    return -1;
  if (!br->vlan_enabled)
    return 0;

  /* Priority-tagged VID 0 selects the PVID just like untagged input. */
  uint16_t vid = key->vid ? key->vid : dev->pvid;
  return device_vlan(dev, vid) ? vid : -1;
}

int device_output(const struct device *dev, uint16_t vid,
                  const struct bridger_flow_key *key,
                  struct bridger_offload_flow *action) {
  struct device *br = device_bridge(dev);

  if (!br || !bridge_vlan_supported(br) || dev->vlan_tunnel)
    return -1;
  if (!br->vlan_enabled) {
    action->tag = key->tag;
    action->vid = key->vid;
    return 0;
  }

  const struct vlan *v = device_vlan(dev, vid);
  if (!v)
    return -1;
  action->tag = v->flags & UNTAG ? TAG_NONE : TAG_Q;
  action->vid = action->tag ? vid : 0;
  return 0;
}

static uint32_t next_generation(void) {
  if (!++generation)
    generation++;
  return generation;
}

static struct device *discover(uint32_t ifindex) {
  if (count == capacity) {
    size_t n = capacity ? capacity * 2 : 16;
    struct device *p = reallocarray(devices, n, sizeof(*p));

    if (!p)
      return NULL;
    devices = p;
    capacity = n;
  }

  struct device *d = &devices[count++];
  *d = (struct device){.id = {ifindex, next_generation()}};
  return d;
}

static void reset_port(struct device *d) {
  d->master_ifindex = 0;
  d->hairpin_mode = d->isolated = d->locked = false;
  d->vlan_tunnel = false;
  d->port_forwarding = d->bridge;
  free(d->vlans);
  d->vlans = NULL;
  d->n_vlans = d->pvid = 0;
}

static void invalidate_lower(uint32_t ifindex) {
  struct device *lower = device_get(ifindex);

  /* A bridge's own TX hook is not an ingress VLAN demux point. */
  if (lower && !lower->bridge)
    flow_invalidate(lower->id);
}

enum change { NEW_DEVICE, LINK_CHANGED, CHECK_CONFIG };

/* A bridge rename affects member blacklists. MST and the VLAN protocol
 * can change hook eligibility without changing a single port attribute. */
static bool update_device(struct device *d, enum change change) {
  struct device *br = device_bridge(d);
  bool blocked = config_blocked(d->ifname, br ? br->ifname : NULL);
  bool changed = blocked != d->blacklisted;
  d->blacklisted = blocked;
  if (change == LINK_CHANGED || (change == CHECK_CONFIG && changed))
    flow_invalidate(d->id);
  hooks_update(d, !blocked && br && !br->mst && bridge_vlan_supported(br) &&
                      (!d->bridge || bridge_local_tx));
  return changed;
}

static void remove_device(struct device *d) {
  uint32_t index = d->id.ifindex;

  /* During snapshot reconciliation topology_begin() already flushed flows. */
  if (!stopping && !syncing) {
    invalidate_lower(vlan_demux_lower(d));
    flow_invalidate(d->id);
  }
  free(d->vlans);
  *d = devices[--count];
  if (stopping)
    return;

  for (size_t i = 0; i < count; i++) {
    struct device *child = &devices[i];
    if (child->lower_ifindex == index)
      child->lower_ifindex = 0;
    if (child->master_ifindex != index)
      continue;
    reset_port(child);
    if (!syncing)
      update_device(child, LINK_CHANGED);
  }
}

static bool affects_offload(const struct device *d) {
  if (d->bridge || d->master_ifindex)
    return true;
  for (size_t i = 0; i < count; i++)
    if (devices[i].dsa && devices[i].lower_ifindex == d->id.ifindex)
      return true;
  return false;
}

static void apply_link(struct device *changed, enum change change,
                       bool was_bridge, uint32_t old_master) {
  update_device(changed, change);
  if (changed->bridge || was_bridge) {
    for (size_t i = 0; i < count; i++)
      if (devices[i].master_ifindex == changed->id.ifindex)
        update_device(&devices[i], CHECK_CONFIG);
  }
  if (was_bridge || old_master || affects_offload(changed))
    flow_recheck_offload();
}

void topology_begin(void) {
  syncing = true;
  flow_flush();
  for (size_t i = 0; i < count; i++)
    devices[i].seen = false;
}

void topology_ready(void) {
  for (size_t i = count; i-- > 0;)
    if (!devices[i].seen)
      remove_device(&devices[i]);
  /* Even an identical ifindex/name/MAC can hide a missed delete and
   * create. Recheck hooks against the current device. */
  for (size_t i = 0; i < count; i++) {
    struct device *d = &devices[i];
    bool was_attached = d->hooks.attached;
    d->id.generation = next_generation();
    d->hooks = (struct hook_state){};
    update_device(d, NEW_DEVICE);
    if (was_attached && !d->hooks.attached) {
      d->hooks.attached = true;
      hooks_update(d, false);
    }
  }
  syncing = false;
}

void topology_config_changed(void) {
  /* topology_ready() applies the latest config to the complete snapshot. */
  if (syncing)
    return;

  bool changed = false;
  for (size_t i = 0; i < count; i++)
    if (update_device(&devices[i], CHECK_CONFIG))
      changed = true;
  /* A DSA conduit can be blacklisted independently of its user ports. */
  if (changed)
    flow_recheck_offload();
}

void topology_stop(void) {
  while (count)
    remove_device(&devices[count - 1]);
  free(devices);
  devices = NULL;
  capacity = 0;
}

/* VLANDB may span multiple messages. Read the device's runs until the
 * first edit. Only the batch's own buffer may be written or freed. */
struct vlan_batch {
  const struct vlan *runs;
  struct vlan *buf;
  size_t n, capacity;
  uint16_t pvid;
};

static int splice_runs(struct vlan_batch *b, size_t lo, size_t hi,
                       const struct vlan *part, size_t n) {
  const struct vlan *v = b->runs;
  size_t count = b->n - (hi - lo) + n;
  if (count > b->capacity) {
    size_t cap = b->capacity * 2;
    if (count > cap)
      cap = count;
    if (cap >= VID_LIMIT)
      cap = VID_LIMIT - 1;
    struct vlan *p = reallocarray(NULL, cap, sizeof(*p));
    if (!p)
      return -ENOMEM;
    if (lo)
      memcpy(p, v, lo * sizeof(*p));
    if (hi < b->n)
      memcpy(p + lo + n, v + hi, (b->n - hi) * sizeof(*p));
    free(b->buf);
    b->runs = b->buf = p;
    b->capacity = cap;
  } else if (hi < b->n && lo + n != hi) {
    memmove(b->buf + lo + n, v + hi, (b->n - hi) * sizeof(*v));
  }
  if (n)
    memcpy(b->buf + lo, part, n * sizeof(*part));
  b->n = count;
  return 0;
}

static int set_range(struct vlan_batch *b, uint16_t first, uint16_t last,
                     uint16_t flags, uint8_t bits) {
  if (!first || last < first || last >= VID_LIMIT)
    return -EBADMSG;
  if (flags & BRIDGE_VLAN_INFO_PVID) {
    if (last != first)
      return -EBADMSG;
    b->pvid = first;
  } else if (first <= b->pvid && b->pvid <= last) {
    b->pvid = 0;
  }
  if (flags & BRIDGE_VLAN_INFO_UNTAGGED)
    bits |= UNTAG;

  const struct vlan *v = b->runs;
  size_t lo = vlan_pos(v, b->n, first), hi = lo;
  while (hi < b->n && v[hi].first <= last)
    hi++;
  if (!bits && lo == hi)
    return 0;
  if (bits && lo < hi && v[lo].first <= first && v[lo].last >= last &&
      v[lo].flags == bits)
    return 0;

  /* Include equal neighbours in the splice. Only the two boundary
   * fragments can survive an overwrite or deletion. */
  if (lo && v[lo - 1].last + 1 == first && v[lo - 1].flags == bits)
    lo--;
  if (hi < b->n && v[hi].first == last + 1 && v[hi].flags == bits)
    hi++;
  struct vlan part[3];
  size_t n = 0;
  if (lo < hi && v[lo].first < first) {
    if (v[lo].flags == bits)
      first = v[lo].first;
    else
      part[n++] = (struct vlan){v[lo].first, first - 1, v[lo].flags};
  }
  if (lo < hi && v[hi - 1].last > last && v[hi - 1].flags == bits)
    last = v[hi - 1].last;
  if (bits)
    part[n++] = (struct vlan){first, last, bits};
  if (lo < hi && v[hi - 1].last > last)
    part[n++] = (struct vlan){last + 1, v[hi - 1].last, v[hi - 1].flags};

  return splice_runs(b, lo, hi, part, n);
}

static int decode_vlans(struct vlan_batch *batch, struct nlmsghdr *msg) {
  static const struct nla_policy policy[BRIDGE_VLANDB_ENTRY_MAX + 1] = {
      [BRIDGE_VLANDB_ENTRY_INFO] = {.minlen = sizeof(struct bridge_vlan_info)},
      [BRIDGE_VLANDB_ENTRY_RANGE] = {.type = NLA_U16},
      [BRIDGE_VLANDB_ENTRY_STATE] = {.type = NLA_U8},
  };
  struct nlattr *attr;
  int rem;

  nlmsg_for_each_attr(attr, msg, sizeof(struct br_vlan_msg), rem) {
    struct nlattr *a[BRIDGE_VLANDB_ENTRY_MAX + 1];
    if (nla_type(attr) != BRIDGE_VLANDB_ENTRY)
      continue;
    if (nla_parse_nested(a, BRIDGE_VLANDB_ENTRY_MAX, attr, policy) ||
        !a[BRIDGE_VLANDB_ENTRY_INFO])
      return -EBADMSG;
    const struct bridge_vlan_info *v = nla_data(a[BRIDGE_VLANDB_ENTRY_INFO]);
    struct nlattr *end = a[BRIDGE_VLANDB_ENTRY_RANGE];
    uint16_t flags = 0;
    uint8_t bits = 0;

    if (msg->nlmsg_type == RTM_NEWVLAN) {
      struct nlattr *state = a[BRIDGE_VLANDB_ENTRY_STATE];
      flags = v->flags;
      bits = MEMBER;
      if (state && nla_get_u8(state) != BR_STATE_FORWARDING)
        bits |= BLOCKED;
    }
    int err =
        set_range(batch, v->vid, end ? nla_get_u16(end) : v->vid, flags, bits);
    if (err)
      return err;
  }
  return rem ? -EBADMSG : 0;
}

static int vlan_events(struct device *d, struct nlmsghdr *msg) {
  struct vlan_batch b = {.runs = d->vlans, .n = d->n_vlans, .pvid = d->pvid};
  int ret = decode_vlans(&b, msg);

  if (!ret) {
    if (d->pvid != b.pvid) {
      d->pvid = b.pvid;
      ret = 1;
    }
    if (b.n != d->n_vlans ||
        (b.buf && b.n && memcmp(b.buf, d->vlans, b.n * sizeof(*b.buf)))) {
      free(d->vlans);
      d->vlans = b.n ? b.buf : NULL;
      d->n_vlans = b.n;
      if (b.n)
        b.buf = NULL; /* transferred */
      ret = 1;
    }
  }
  free(b.buf);
  return ret;
}

static int read_port(struct device *d, struct nlattr *data) {
  static const struct nla_policy policy[IFLA_BRPORT_MAX + 1] = {
      [IFLA_BRPORT_STATE] = {.type = NLA_U8},
      [IFLA_BRPORT_MODE] = {.type = NLA_U8},
      [IFLA_BRPORT_VLAN_TUNNEL] = {.type = NLA_U8},
      [IFLA_BRPORT_ISOLATED] = {.type = NLA_U8},
      [IFLA_BRPORT_LOCKED] = {.type = NLA_U8},
  };
  struct nlattr *a[IFLA_BRPORT_MAX + 1];

  if (nla_parse_nested(a, IFLA_BRPORT_MAX, data, policy))
    return -EBADMSG;
  if (a[IFLA_BRPORT_STATE])
    d->port_forwarding =
        nla_get_u8(a[IFLA_BRPORT_STATE]) == BR_STATE_FORWARDING;
  if (a[IFLA_BRPORT_MODE])
    d->hairpin_mode = nla_get_u8(a[IFLA_BRPORT_MODE]);
  if (a[IFLA_BRPORT_VLAN_TUNNEL])
    d->vlan_tunnel = nla_get_u8(a[IFLA_BRPORT_VLAN_TUNNEL]);
  if (a[IFLA_BRPORT_ISOLATED])
    d->isolated = nla_get_u8(a[IFLA_BRPORT_ISOLATED]);
  if (a[IFLA_BRPORT_LOCKED])
    d->locked = nla_get_u8(a[IFLA_BRPORT_LOCKED]);
  return 0;
}

static int read_bridge(struct device *d, struct nlattr *data) {
  static const struct nla_policy policy[IFLA_BR_MAX + 1] = {
      [IFLA_BR_VLAN_FILTERING] = {.type = NLA_U8},
      [IFLA_BR_VLAN_PROTOCOL] = {.type = NLA_U16},
      [IFLA_BR_MULTI_BOOLOPT] = {.minlen = sizeof(struct br_boolopt_multi)},
  };
  struct nlattr *a[IFLA_BR_MAX + 1];

  if (nla_parse_nested(a, IFLA_BR_MAX, data, policy))
    return -EBADMSG;
  if (a[IFLA_BR_MULTI_BOOLOPT]) {
    const struct br_boolopt_multi *opts = nla_data(a[IFLA_BR_MULTI_BOOLOPT]);
    d->mst = (opts->optmask & opts->optval) & (1U << BR_BOOLOPT_MST_ENABLE);
  }
  if (a[IFLA_BR_VLAN_FILTERING])
    d->vlan_enabled = nla_get_u8(a[IFLA_BR_VLAN_FILTERING]);
  if (a[IFLA_BR_VLAN_PROTOCOL])
    d->vlan_proto = ntohs(nla_get_u16(a[IFLA_BR_VLAN_PROTOCOL]));
  return 0;
}

static int read_vlan(struct device *d, struct nlattr *data) {
  static const struct nla_policy policy[IFLA_VLAN_MAX + 1] = {
      [IFLA_VLAN_ID] = {.type = NLA_U16},
      [IFLA_VLAN_PROTOCOL] = {.type = NLA_U16},
  };
  struct nlattr *a[IFLA_VLAN_MAX + 1];

  if (!data || nla_parse_nested(a, IFLA_VLAN_MAX, data, policy) ||
      !a[IFLA_VLAN_ID])
    return -EBADMSG;
  d->vlan_id = nla_get_u16(a[IFLA_VLAN_ID]);
  if (a[IFLA_VLAN_PROTOCOL])
    d->vlan_proto = ntohs(nla_get_u16(a[IFLA_VLAN_PROTOCOL]));
  /* Other protocols are valid links, not 802.1Q demux targets. */
  return d->vlan_id < VID_LIMIT ? 0 : -EBADMSG;
}

/* DSA doesn't expose untag_vlan_aware_bridge_pvid via rtnetlink.
 * mt7530_setup() and mt7531_setup_common() enable it. Don't infer it
 * from the "mtk" tagger: AN8855 uses that tagger without untagging. */
static bool dsa_untags_bridge_pvid(const char *name) {
  char file[sizeof("/sys/class/net//device/driver") + IFNAMSIZ];
  char driver[128];

  snprintf(file, sizeof(file), "/sys/class/net/%s/device/driver", name);
  ssize_t n = readlink(file, driver, sizeof(driver));
  if (n < 0 || n == sizeof(driver))
    return false;
  driver[n] = '\0';
  const char *base = strrchr(driver, '/');
  return base &&
         (!strcmp(base, "/mt7530-mdio") || !strcmp(base, "/mt7530-mmio"));
}

static int read_link(struct device *d, struct nlattr **a) {
  struct nlattr *info[IFLA_INFO_MAX + 1] = {};
  struct nlattr *sw = a[IFLA_PHYS_SWITCH_ID];

  if (a[IFLA_LINKINFO] &&
      nla_parse_nested(info, IFLA_INFO_MAX, a[IFLA_LINKINFO], NULL))
    return -EBADMSG;
  struct nlattr *kind = info[IFLA_INFO_KIND];
  struct nlattr *data = info[IFLA_INFO_DATA];
  d->bridge = kind && !nla_strcmp(kind, "bridge");
  d->dsa = kind && !nla_strcmp(kind, "dsa");
  d->vlan = kind && !nla_strcmp(kind, "vlan");
  d->vlan_id = 0;
  d->vlan_enabled = d->mst = false;
  d->vlan_proto = ETH_P_8021Q;

  d->phys_switch_id_len = sw ? nla_len(sw) : 0;
  if (sw)
    memcpy(d->phys_switch_id, nla_data(sw), d->phys_switch_id_len);

  d->lower_ifindex =
      (d->dsa || d->vlan) && a[IFLA_LINK] ? nla_get_u32(a[IFLA_LINK]) : 0;
  if (d->vlan && read_vlan(d, data))
    return -EBADMSG;
  if (d->bridge) {
    d->port_forwarding = true;
    if (data)
      return read_bridge(d, data);
  }
  if (info[IFLA_INFO_SLAVE_KIND] &&
      !nla_strcmp(info[IFLA_INFO_SLAVE_KIND], "bridge") &&
      info[IFLA_INFO_SLAVE_DATA])
    return read_port(d, info[IFLA_INFO_SLAVE_DATA]);
  return 0;
}

static bool forwarding_changed(const struct device *a, const struct device *b) {
  uint32_t old_lower = a->vlan ? a->lower_ifindex : 0;
  uint32_t new_lower = b->vlan ? b->lower_ifindex : 0;

  return memcmp(a->addr, b->addr, ETH_ALEN) || a->mst != b->mst ||
         a->untag_bridge_pvid != b->untag_bridge_pvid ||
         a->master_ifindex != b->master_ifindex || a->up != b->up ||
         a->carrier != b->carrier || a->port_forwarding != b->port_forwarding ||
         a->hairpin_mode != b->hairpin_mode || a->isolated != b->isolated ||
         a->locked != b->locked || a->vlan_tunnel != b->vlan_tunnel ||
         a->vlan_enabled != b->vlan_enabled || a->vlan_proto != b->vlan_proto ||
         old_lower != new_lower || (new_lower && a->vlan_id != b->vlan_id) ||
         a->phys_switch_id_len != b->phys_switch_id_len ||
         memcmp(a->phys_switch_id, b->phys_switch_id, a->phys_switch_id_len);
}

static int update_link(struct nlmsghdr *msg, bool dump) {
  static const struct nla_policy policy[IFLA_MAX + 1] = {
      [IFLA_IFNAME] = {.type = NLA_STRING, .maxlen = IFNAMSIZ},
      [IFLA_MASTER] = {.type = NLA_U32},
      [IFLA_LINK] = {.type = NLA_U32},
      [IFLA_PHYS_SWITCH_ID] = {.maxlen = sizeof(
                                   ((struct device *)0)->phys_switch_id)},
  };
  struct ifinfomsg *ifi = nlmsg_data(msg);
  struct nlattr *a[IFLA_MAX + 1];

  if (!nlmsg_valid_hdr(msg, sizeof(*ifi)) || ifi->ifi_index <= 0)
    return -EBADMSG;
  bool bridge_msg = ifi->ifi_family == AF_BRIDGE;
  if (!bridge_msg && ifi->ifi_family != AF_UNSPEC)
    return 0;
  struct device *d = device_get(ifi->ifi_index);
  if (msg->nlmsg_type == RTM_DELLINK && !bridge_msg) {
    if (d) {
      bool recheck = affects_offload(d);
      remove_device(d);
      if (recheck)
        flow_recheck_offload();
    }
    return 0;
  }
  if (nlmsg_parse(msg, sizeof(*ifi), a, IFLA_MAX, policy))
    return -EBADMSG;

  uint32_t master = a[IFLA_MASTER] ? nla_get_u32(a[IFLA_MASTER]) : 0;
  if (bridge_msg && (!d || !master))
    return 0;
  if (msg->nlmsg_type == RTM_DELLINK) {
    /* Bridge DELLINK still carries the old IFLA_MASTER. */
    if (d->master_ifindex == master) {
      reset_port(d);
      apply_link(d, LINK_CHANGED, d->bridge, master);
    }
    return 0;
  }
  if (!a[IFLA_IFNAME])
    return -EBADMSG;
  if (bridge_msg && d->bridge)
    master = d->master_ifindex; /* Bridge self is not its own port. */

  struct device next = d ? *d : (struct device){};
  bool reset = d && (next.master_ifindex != master || dump);
  if (reset) {
    next.vlans = NULL;
    reset_port(&next);
  }
  next.master_ifindex = master;
  next.loopback = ifi->ifi_flags & IFF_LOOPBACK;
  next.up = ifi->ifi_flags & IFF_UP;
  next.carrier = ifi->ifi_flags & IFF_LOWER_UP;
  nla_strlcpy(next.ifname, a[IFLA_IFNAME], sizeof(next.ifname));
  if (a[IFLA_ADDRESS] && nla_len(a[IFLA_ADDRESS]) == ETH_ALEN)
    memcpy(next.addr, nla_data(a[IFLA_ADDRESS]), ETH_ALEN);
  else if (!bridge_msg)
    memset(next.addr, 0, ETH_ALEN);
  bool rename = d && strcmp(d->ifname, next.ifname);

  if (bridge_msg) {
    if (a[IFLA_PROTINFO] && read_port(&next, a[IFLA_PROTINFO]))
      return -EBADMSG;
  } else if (read_link(&next, a)) {
    return -EBADMSG;
  }

  bool added = !d;
  if (!next.dsa)
    next.untag_bridge_pvid = false;
  else if (added || !d->dsa || rename || dump)
    next.untag_bridge_pvid = dsa_untags_bridge_pvid(next.ifname);

  if (added) {
    d = discover(ifi->ifi_index);
    if (!d)
      return -ENOMEM;
    next.id = d->id;
  }
  if (reset)
    free(d->vlans);
  if (dump) {
    next.seen = true;
    *d = next;
    return 0;
  }

  bool was_bridge = d->bridge;
  uint32_t old_master = d->master_ifindex;
  uint32_t old_lower = vlan_demux_lower(d);
  uint32_t new_lower = vlan_demux_lower(&next);
  bool demux_changed =
      old_lower != new_lower || (new_lower && d->vlan_id != next.vlan_id);
  bool changed = added || rename || d->bridge != next.bridge ||
                 forwarding_changed(d, &next);
  bool hardware = d->lower_ifindex != next.lower_ifindex || d->dsa != next.dsa;

  *d = next;
  if (demux_changed) {
    if (old_lower)
      invalidate_lower(old_lower);
    if (new_lower && new_lower != old_lower)
      invalidate_lower(new_lower);
  }
  if (changed)
    apply_link(d, added ? NEW_DEVICE : LINK_CHANGED, was_bridge, old_master);
  else if (hardware && affects_offload(d))
    flow_recheck_offload();
  return 0;
}

int topology_message(struct nlmsghdr *msg, bool dump) {
  switch (msg->nlmsg_type) {
  case RTM_NEWLINK:
  case RTM_DELLINK:
    return update_link(msg, dump);
  case RTM_NEWVLAN:
  case RTM_DELVLAN:
    break;
  default:
    return 0;
  }

  const struct br_vlan_msg *hdr = nlmsg_data(msg);
  if (!nlmsg_valid_hdr(msg, sizeof(*hdr)))
    return -EBADMSG;
  struct device *d = device_get(hdr->ifindex);
  if (!d || hdr->family != AF_BRIDGE)
    return 0;
  int ret = vlan_events(d, msg);
  if (ret < 0)
    return ret;
  if (ret && !dump)
    apply_link(d, LINK_CHANGED, d->bridge, d->master_ifindex);
  return 0;
}
