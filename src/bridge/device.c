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
static void retry_filters(struct uloop_timeout *t);
static struct uloop_timeout retry = {.cb = retry_filters};

struct device *device_get(uint32_t ifindex) {
  if (!ifindex)
    return NULL;
  for (size_t i = 0; i < count; i++)
    if (devices[i].id.ifindex == ifindex)
      return &devices[i];
  return NULL;
}

struct device *device_get_by_name(const char *name) {
  for (size_t i = 0; i < count; i++)
    if (!strcmp(devices[i].ifname, name))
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

const struct vlan *device_vlan(const struct device *dev, uint16_t vid) {
  size_t lo = 0, hi = dev->n_vlans;

  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const struct vlan *v = &dev->vlans[mid];

    if (v->vid == vid)
      return v;
    if (v->vid < vid)
      lo = mid + 1;
    else
      hi = mid;
  }
  return NULL;
}

static uint32_t vlan_demux_lower(const struct device *upper) {
  return upper->vlan && upper->vlan_proto == ETH_P_8021Q ? upper->lower_ifindex
                                                         : 0;
}

bool device_vlan_upper(const struct device *dev, uint16_t vid) {
  /* vlan_do_receive() consumes matching frames even if the upper is down. */
  for (size_t i = 0; i < count; i++) {
    const struct device *upper = &devices[i];

    if (vlan_demux_lower(upper) == dev->id.ifindex && upper->vlan_id == vid)
      return true;
  }
  return false;
}

static bool valid_tag(const struct bridger_flow_key *key) {
  return key->tag <= TAG_Q && (key->tag || !key->vid) && key->vid < VID_LIMIT;
}

int device_vid(const struct device *dev, const struct bridger_flow_key *key) {
  struct device *br = device_bridge(dev);

  /* MST can change per-VLAN forwarding without a VLANDB member event.
   * We cannot safely cache a decision on such a bridge. */
  if (!br || br->mst || !bridge_vlan_supported(br) || !valid_tag(key))
    return -1;
  if (key->path == PATH_PORT) {
    /* After TC, VLAN uppers get first claim. For untagged frames the
     * bridge can restore any mapped VID from a tunnel ID absent here. */
    if ((key->tag && device_vlan_upper(dev, key->vid)) ||
        (!key->tag && (dev->vlan_tunnel || dev->tunnel_mapped)))
      return -1;
  }
  if (!br->vlan_enabled)
    return 0;

  /* Priority-tagged VID 0 selects the PVID just like untagged input. */
  const struct vlan *v = device_vlan(dev, key->vid ? key->vid : dev->pvid);
  return v && v->forwarding && !v->tunnel ? v->vid : -1;
}

int device_output(const struct device *dev, uint16_t vid,
                  const struct bridger_flow_key *key,
                  struct bridger_offload_flow *action) {
  struct device *br = device_bridge(dev);

  if (!br || !bridge_vlan_supported(br) || !valid_tag(key) ||
      br->vlan_enabled != !!vid)
    return -1;
  if (!br->vlan_enabled) {
    action->tag = key->tag;
    action->vid = key->vid;
    return 0;
  }

  const struct vlan *v = device_vlan(dev, vid);
  if (!v || !v->forwarding || v->tunnel)
    return -1;
  action->tag = v->untagged ? TAG_NONE : TAG_Q;
  action->vid = v->untagged ? 0 : vid;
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
  d->vlan_tunnel = d->tunnel_mapped = false;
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

enum link_change { CHECK_ROLE, LINK_CHANGED, NAMES_CHANGED, LINK_ADDED };

/* A link change can also change its role (e.g. joining a blocked bridge).
 * Invalidate the device once, after resolving both causes. */
static bool update_role(struct device *d, enum link_change change) {
  struct device *br = device_bridge(d);
  const char *name = config_upstream(d->ifname);
  struct device *up = name ? device_get_by_name(name) : NULL;
  struct dev_ref ref = up ? up->id : (struct dev_ref){};
  bool blocked = config_blocked(d->ifname, br ? br->ifname : NULL);

  /* Binding and reachability are separate. bpf_device checks the bridge,
   * link state and VLANs before enabling any redirect to this instance. */
  if (change == CHECK_ROLE && d->blacklisted == blocked && d->fixed == !!name &&
      same_dev(d->upstream, ref))
    return false;
  d->blacklisted = blocked;
  d->fixed = !!name;
  d->upstream = ref;
  d->refresh = true;
  /* A new instance has no old decisions or lookups to invalidate. */
  if (change != LINK_ADDED)
    flow_invalidate(d->id);
  return true;
}

static void update_filters(struct device *d) {
  int err = bpf_device(d, false);

  d->refresh = err != 0;
  if (!err)
    return;
  D("Port policy on %s: %d\n", d->ifname, err);
  if (!retry.pending)
    uloop_timeout_set(&retry, 1000);
}

static void retry_filters(struct uloop_timeout *t) {
  if (syncing || stopping)
    return;
  for (size_t i = 0; i < count; i++)
    if (devices[i].refresh)
      update_filters(&devices[i]);
}

/* Resolve all names before producing any map values: a policy may use
 * another port's role, the bridge MAC, or either port's VLAN membership. */
static void refresh_filters(void) {
  for (size_t i = 0; i < count; i++) {
    struct device *d = &devices[i];

    if (!d->refresh)
      continue;
    update_filters(d);
    bridger_mat_device_update(d);
  }
}

static void remove_device(struct device *d) {
  uint32_t index = d->id.ifindex;

  /* During snapshot reconciliation topology_begin() already flushed flows. */
  if (!stopping && !syncing) {
    invalidate_lower(vlan_demux_lower(d));
    flow_invalidate(d->id);
  }
  if (!stopping)
    bridger_mat_device_free(d);
  bpf_device(d, true);
  hooks_device(d, true);
  free(d->vlans);
  *d = devices[--count];
  if (stopping)
    return;

  /* Resolve names only after the old device is gone. A detached port
   * may change role in the same event; invalidate it just once. */
  for (size_t i = 0; i < count; i++) {
    struct device *child = &devices[i];
    bool detached = child->master_ifindex == index;

    if (child->lower_ifindex == index)
      child->lower_ifindex = 0;
    if (detached)
      reset_port(child);
    if (!syncing)
      update_role(child, detached ? LINK_CHANGED : CHECK_ROLE);
  }
}

static void apply_link(struct device *changed, enum link_change change) {
  for (size_t i = 0; i < count; i++) {
    struct device *d = &devices[i];

    if (d == changed)
      update_role(d, change);
    else if (change == LINK_ADDED || change == NAMES_CHANGED)
      update_role(d, CHECK_ROLE);
    if (d->master_ifindex == changed->id.ifindex ||
        same_dev(d->upstream, changed->id))
      d->refresh = true;
  }
  refresh_filters();
  flow_recheck_offload();
}

void topology_begin(void) {
  syncing = true;
  flow_flush();
  for (size_t i = 0; i < count; i++) {
    struct device *d = &devices[i];

    d->seen = false;
    if (!d->fixed)
      continue;
    d->upstream = (struct dev_ref){};
    update_filters(d);
  }
}

void topology_ready(void) {
  for (size_t i = count; i-- > 0;)
    if (!devices[i].seen)
      remove_device(&devices[i]);
  /* Even identical ifindex/name/MAC can hide a missed delete and create.
   * Publish fresh identities together, then let hooks and MAT reconcile.
   * Interrupted dumps never tear down live guards or restart MAT. */
  for (size_t i = 0; i < count; i++)
    devices[i].id.generation = next_generation();
  /* topology_begin() already flushed all decisions. */
  for (size_t i = 0; i < count; i++) {
    hooks_device(&devices[i], false);
    update_role(&devices[i], LINK_ADDED);
  }
  syncing = false;
  refresh_filters();
}

void topology_config_changed(bool tx_changed) {
  /* topology_ready() applies the latest config to the complete snapshot. */
  if (syncing)
    return;

  bool roles_changed = false;
  for (size_t i = 0; i < count; i++) {
    struct device *d = &devices[i];

    if (update_role(d, CHECK_ROLE))
      roles_changed = true;
    if (tx_changed && d->bridge)
      d->refresh = true;
  }
  if (roles_changed || tx_changed)
    refresh_filters();
  /* A DSA conduit can change roles independently of its user ports. */
  if (roles_changed)
    flow_recheck_offload();
}

void topology_stop(void) {
  uloop_timeout_cancel(&retry);
  while (count)
    remove_device(&devices[count - 1]);
  free(devices);
  devices = NULL;
  capacity = 0;
}

/* Decode one message into scratch space. Only the compact sorted members
 * survive the callback. LINK is a snapshot, VLANDB can span many messages. */
enum { MEMBER = 1, UNTAG = 2, BLOCKED = 4, TUNNEL = 8 };

struct vlan_batch {
  uint8_t bits[VID_LIMIT];
  uint16_t last, pvid;
};

static uint8_t vlan_bits(const struct vlan *v) {
  return MEMBER | (v->untagged ? UNTAG : 0) | (v->forwarding ? 0 : BLOCKED) |
         (v->tunnel ? TUNNEL : 0);
}

static int commit_vlans(struct device *d, const struct vlan_batch *batch) {
  size_t n = 0;
  bool changed = d->pvid != batch->pvid;

  for (unsigned vid = 1; vid <= batch->last; vid++) {
    uint8_t f = batch->bits[vid];
    if (!(f & MEMBER))
      continue;
    if (!changed && (n >= d->n_vlans || d->vlans[n].vid != vid ||
                     vlan_bits(&d->vlans[n]) != f))
      changed = true;
    n++;
  }
  if (!changed && n == d->n_vlans)
    return 0;
  if (!n) {
    free(d->vlans);
    d->vlans = NULL;
  } else if (n != d->n_vlans) {
    struct vlan *p = reallocarray(d->vlans, n, sizeof(*p));
    if (!p)
      return -ENOMEM;
    d->vlans = p;
  }
  d->tunnel_mapped = false;
  d->pvid = batch->pvid;
  d->n_vlans = 0;
  for (unsigned vid = 1; vid <= batch->last; vid++) {
    uint8_t f = batch->bits[vid];
    if (!(f & MEMBER))
      continue;
    if (f & TUNNEL)
      d->tunnel_mapped = true;
    d->vlans[d->n_vlans++] = (struct vlan){
        .vid = vid,
        .untagged = f & UNTAG,
        .forwarding = !(f & BLOCKED),
        .tunnel = f & TUNNEL,
    };
  }
  return 1;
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
  memset(b->bits + first, bits, last - first + 1);
  if (last > b->last)
    b->last = last;
  return 0;
}

static int link_vlans(struct device *d, struct nlattr *af) {
  struct vlan_batch batch = {};
  struct nlattr *attr;
  uint16_t start = 0;
  int rem;

  nla_for_each_nested(attr, af, rem) {
    uint16_t flags, vid;
    bool tunnel = nla_type(attr) == IFLA_BRIDGE_VLAN_TUNNEL_INFO;

    if (tunnel) {
      struct nlattr *t[IFLA_BRIDGE_VLAN_TUNNEL_MAX + 1];
      if (nla_parse_nested(t, IFLA_BRIDGE_VLAN_TUNNEL_MAX, attr, NULL) ||
          !t[IFLA_BRIDGE_VLAN_TUNNEL_VID] ||
          !t[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS] ||
          nla_len(t[IFLA_BRIDGE_VLAN_TUNNEL_VID]) < 2 ||
          nla_len(t[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]) < 2)
        return -EBADMSG;
      flags = nla_get_u16(t[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]);
      vid = nla_get_u16(t[IFLA_BRIDGE_VLAN_TUNNEL_VID]);
    } else if (nla_type(attr) == IFLA_BRIDGE_VLAN_INFO) {
      const struct bridge_vlan_info *info = nla_data(attr);
      if (nla_len(attr) != sizeof(*info))
        return -EBADMSG;
      vid = info->vid;
      flags = info->flags;
    } else {
      continue;
    }

    if (!vid || vid >= VID_LIMIT)
      return -EBADMSG;
    if (flags & BRIDGE_VLAN_INFO_RANGE_BEGIN) {
      if (start)
        return -EBADMSG;
      start = vid;
      continue;
    }
    if (!!start != !!(flags & BRIDGE_VLAN_INFO_RANGE_END) || start > vid)
      return -EBADMSG;
    uint16_t first = start ? start : vid;
    start = 0;
    if (tunnel) {
      for (unsigned i = first; i <= vid; i++)
        batch.bits[i] |= TUNNEL;
    } else if (set_range(&batch, first, vid, flags, MEMBER)) {
      return -EBADMSG;
    }
  }
  if (rem || start)
    return -EBADMSG;
  if (!batch.last && nla_len(af))
    return 0; /* Other bridge AF data, e.g. a CFM notification. */
  /* Per-VID STP state is supplied separately by VLANDB. */
  for (size_t i = 0; i < d->n_vlans; i++)
    if (!d->vlans[i].forwarding)
      batch.bits[d->vlans[i].vid] |= BLOCKED;
  return commit_vlans(d, &batch);
}

static int vlan_events(struct device *d, struct nlmsghdr *msg) {
  static const struct nla_policy policy[BRIDGE_VLANDB_ENTRY_MAX + 1] = {
      [BRIDGE_VLANDB_ENTRY_INFO] = {.minlen = sizeof(struct bridge_vlan_info)},
      [BRIDGE_VLANDB_ENTRY_RANGE] = {.type = NLA_U16},
      [BRIDGE_VLANDB_ENTRY_STATE] = {.type = NLA_U8},
  };
  struct vlan_batch batch = {.pvid = d->pvid};
  struct nlattr *attr;
  int rem;

  for (size_t i = 0; i < d->n_vlans; i++) {
    const struct vlan *v = &d->vlans[i];
    batch.bits[v->vid] = vlan_bits(v);
    batch.last = v->vid;
  }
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
      if (a[BRIDGE_VLANDB_ENTRY_TUNNEL_INFO])
        bits |= TUNNEL;
    }
    if (set_range(&batch, v->vid, end ? nla_get_u16(end) : v->vid, flags, bits))
      return -EBADMSG;
  }
  return rem ? -EBADMSG : commit_vlans(d, &batch);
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
  d->untag_bridge_pvid = d->dsa && dsa_untags_bridge_pvid(d->ifname);
  d->vlan = kind && !nla_strcmp(kind, "vlan");
  d->vlan_id = 0;
  d->vlan_enabled = d->mst = false;
  d->vlan_proto = ETH_P_8021Q;

  d->phys_switch_id_len = sw ? nla_len(sw) : 0;
  if (sw)
    memcpy(d->phys_switch_id, nla_data(sw), d->phys_switch_id_len);

  /* DSA's ndo_get_iflink returns the conduit. A veth reports its peer,
   * not a lower installation point. */
  d->lower_ifindex = 0;
  if (a[IFLA_LINK] && !a[IFLA_LINK_NETNSID] &&
      (!kind || nla_strcmp(kind, "veth")))
    d->lower_ifindex = nla_get_u32(a[IFLA_LINK]);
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
      remove_device(d);
      refresh_filters();
      flow_recheck_offload();
    }
    return 0;
  }
  if (nlmsg_parse(msg, sizeof(*ifi), a, IFLA_MAX, policy))
    return -EBADMSG;
  if (a[IFLA_WIRELESS])
    return 0; /* WEXT notification, not a link snapshot. */

  uint32_t master = a[IFLA_MASTER] ? nla_get_u32(a[IFLA_MASTER]) : 0;
  if (bridge_msg && (!d || !master))
    return 0;
  if (msg->nlmsg_type == RTM_DELLINK) {
    /* Bridge DELLINK still carries the old IFLA_MASTER. */
    if (d->master_ifindex == master) {
      reset_port(d);
      apply_link(d, LINK_CHANGED);
    }
    return 0;
  }
  if (!a[IFLA_IFNAME])
    return -EBADMSG;
  if (bridge_msg && d->bridge)
    master = d->master_ifindex; /* Bridge self is not its own port. */

  struct device next = d ? *d : (struct device){};
  bool reset = d && (next.master_ifindex != master || (dump && !bridge_msg));
  if (reset) {
    next.vlans = NULL;
    reset_port(&next);
  }
  next.master_ifindex = master;
  next.up = ifi->ifi_flags & IFF_UP;
  next.carrier = ifi->ifi_flags & IFF_LOWER_UP;
  nla_strlcpy(next.ifname, a[IFLA_IFNAME], sizeof(next.ifname));
  if (a[IFLA_ADDRESS] && nla_len(a[IFLA_ADDRESS]) == ETH_ALEN)
    memcpy(next.addr, nla_data(a[IFLA_ADDRESS]), ETH_ALEN);
  else if (!bridge_msg)
    memset(next.addr, 0, ETH_ALEN);
  bool rename = !dump && d && strcmp(d->ifname, next.ifname);
  int vlans = 0;

  if (bridge_msg) {
    if (a[IFLA_PROTINFO] && read_port(&next, a[IFLA_PROTINFO]))
      return -EBADMSG;
    if (a[IFLA_AF_SPEC]) {
      vlans = link_vlans(&next, a[IFLA_AF_SPEC]);
      if (vlans < 0)
        return vlans;
    }
  } else if (read_link(&next, a)) {
    return -EBADMSG;
  }

  bool added = !d;
  if (added) {
    d = discover(ifi->ifi_index);
    if (!d)
      return -ENOMEM;
    next.id = d->id;
  }
  if (reset)
    free(d->vlans);
  if (dump) {
    if (!bridge_msg)
      next.seen = true;
    *d = next;
    return 0;
  }

  uint32_t old_lower = vlan_demux_lower(d);
  uint32_t new_lower = vlan_demux_lower(&next);
  bool demux_changed =
      old_lower != new_lower || (new_lower && d->vlan_id != next.vlan_id);
  bool names_changed = added || rename || d->bridge != next.bridge;
  bool changed = names_changed || vlans || forwarding_changed(d, &next);
  bool hardware = d->lower_ifindex != next.lower_ifindex || d->dsa != next.dsa;

  *d = next;
  if (demux_changed) {
    if (old_lower)
      invalidate_lower(old_lower);
    if (new_lower && new_lower != old_lower)
      invalidate_lower(new_lower);
  }
  if (rename)
    bridger_mat_device_free(d);
  if (added) {
    hooks_device(d, false);
    apply_link(d, LINK_ADDED);
  } else if (changed) {
    apply_link(d, names_changed ? NAMES_CHANGED : LINK_CHANGED);
  } else if (hardware)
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
    apply_link(d, LINK_CHANGED);
  return 0;
}
