#include "bridger.h"
#include <fcntl.h>

enum {
  FLOWS,
  POLICIES,
  LEARNING,
  REPORTS,
  BR_PORT,
  BR_TX,
  FIXED_IN,
  FIXED_OUT
};
static const struct bpf_resource resources[] = {
    [FLOWS] = {"offload_flows"},
    [POLICIES] = {"policies"},
    [LEARNING] = {"learning"},
    [REPORTS] = {"reports"},
    [BR_PORT] = {"br_port", .program = true},
    [BR_TX] = {"br_tx", .program = true},
    [FIXED_IN] = {"br_fixed_in", .program = true},
    [FIXED_OUT] = {"br_fixed_out", .program = true},
};
static int fds[ARRAY_SIZE(resources)];
static struct ring_buffer *ring;
static struct uloop_fd reader;

void bpf_close_fds(int *fds, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (fds[i])
      close(fds[i]);
    fds[i] = 0;
  }
}

int bpf_load_fds(const char *path, const struct bpf_resource *resources,
                 int *fds, size_t count) {
  struct bpf_object *obj = bpf_object__open_file(path, NULL);
  if (!obj)
    return -errno;

  int err = bpf_object__load(obj);
  for (size_t i = 0; !err && i < count; i++) {
    const char *name = resources[i].name;
    int fd;

    if (resources[i].program) {
      struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);
      fd = prog ? bpf_program__fd(prog) : -ENOENT;
    } else {
      fd = bpf_object__find_map_fd_by_name(obj, name);
    }
    if (fd < 0) {
      err = fd;
      break;
    }

    /* Keep ring maps and asynchronous TC installs alive after close.
     * Reserve zero for empty slots even if stdin was closed. */
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (copy < 0) {
      err = -errno;
      break;
    }
    fds[i] = copy;
  }
  bpf_object__close(obj);
  if (err)
    bpf_close_fds(fds, count);
  return err;
}

int bpf_install(const struct bridger_flow_key *key,
                const struct bridger_offload_flow *action) {
  return bpf_map_update_elem(fds[FLOWS], key, action, BPF_ANY);
}

int bpf_remove(const struct bridger_flow_key *key) {
  return bpf_delete_key(fds[FLOWS], key);
}

static int report(void *ctx, void *record, size_t length) {
  if (length == sizeof(struct bridger_flow_key))
    flow_candidate(record);
  return 0;
}

static int learn_source(void *ctx, void *record, size_t length) {
  if (length == sizeof(struct bridger_learn))
    fdb_learn(record);
  return 0;
}

static const struct {
  unsigned map;
  ring_buffer_sample_fn cb;
} reports[] = {
    {LEARNING, learn_source},
    {REPORTS, report},
};

static void read_reports(struct uloop_fd *fd, unsigned int events) {
  /* One budget per ring. A single consume_n() across the manager
   * could spend the entire budget on the first ring every turn. */
  for (unsigned i = 0; i < ARRAY_SIZE(reports); i++)
    ring__consume_n(ring_buffer__ring(ring, i), 32);
}

void bridger_bpf_stop(void) {
  uloop_fd_delete(&reader);
  ring_buffer__free(ring);
  ring = NULL;
  bpf_close_fds(fds, ARRAY_SIZE(fds));
}

int bridger_bpf_init(void) {
  int err = bpf_load_fds(BRIDGER_PROG_PATH, resources, fds, ARRAY_SIZE(fds));
  if (err)
    return err;

  for (unsigned i = 0; i < ARRAY_SIZE(reports); i++) {
    int map = fds[reports[i].map];
    if (!i) {
      ring = ring_buffer__new(map, reports[i].cb, NULL, NULL);
      if (!ring)
        return -errno;
    } else {
      err = ring_buffer__add(ring, map, reports[i].cb, NULL);
      if (err)
        return err;
    }
  }
  reader =
      (struct uloop_fd){.cb = read_reports, .fd = ring_buffer__epoll_fd(ring)};
  return uloop_fd_add(&reader, ULOOP_READ) ? -errno : 0;
}

static void make_policy(const struct device *dev, struct bridger_policy *p) {
  struct device *br = device_bridge(dev);
  struct device *up = device_resolve(dev->upstream);

  if (!br || dev->bridge)
    return;
  p->generation = dev->id.generation;
  p->bridge = br->id.ifindex;
  p->bridge_generation = br->id.generation;
  p->mat_sta = mat_station_for(dev);
  memcpy(p->bridge_mac, br->addr, ETH_ALEN);
  if (!dev->up || !dev->port_forwarding || dev->locked)
    return;

  if (up && up != dev && !up->bridge && device_bridge(up) == br && up->up &&
      up->carrier && up->port_forwarding && !(dev->isolated && up->isolated))
    p->upstream = up->id.ifindex;

  /* Keep the egress guard and local delivery, but leave all ingress
   * VLAN actions at POLICY_DENY on unsupported filtering bridges. */
  if (!bridge_vlan_supported(br))
    return;
  if (!br->vlan_enabled) {
    p->vlans[0] = p->upstream ? POLICY_UNTAG : POLICY_LEARN;
    return;
  }

  p->vlan_enabled = true;
  p->pvid = dev->pvid;
  for (size_t i = 0; i < dev->n_vlans; i++) {
    const struct vlan *v = &dev->vlans[i];
    unsigned int vid = v->vid;
    unsigned int action = POLICY_LEARN;

    if (!v->forwarding || v->tunnel)
      continue;
    if (p->upstream) {
      const struct vlan *out = device_vlan(up, vid);

      if (out && out->forwarding && !out->tunnel)
        action = out->untagged ? POLICY_UNTAG : POLICY_TAG;
    }
    p->vlans[POLICY_BYTE(vid)] |= action << POLICY_SHIFT(vid);
  }
}

int bpf_device(struct device *dev, bool removed) {
  uint32_t id = dev->id.ifindex;
  int err;

  /* remove_device() drops this port's entire hook state immediately. */
  if (removed)
    return bpf_delete_key(fds[POLICIES], &id);
  if (dev->fixed) {
    struct bridger_policy policy = {};
    int in, out;

    make_policy(dev, &policy);
    err = bpf_map_update_elem(fds[POLICIES], &id, &policy, BPF_ANY);
    /* Keep both guards even when allocation or upstream binding fails.
     * A missing map entry blocks rather than using a stale redirect. */
    if (err)
      bpf_map_delete_elem(fds[POLICIES], &id);
    out = bridger_nl_bpf_attach(id, fds[FIXED_OUT], BRIDGER_PRIO_POLICY, false);
    in = bridger_nl_bpf_attach(id, fds[FIXED_IN], BRIDGER_PRIO_POLICY, true);
    bridger_nl_bpf_detach(id, BRIDGER_PRIO_BPF, true);
    bridger_nl_bpf_detach(id, BRIDGER_PRIO_BPF, false);
    return err ? err : out ? out : in;
  }

  bridger_nl_bpf_detach(id, BRIDGER_PRIO_POLICY, true);
  bridger_nl_bpf_detach(id, BRIDGER_PRIO_POLICY, false);
  err = bpf_delete_key(fds[POLICIES], &id);

  struct device *br = device_bridge(dev);
  bool ordinary = !dev->blacklisted && br && !br->mst &&
                  bridge_vlan_supported(br) &&
                  (!dev->bridge || bridge_local_tx);
  if (!ordinary || dev->bridge)
    bridger_nl_bpf_detach(id, BRIDGER_PRIO_BPF, true);
  if (!ordinary || !dev->bridge)
    bridger_nl_bpf_detach(id, BRIDGER_PRIO_BPF, false);
  if (!ordinary || err)
    return err;
  return bridger_nl_bpf_attach(id, fds[dev->bridge ? BR_TX : BR_PORT],
                               BRIDGER_PRIO_BPF, !dev->bridge);
}
