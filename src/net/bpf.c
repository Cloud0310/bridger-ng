#include "bridger.h"
#include <fcntl.h>

static int flows = -1, reports = -1, port_fd = -1, tx_fd = -1;
static struct ring_buffer *ring;
static struct uloop_fd reader;

int bpf_install(const struct bridger_flow_key *key,
                const struct bridger_offload_flow *action) {
  return bpf_map_update_elem(flows, key, action, BPF_ANY);
}

int bpf_remove(const struct bridger_flow_key *key) {
  int err = bpf_map_delete_elem(flows, key);
  return err == -ENOENT ? 0 : err;
}

static int report(void *ctx, void *record, size_t length) {
  if (length == sizeof(struct bridger_flow_key))
    flow_candidate(record);
  return 0;
}

static void read_reports(struct uloop_fd *fd, unsigned int events) {
  ring_buffer__consume_n(ring, 32);
}

void bridger_bpf_stop(void) {
  uloop_fd_delete(&reader);
  ring_buffer__free(ring);
  ring = NULL;
  if (flows >= 0)
    close(flows);
  if (reports >= 0)
    close(reports);
  if (port_fd >= 0)
    close(port_fd);
  if (tx_fd >= 0)
    close(tx_fd);
  flows = reports = port_fd = tx_fd = -1;
}

/* Keep only runtime descriptors. The loaded programs hold the LRU. */
static int retain(int *out, int fd) {
  if (fd < 0)
    return fd;
  *out = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  return *out < 0 ? -errno : 0;
}

static int load(struct bpf_object *obj) {
  int err = bpf_object__load(obj);
  if (err)
    return err;

  struct bpf_program *port = bpf_object__find_program_by_name(obj, "br_port");
  struct bpf_program *tx = bpf_object__find_program_by_name(obj, "br_tx");
  if (!port || !tx)
    return -ENOENT;

  err = retain(&flows, bpf_object__find_map_fd_by_name(obj, "offload_flows"));
  if (!err)
    err = retain(&reports, bpf_object__find_map_fd_by_name(obj, "reports"));
  if (!err)
    err = retain(&port_fd, bpf_program__fd(port));
  if (!err)
    err = retain(&tx_fd, bpf_program__fd(tx));
  return err;
}

int bridger_bpf_init(void) {
  struct bpf_object *obj = bpf_object__open_file(BRIDGER_PROG_PATH, NULL);
  if (!obj)
    return -errno;
  int err = load(obj);
  bpf_object__close(obj);
  if (err)
    return err;

  ring = ring_buffer__new(reports, report, NULL, NULL);
  if (!ring)
    return -errno;
  reader =
      (struct uloop_fd){.cb = read_reports, .fd = ring_buffer__epoll_fd(ring)};
  return uloop_fd_add(&reader, ULOOP_READ) ? -errno : 0;
}

int bpf_device(struct device *dev) {
  struct device *br = device_bridge(dev);
  bool attach = !dev->blacklisted && br && !br->mst &&
                bridge_vlan_supported(br) && (!dev->bridge || bridge_local_tx);
  if (!attach || dev->bridge)
    bridger_nl_bpf_detach(dev->id.ifindex, BRIDGER_PRIO_BPF, true);
  if (!attach || !dev->bridge)
    bridger_nl_bpf_detach(dev->id.ifindex, BRIDGER_PRIO_BPF, false);
  if (!attach)
    return 0;
  return bridger_nl_bpf_attach(dev->id.ifindex, dev->bridge ? tx_fd : port_fd,
                               BRIDGER_PRIO_BPF, !dev->bridge);
}
