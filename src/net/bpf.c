#include "bridger.h"
#include <fcntl.h>

static int flows = -1, reports = -1;
static int port_fd = -1, tx_fd = -1;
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

static int load_program(struct bpf_object *obj, const char *name, int *out) {
  struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);
  return prog ? retain(out, bpf_program__fd(prog)) : -ENOENT;
}

int bpf_hook_fd(bool bridge_tx) { return bridge_tx ? tx_fd : port_fd; }

int bridger_bpf_init(void) {
  struct bpf_object *obj = bpf_object__open_file(BRIDGER_PROG_PATH, NULL);
  if (!obj)
    return -errno;
  int err = bpf_object__load(obj);
  if (!err)
    err = retain(&flows, bpf_object__find_map_fd_by_name(obj, "offload_flows"));
  if (!err)
    err = retain(&reports, bpf_object__find_map_fd_by_name(obj, "reports"));
  if (!err)
    err = load_program(obj, "br_port", &port_fd);
  if (!err)
    err = load_program(obj, "br_tx", &tx_fd);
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
