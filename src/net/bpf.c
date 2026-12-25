#include "bridger.h"
#include <fcntl.h>

static int flows = -1, reports = -1;
static struct tc_program port = {.fd = -1}, tx = {.fd = -1};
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
  if (port.fd >= 0)
    close(port.fd);
  if (tx.fd >= 0)
    close(tx.fd);
  flows = reports = port.fd = tx.fd = -1;
}

/* Keep only runtime descriptors. The loaded programs hold the LRU. */
static int retain(int *out, int fd) {
  if (fd < 0)
    return fd;
  *out = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  return *out < 0 ? -errno : 0;
}

/* An immutable program has one kernel ID regardless of how many ports
 * use it. Resolve it once, before publishing any hook targets. */
static int load_program(struct bpf_object *obj, const char *name,
                        struct tc_program *out) {
  struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);
  if (!prog)
    return -ENOENT;
  int err = retain(&out->fd, bpf_program__fd(prog));
  if (err)
    return err;

  struct bpf_prog_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_prog_get_info_by_fd(out->fd, &info, &len))
    return -errno;
  out->id = info.id;
  return 0;
}

const struct tc_program *bpf_hook(bool bridge_tx) {
  return bridge_tx ? &tx : &port;
}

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
    err = load_program(obj, "br_port", &port);
  if (!err)
    err = load_program(obj, "br_tx", &tx);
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
