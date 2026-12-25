#include "bridger.h"
#include "internal.h"

static const uint32_t config_key;

static int observation(void *ctx, void *data, size_t len) {
  const struct mat_notice *src = data;

  if (len == sizeof(*src))
    mat_seen(ctx, src->addr, src->mac);
  return 0;
}

static void read_observations(struct uloop_fd *fd, unsigned int events) {
  struct mat_path *p = container_of(fd, struct mat_path, reader);

  /* consume_n only propagates callback errors; observation always returns 0. */
  ring_buffer__consume_n(p->ring, 32);
}

static void release(struct mat_path *p) {
  uloop_fd_delete(&p->reader);
  ring_buffer__free(p->ring);
  bpf_close_fds(p->fds, ARRAY_SIZE(p->fds));
  *p = (struct mat_path){};
}

int mat_path_open(struct mat *m) {
  static const struct bpf_resource resources[MAT_FDS] = {
      [MAT_CONFIG] = {"link_config"},
      [MAT_BINDINGS] = {"bindings"},
      [MAT_EVENTS] = {"observations"},
      [MAT_UP] = {"mat_up", .program = true},
      [MAT_DOWN] = {"mat_down", .program = true},
  };
  struct mat_path *p = &m->path;
  int err = bpf_load_fds(BRIDGER_MAT_PROG_PATH, resources, p->fds, MAT_FDS);
  if (err)
    goto fail;

  /* Leave link_config zeroed: an early STA attach must not redirect
   * until the TAP has joined its bridge and both ends are guarded. */
  p->ring = ring_buffer__new(p->fds[MAT_EVENTS], observation, m, NULL);
  if (!p->ring) {
    err = -errno;
    goto fail;
  }
  p->reader.fd = ring_buffer__epoll_fd(p->ring);
  p->reader.cb = read_observations;
  if (uloop_fd_add(&p->reader, ULOOP_READ)) {
    err = -errno;
    goto fail;
  }

  err = bridger_nl_bpf_attach(m->proxy.ifindex, p->fds[MAT_UP],
                              BRIDGER_PRIO_MAT, false);
  if (err)
    goto fail;
  err = bridger_nl_bpf_attach(m->sta.ifindex, p->fds[MAT_DOWN],
                              BRIDGER_PRIO_MAT, true);
  if (!err)
    return 0;
  bridger_nl_bpf_detach(m->proxy.ifindex, BRIDGER_PRIO_MAT, false);
fail:
  D("MAT %s: cannot load path: %s\n", m->station, strerror(-err));
  release(p);
  return err;
}

int mat_path_publish(const struct mat *m) {
  struct mat_link link = {
      .sta = m->sta.ifindex,
      .tap = m->proxy.ifindex,
      .blocked = m->blocked,
  };
  memcpy(link.mac, m->radio, ETH_ALEN);
  return bpf_map_update_elem(m->path.fds[MAT_CONFIG], &config_key, &link,
                             BPF_ANY);
}

void mat_path_close(struct mat *m) {
  /* TC removal is asynchronous. Retire the redirect targets now. */
  struct mat_link inactive = {};
  int err = bpf_map_update_elem(m->path.fds[MAT_CONFIG], &config_key, &inactive,
                                BPF_ANY);
  if (err)
    D("MAT %s: cannot clear path: %s\n", m->station, strerror(-err));
  bridger_nl_bpf_detach(m->sta.ifindex, BRIDGER_PRIO_MAT, true);
  bridger_nl_bpf_detach(m->proxy.ifindex, BRIDGER_PRIO_MAT, false);
  release(&m->path);
}

int mat_path_bind(const struct mat *m, const uint8_t *addr,
                  const uint8_t *mac) {
  if (!mac)
    return bpf_delete_key(m->path.fds[MAT_BINDINGS], addr);

  struct mat_binding entry = {.activity = now_ms()};
  memcpy(entry.mac, mac, ETH_ALEN);
  return bpf_map_update_elem(m->path.fds[MAT_BINDINGS], addr, &entry, BPF_ANY);
}

uint64_t mat_path_activity(const struct mat *m, const uint8_t *addr) {
  struct mat_binding entry;

  if (bpf_map_lookup_elem(m->path.fds[MAT_BINDINGS], addr, &entry))
    return 0;
  return entry.activity;
}
