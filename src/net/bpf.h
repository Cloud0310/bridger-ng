#pragma once
struct bpf_resource {
  const char *name;
  bool program;
};

/* The caller owns the returned descriptors, not the loading object. */
int bpf_load_fds(const char *path, const struct bpf_resource *resources,
                 int *fds, size_t count);
void bpf_close_fds(int *fds, size_t count);

/* An already absent flow, policy or MAT entry is retired. */
static inline int bpf_delete_key(int fd, const void *key) {
  int err = bpf_map_delete_elem(fd, key);

  return err == -ENOENT ? 0 : err;
}

/* The caller pairs init with stop even on partial startup. */
int bridger_bpf_init(void);
void bridger_bpf_stop(void);
int bpf_install(const struct bridger_flow_key *key,
                const struct bridger_offload_flow *action);
int bpf_remove(const struct bridger_flow_key *key);
int bpf_device(struct device *dev, bool removed);
