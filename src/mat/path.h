#pragma once

#include "mat-abi.h"

struct mat;

/* Private maps and ring per address domain. Closing the path retires its
 * queued records even if the next STA has the same ifindex. */
struct mat_path {
  struct bpf_object *obj;
  int config, bindings;
  struct ring_buffer *ring;
  struct uloop_fd reader;
};

int mat_path_open(struct mat *m);
int mat_path_publish(const struct mat *m);
void mat_path_close(struct mat *m);
/* NULL mac removes the entry. Activity is CLOCK_MONOTONIC milliseconds. */
int mat_path_bind(const struct mat *m, const uint8_t *addr, const uint8_t *mac);
uint64_t mat_path_activity(const struct mat *m, const uint8_t *addr);
