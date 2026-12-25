#pragma once

#include "mat-abi.h"

struct mat;

enum { MAT_CONFIG, MAT_BINDINGS, MAT_EVENTS, MAT_UP, MAT_DOWN, MAT_FDS };

/* Private maps and ring per address domain. Closing the path retires its
 * queued records even if the next STA has the same ifindex. */
struct mat_path {
  int fds[MAT_FDS];
  struct ring_buffer *ring;
  struct uloop_fd reader;
};

int mat_path_open(struct mat *m);
int mat_path_publish(const struct mat *m);
void mat_path_close(struct mat *m);
/* NULL mac removes the entry. Activity is CLOCK_MONOTONIC milliseconds. */
int mat_path_bind(const struct mat *m, const uint8_t *addr, const uint8_t *mac);
uint64_t mat_path_activity(const struct mat *m, const uint8_t *addr);
