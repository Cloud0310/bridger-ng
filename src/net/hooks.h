#pragma once

#include <stdbool.h>
#include <stdint.h>

struct device;
struct dev_ref;

enum hook_direction { PORT_INGRESS, BRIDGE_EGRESS, HOOK_COUNT };
enum hook_op {
  HOOK_SCAN,
  HOOK_PREPARE,
  HOOK_VERIFY,
  HOOK_ATTACH,
  HOOK_DETACH,
  HOOK_CHECK_CLSACT
};

struct hook_filter {
  uint32_t want, installed, unconfirmed;
  uint64_t retry;
};

/* One operation per device. The token, not a pointer into the movable
 * topology array, follows the request across asynchronous callbacks. */
struct hook_state {
  struct hook_filter filters[HOOK_COUNT];
  uint64_t token, retry;
  enum hook_op op;
  unsigned point, scanned;
  bool clsact;
};

void hooks_update(struct device *dev, bool enable);
int hooks_prepare(struct dev_ref ingress);
void hooks_stop(void);
void hooks_free(void);
bool hooks_busy(void);
