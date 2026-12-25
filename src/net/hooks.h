#pragma once

#include <stdbool.h>

struct device;
struct hook_state {
  bool clsact, attached;
};

void hooks_update(struct device *dev, bool enable);
int hooks_ensure_clsact(struct device *dev);
void hooks_cleanup_orphans(void);
void hooks_stop(void);
