#pragma once

#include <stdbool.h>

extern bool bridger_debug;
extern bool bridge_local_tx, bridge_local_rx;
int config_load(void);
bool config_blocked(const char *name, const char *bridge);
void config_free(void);
void bridger_ubus_init(void);
void bridger_ubus_stop(void);
