#pragma once

#include <libubox/blobmsg.h>

extern bool bridger_debug;
extern bool bridge_local_tx, bridge_local_rx;
int config_load(void);
bool config_blocked(const char *name, const char *bridge);
const char *config_upstream(const char *name);
void bridger_ubus_init(void);
void bridger_ubus_stop(void);

// Internal config/ubus interface. Input names and lists are borrowed.
struct client_bridge {
  const char *port, *bridge;
};

int config_set_blacklist(const char *name, struct blob_attr *devices);
int config_set_device(const char *name, const char *redirect,
                      const struct client_bridge *client);
void config_free(void);
