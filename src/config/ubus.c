#include "bridger.h"
#include <libubus.h>

static struct ubus_auto_conn bus;

static int reload(struct ubus_context *ctx, struct ubus_object *obj,
                  struct ubus_request_data *req, const char *method,
                  struct blob_attr *msg) {
  switch (config_load()) {
  case 0:
    return UBUS_STATUS_OK;
  case -EINVAL:
    return UBUS_STATUS_INVALID_ARGUMENT;
  case -ENOENT:
    return UBUS_STATUS_NOT_FOUND;
  case -ENOMEM:
    return UBUS_STATUS_NO_MEMORY;
  default:
    return UBUS_STATUS_SYSTEM_ERROR;
  }
}

static const struct ubus_method methods[] = {
    UBUS_METHOD_NOARG("reload", reload),
};

static void connected(struct ubus_context *ctx) {
  static struct ubus_object_type type = UBUS_OBJECT_TYPE("bridger", methods);
  static struct ubus_object service = {
      .name = "bridger",
      .type = &type,
      .methods = methods,
      .n_methods = ARRAY_SIZE(methods),
  };
  int err = ubus_add_object(ctx, &service);

  if (err)
    fprintf(stderr, "bridger-ng: ubus registration failed: %s\n",
            ubus_strerror(err));
}

void bridger_ubus_init(void) {
  bus.cb = connected;
  ubus_auto_connect(&bus);
}

void bridger_ubus_stop(void) { ubus_auto_shutdown(&bus); }
