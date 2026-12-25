#include "bridger.h"
#include <libubus.h>

static struct ubus_auto_conn bus;

static bool valid_string(struct blob_attr *attr) {
  return blobmsg_type(attr) == BLOBMSG_TYPE_STRING &&
         strlen(blobmsg_get_string(attr)) + 1 == blobmsg_len(attr);
}

static bool valid_patterns(struct blob_attr *array) {
  struct blob_attr *attr;
  size_t rem;

  blobmsg_for_each_attr(attr, array,
                        rem) if (!blobmsg_check_attr_len(attr, false, rem) ||
                                 !valid_string(attr) ||
                                 !*blobmsg_get_string(attr)) return false;

  return rem == 0;
}

static int reply_status(int err) {
  switch (err) {
  case 0:
    return UBUS_STATUS_OK;
  case -EINVAL:
    return UBUS_STATUS_INVALID_ARGUMENT;
  case -ENOMEM:
    return UBUS_STATUS_NO_MEMORY;
  default:
    return UBUS_STATUS_SYSTEM_ERROR;
  }
}

static int reload(struct ubus_context *ctx, struct ubus_object *obj,
                  struct ubus_request_data *req, const char *method,
                  struct blob_attr *msg) {
  return reply_status(config_load());
}

enum { GROUP, DEVICES };
static const struct blobmsg_policy group_fields[] = {
    [GROUP] = {"name", BLOBMSG_TYPE_STRING},
    [DEVICES] = {"devices", BLOBMSG_TYPE_ARRAY},
};

static int set_group(struct ubus_context *ctx, struct ubus_object *obj,
                     struct ubus_request_data *req, const char *method,
                     struct blob_attr *msg) {
  struct blob_attr *attr, *devices = NULL;
  const char *name = NULL;
  size_t rem;

  /* A replacement must specify both fields exactly once. */
  blobmsg_for_each_attr(attr, msg, rem) {
    if (!blobmsg_check_attr_len(attr, true, rem) ||
        strlen(blobmsg_name(attr)) != blobmsg_namelen(blob_data(attr)))
      return UBUS_STATUS_INVALID_ARGUMENT;

    if (!name && !strcmp(blobmsg_name(attr), group_fields[GROUP].name) &&
        valid_string(attr)) {
      name = blobmsg_get_string(attr);
    } else if (!devices &&
               !strcmp(blobmsg_name(attr), group_fields[DEVICES].name) &&
               blobmsg_type(attr) == BLOBMSG_TYPE_ARRAY &&
               valid_patterns(attr)) {
      devices = attr;
    } else {
      return UBUS_STATUS_INVALID_ARGUMENT;
    }
  }
  if (rem || !name || !*name || !devices)
    return UBUS_STATUS_INVALID_ARGUMENT;
  return reply_status(config_set_blacklist(name, devices));
}

static const struct ubus_method methods[] = {
    UBUS_METHOD_NOARG("reload", reload),
    UBUS_METHOD("set_blacklist", set_group, group_fields),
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
