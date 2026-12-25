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

/* A mistyped optional field must not act like an omission in a replacement. */
static bool decode(struct blob_attr *msg, const struct blobmsg_policy *policy,
                   size_t count, struct blob_attr **out) {
  struct blob_attr *attr;
  size_t rem, i;

  memset(out, 0, count * sizeof(*out));
  blobmsg_for_each_attr(attr, msg, rem) {
    if (!blobmsg_check_attr_len(attr, true, rem) ||
        strlen(blobmsg_name(attr)) != blobmsg_namelen(blob_data(attr)))
      return false;

    for (i = 0; i < count; i++)
      if (!strcmp(blobmsg_name(attr), policy[i].name))
        break;
    if (i == count || out[i] || blobmsg_type(attr) != (int)policy[i].type)
      return false;

    switch (policy[i].type) {
    case BLOBMSG_TYPE_STRING:
      if (!valid_string(attr))
        return false;
      break;
    case BLOBMSG_TYPE_ARRAY:
      if (!valid_patterns(attr))
        return false;
      break;
    default:
      break;
    }
    out[i] = attr;
  }

  return rem == 0;
}

static int reply_status(int err) {
  switch (err) {
  case 0:
    return UBUS_STATUS_OK;
  case -EINVAL:
    return UBUS_STATUS_INVALID_ARGUMENT;
  case -ENOMEM:
  case -ENOSPC:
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
  struct blob_attr *f[ARRAY_SIZE(group_fields)];

  if (!decode(msg, group_fields, ARRAY_SIZE(f), f) || !f[GROUP] ||
      !*blobmsg_get_string(f[GROUP]) || !f[DEVICES])
    return UBUS_STATUS_INVALID_ARGUMENT;

  return reply_status(
      config_set_blacklist(blobmsg_get_string(f[GROUP]), f[DEVICES]));
}

static bool decode_client(struct blob_attr *msg, struct client_bridge *client) {
  enum { PORT, BRIDGE };
  static const struct blobmsg_policy fields[] = {
      [PORT] = {"port", BLOBMSG_TYPE_STRING},
      [BRIDGE] = {"bridge", BLOBMSG_TYPE_STRING},
  };
  struct blob_attr *f[ARRAY_SIZE(fields)];

  if (!decode(msg, fields, ARRAY_SIZE(f), f))
    return false;

  /* Only an empty table requests deletion. */
  if (!f[PORT])
    return !f[BRIDGE];

  client->port = blobmsg_get_string(f[PORT]);
  client->bridge = f[BRIDGE] ? blobmsg_get_string(f[BRIDGE]) : "";
  return true;
}

enum { NAME, REDIRECT, CLIENT };
static const struct blobmsg_policy port_fields[] = {
    [NAME] = {"name", BLOBMSG_TYPE_STRING},
    [REDIRECT] = {"redirect", BLOBMSG_TYPE_STRING},
    [CLIENT] = {"client_bridge", BLOBMSG_TYPE_TABLE},
};

static int set_port(struct ubus_context *ctx, struct ubus_object *obj,
                    struct ubus_request_data *req, const char *method,
                    struct blob_attr *msg) {
  struct blob_attr *f[ARRAY_SIZE(port_fields)];
  struct client_bridge client = {};

  if (!decode(msg, port_fields, ARRAY_SIZE(f), f) || !f[NAME] ||
      (f[CLIENT] && !decode_client(f[CLIENT], &client)))
    return UBUS_STATUS_INVALID_ARGUMENT;

  return reply_status(config_set_device(blobmsg_get_string(f[NAME]),
                                        blobmsg_get_string(f[REDIRECT]),
                                        f[CLIENT] ? &client : NULL));
}

static int mat_status(struct ubus_context *ctx, struct ubus_object *obj,
                      struct ubus_request_data *req, const char *method,
                      struct blob_attr *msg) {
  struct blob_buf out = {};
  int status;

  if (blob_buf_init(&out, 0))
    return UBUS_STATUS_NO_MEMORY;
  bridger_mat_status(&out);
  status = ubus_send_reply(ctx, req, out.head);
  blob_buf_free(&out);
  return status;
}

static const struct ubus_method methods[] = {
    UBUS_METHOD_NOARG("reload", reload),
    UBUS_METHOD("set_blacklist", set_group, group_fields),
    UBUS_METHOD("set_device_config", set_port, port_fields),
    UBUS_METHOD_NOARG("mat_status", mat_status),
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
