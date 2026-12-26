#include "bridger.h"
#include <fnmatch.h>
#include <libubox/blobmsg.h>
#include <uci.h>

bool bridger_debug;
bool bridge_local_tx, bridge_local_rx;
static struct blob_buf base_blacklist;

struct base_config {
  bool tx, rx;
  struct blob_buf blacklist;
};

bool config_blocked(const char *name, const char *bridge) {
  struct blob_attr *cur;
  size_t rem;

  blobmsg_for_each_attr(cur, base_blacklist.head, rem) {
    const char *pattern = blobmsg_get_string(cur);
    if (!fnmatch(pattern, name, 0) || (bridge && !fnmatch(pattern, bridge, 0)))
      return true;
  }
  return false;
}

static bool read_switch(struct uci_context *ctx, struct uci_section *s,
                        const char *name, bool *enabled) {
  struct uci_option *o = uci_lookup_option(ctx, s, name);
  if (!o)
    return true;
  if (o->type != UCI_TYPE_STRING)
    return false;
  if (!strcmp(o->v.string, "1"))
    *enabled = true;
  else if (!strcmp(o->v.string, "0"))
    *enabled = false;
  else
    return false;
  return true;
}

static int read_base(struct uci_context *ctx, struct base_config *cfg) {
  struct uci_package *pkg = NULL;
  struct uci_section *defaults = NULL;
  struct uci_element *e;

  int err = uci_load(ctx, "bridger", &pkg);
  if (err) {
    uci_perror(ctx, "bridger-ng");
    switch (err) {
    case UCI_ERR_MEM:
      return -ENOMEM;
    case UCI_ERR_NOTFOUND:
      return -ENOENT;
    case UCI_ERR_IO:
      return -EIO;
    default:
      return -EINVAL;
    }
  }

  uci_foreach_element(&pkg->sections, e) {
    struct uci_section *s = uci_to_section(e);
    if (strcmp(s->type, "defaults"))
      continue;
    if (defaults)
      return -EINVAL;
    defaults = s;
  }
  if (!defaults)
    return 0;

  if (!read_switch(ctx, defaults, "bridge_local_tx", &cfg->tx) ||
      !read_switch(ctx, defaults, "bridge_local_rx", &cfg->rx))
    return -EINVAL;

  struct uci_option *o = uci_lookup_option(ctx, defaults, "blacklist");
  if (!o)
    return 0;
  if (o->type != UCI_TYPE_LIST)
    return -EINVAL;
  if (blob_buf_init(&cfg->blacklist, BLOBMSG_TYPE_ARRAY))
    return -ENOMEM;
  uci_foreach_element(&o->v.list, e) {
    if (!*e->name)
      return -EINVAL;
    if (blobmsg_add_string(&cfg->blacklist, NULL, e->name))
      return -ENOMEM;
  }
  return 0;
}

/* All validation and allocation precede publication. The pattern
 * list moves into the active config. */
static void config_apply(struct base_config *cfg) {
  bool tx_changed = cfg->tx != bridge_local_tx;
  bool rx_changed = cfg->rx != bridge_local_rx;
  bool list_changed =
      !blob_attr_equal(base_blacklist.head, cfg->blacklist.head);

  bridge_local_tx = cfg->tx;
  bridge_local_rx = cfg->rx;
  blob_buf_free(&base_blacklist);
  base_blacklist = cfg->blacklist;

  if (tx_changed || rx_changed)
    flow_local_changed(tx_changed, rx_changed);
  if (tx_changed || list_changed)
    topology_config_changed();
}

int config_load(void) {
  struct base_config cfg = {.tx = true, .rx = true};
  struct uci_context *ctx = uci_alloc_context();
  if (!ctx)
    return -ENOMEM;

  int err = read_base(ctx, &cfg);
  if (err)
    blob_buf_free(&cfg.blacklist);
  else
    config_apply(&cfg);
  uci_free_context(ctx);
  return err;
}

void config_free(void) { blob_buf_free(&base_blacklist); }
