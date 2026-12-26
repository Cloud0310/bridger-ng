#include "bridger.h"
#include <fnmatch.h>
#include <uci_blob.h>

bool bridger_debug;
bool bridge_local_tx, bridge_local_rx;

enum { CFG_TX, CFG_RX, CFG_BLACKLIST, CFG_MAX };

static const struct blobmsg_policy policy[CFG_MAX] = {
    [CFG_TX] = {"bridge_local_tx", BLOBMSG_TYPE_BOOL},
    [CFG_RX] = {"bridge_local_rx", BLOBMSG_TYPE_BOOL},
    [CFG_BLACKLIST] = {"blacklist", BLOBMSG_TYPE_ARRAY},
};

static const struct uci_blob_param_list params = {
    .n_params = CFG_MAX,
    .params = policy,
};

struct config {
  struct blob_buf buf;
  struct blob_attr *tb[CFG_MAX];
};

static struct config active;

bool config_blocked(const char *name, const char *bridge) {
  struct blob_attr *cur;
  size_t rem;

  blobmsg_for_each_attr(cur, active.tb[CFG_BLACKLIST], rem) {
    const char *pattern = blobmsg_get_string(cur);
    if (!*pattern)
      continue;
    if (!fnmatch(pattern, name, 0) || (bridge && !fnmatch(pattern, bridge, 0)))
      return true;
  }
  return false;
}

static int config_read(struct uci_context *ctx, struct config *cfg) {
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

  if (blobmsg_buf_init(&cfg->buf))
    return -ENOMEM;
  if (!uci_to_blob(&cfg->buf, defaults, &params))
    return 0;
  return blobmsg_parse_attr(policy, CFG_MAX, cfg->tb, cfg->buf.head);
}

static void config_apply(struct config *cfg) {
  struct blob_attr **tb = cfg->tb;
  bool tx = !tb[CFG_TX] || blobmsg_get_bool(tb[CFG_TX]);
  bool rx = !tb[CFG_RX] || blobmsg_get_bool(tb[CFG_RX]);
  bool tx_changed = tx != bridge_local_tx;
  bool rx_changed = rx != bridge_local_rx;
  bool list_changed =
      !blob_attr_equal(active.tb[CFG_BLACKLIST], tb[CFG_BLACKLIST]);

  bridge_local_tx = tx;
  bridge_local_rx = rx;
  /* The parsed attributes point into the buffer. Transfer them together. */
  blob_buf_free(&active.buf);
  active = *cfg;

  if (tx_changed || rx_changed)
    flow_local_changed(tx_changed, rx_changed);
  if (tx_changed || list_changed)
    topology_config_changed();
}

int config_load(void) {
  struct config cfg = {};
  struct uci_context *ctx = uci_alloc_context();
  if (!ctx)
    return -ENOMEM;

  int err = config_read(ctx, &cfg);
  if (err)
    blob_buf_free(&cfg.buf);
  else
    config_apply(&cfg);
  uci_free_context(ctx);
  return err;
}

void config_free(void) { blob_buf_free(&active.buf); }
