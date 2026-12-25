#include "bridger.h"
#include <fnmatch.h>
#include <uci.h>

bool bridger_debug;
bool bridge_local_tx, bridge_local_rx;
static struct blob_buf base_blacklist;

struct base_config {
  bool tx, rx;
  struct blob_buf blacklist;
};

static struct blacklist {
  char *name;
  struct blob_attr *devices;
} *named;
static size_t n_named;

/* Topology resolves names to current instances, never the other way around. */
static struct redirect {
  char name[IFNAMSIZ], upstream[IFNAMSIZ];
} redirects[BRIDGER_POLICY_PORTS];
static size_t n_redirects;

static bool matches(struct blob_attr *list, const char *name,
                    const char *bridge) {
  struct blob_attr *cur;
  size_t rem;

  blobmsg_for_each_attr(cur, list, rem) {
    const char *pattern = blobmsg_get_string(cur);

    if (!fnmatch(pattern, name, 0) || (bridge && !fnmatch(pattern, bridge, 0)))
      return true;
  }

  return false;
}

bool config_blocked(const char *name, const char *bridge) {
  if (matches(base_blacklist.head, name, bridge))
    return true;
  for (size_t i = 0; i < n_named; i++)
    if (matches(named[i].devices, name, bridge))
      return true;

  return false;
}

static bool valid_ifname(const char *name) {
  return name && *name && strlen(name) < IFNAMSIZ && strcmp(name, ".") &&
         strcmp(name, "..") && !strpbrk(name, "/: \t\n\r\v\f");
}

static bool read_switch(struct uci_context *ctx, struct uci_section *s,
                        const char *name, bool *enabled) {
  struct uci_option *o = uci_lookup_option(ctx, s, name);
  if (!o)
    return true;
  if (o->type != UCI_TYPE_STRING)
    return false;

  const char *v = o->v.string;
  if (!strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true") ||
      !strcmp(v, "yes") || !strcmp(v, "enabled"))
    *enabled = true;
  else if (!strcmp(v, "0") || !strcmp(v, "off") || !strcmp(v, "false") ||
           !strcmp(v, "no") || !strcmp(v, "disabled"))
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
    return err == UCI_ERR_MEM ? -ENOMEM : -EINVAL;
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
    topology_config_changed(tx_changed);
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

int config_set_blacklist(const char *name, struct blob_attr *devices) {
  size_t i;

  for (i = 0; i < n_named; i++)
    if (!strcmp(named[i].name, name))
      break;

  if (!blobmsg_len(devices)) {
    if (i == n_named)
      return 0;
    free(named[i].name);
    free(named[i].devices);
    named[i] = named[--n_named];
  } else if (i == n_named) {
    struct blacklist entry = {strdup(name), blob_memdup(devices)};
    struct blacklist *p = NULL;

    if (entry.name && entry.devices)
      p = reallocarray(named, i + 1, sizeof(*p));
    if (!p) {
      free(entry.name);
      free(entry.devices);
      return -ENOMEM;
    }
    named = p;
    named[n_named++] = entry;
  } else {
    struct blob_attr *copy;

    if (blob_attr_equal(named[i].devices, devices))
      return 0;
    copy = blob_memdup(devices);
    if (!copy)
      return -ENOMEM;
    free(named[i].devices);
    named[i].devices = copy;
  }

  topology_config_changed(false);
  return 0;
}

static size_t redirect_index(const char *name) {
  for (size_t i = 0; i < n_redirects; i++)
    if (!strcmp(redirects[i].name, name))
      return i;

  return n_redirects;
}

const char *config_upstream(const char *name) {
  size_t i = redirect_index(name);

  return i < n_redirects ? redirects[i].upstream : NULL;
}

int config_set_device(const char *name, const char *redirect,
                      const struct client_bridge *client) {
  size_t i;

  if (!valid_ifname(name) ||
      (redirect && (!valid_ifname(redirect) || !strcmp(name, redirect))))
    return -EINVAL;

  /* Check policy capacity before MAT. Nothing may fail after MAT succeeds. */
  i = redirect_index(name);
  if (redirect && i == ARRAY_SIZE(redirects))
    return -ENOSPC;

  if (client && client->port) {
    const char *port = client->port, *bridge = client->bridge;

    /* MAT binds literal names. TUNSETIFF may expand a %d template. */
    if (!valid_ifname(port) || !strcmp(port, name) || strchr(name, '%') ||
        strchr(port, '%'))
      return -EINVAL;
    if (*bridge && (!valid_ifname(bridge) || strchr(bridge, '%') ||
                    !strcmp(bridge, name) || !strcmp(bridge, port)))
      return -EINVAL;
    int err = bridger_mat_set(name, port, bridge);
    if (err)
      return err;
  } else if (client) {
    bridger_mat_delete(name);
  }

  /* MAT owns its TAP lifetime; link events publish the new proxy.
   * Name alone clears the redirect; a MAT-only request leaves it intact. */
  if (redirect) {
    if (i == n_redirects) {
      strcpy(redirects[i].name, name);
      n_redirects++;
    } else if (!strcmp(redirects[i].upstream, redirect)) {
      return 0;
    }
    strcpy(redirects[i].upstream, redirect);
  } else {
    if (client || i == n_redirects)
      return 0;
    redirects[i] = redirects[--n_redirects];
  }

  topology_config_changed(false);
  return 0;
}

void config_free(void) {
  for (size_t i = 0; i < n_named; i++) {
    free(named[i].name);
    free(named[i].devices);
  }
  free(named);
  named = NULL;
  n_named = n_redirects = 0;
  blob_buf_free(&base_blacklist);
}
