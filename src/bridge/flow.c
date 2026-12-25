#include "bridger.h"

static_assert(BRIDGER_OFFLOAD_FLOWS % 64 == 0);
static struct decision slots[BRIDGER_OFFLOAD_FLOWS];
static uint64_t active[BRIDGER_OFFLOAD_FLOWS / 64];
static unsigned int used;

const struct decision *flow_decision(unsigned int slot) {
  if (slot >= ARRAY_SIZE(slots) || !(active[slot / 64] & flow_bit(slot)))
    return NULL;
  return &slots[slot];
}

static void retire(unsigned int slot) {
  /* Offload removal still needs this decision to unblock conflicting rules. */
  offload_remove(slot);
  int err = bpf_remove(&slots[slot].key);
  if (err)
    D("Flow removal: %s\n", strerror(-err));
  active[slot / 64] &= ~flow_bit(slot);
  used--;
}

void flow_invalidate(struct dev_ref ref) {
  for_each_flow_slot(i, w, active[w]) {
    const struct decision *d = &slots[i];
    if (same_dev(d->bridge, ref) || same_dev(d->src, ref) ||
        same_dev(d->dst, ref))
      retire(i);
  }
}

void flow_local_changed(bool tx, bool rx) {
  for_each_flow_slot(i, w, active[w]) {
    const struct decision *d = &slots[i];
    if ((tx && d->key.path == PATH_TX) ||
        (rx && d->key.path == PATH_PORT && d->local))
      retire(i);
  }
}

void flow_flush(void) {
  for_each_flow_slot(i, w, active[w]) { retire(i); }
}

void flow_stop(void) {
  memset(active, 0, sizeof(active));
  used = 0;
}

static bool forwarding(const struct device *dev) {
  return dev->up && dev->carrier && !dev->blacklisted && !dev->vlan_tunnel &&
         (dev->bridge || (dev->port_forwarding && !dev->locked));
}

/* Failure means the observations no longer describe this frame. Otherwise
 * the zero action is a cacheable decision to leave forwarding to Linux. */
static bool decide(struct decision *d) {
  const struct bridger_flow_key *key = &d->key;
  struct device *br = device_resolve(d->bridge);
  struct device *src = device_resolve(d->src);
  struct device *dst = device_resolve(d->dst);
  struct bridger_offload_flow action = {};

  if (!br || !src || !dst || !br->bridge || device_bridge(src) != br ||
      device_bridge(dst) != br || device_vid(src, key) != d->vid)
    return false;

  if (br->blacklisted || !br->up || !forwarding(src))
    return true;
  if (src == br && memcmp(key->src, br->addr, ETH_ALEN))
    return true;

  if (d->local) {
    if (src == br || !bridge_local_rx || memcmp(key->dest, br->addr, ETH_ALEN))
      return true;
    dst = br;
    action.kind = FLOW_LOCAL;
  } else {
    if ((src->isolated && dst->isolated) ||
        (src == dst && !src->hairpin_mode) ||
        (src != dst && device_same_switch(src, dst)))
      return true;
    action.kind = FLOW_REDIRECT;
  }

  if (!forwarding(dst) || device_output(dst, d->vid, key, &action) < 0)
    return true;
  action.target_port = dst->id.ifindex;
  d->action = action;
  return true;
}

void flow_recheck_offload(void) {
  if (netlink_ready())
    offload_recheck();
}

static unsigned int first_free_slot(void) {
  for (unsigned int w = 0; w < ARRAY_SIZE(active); w++)
    if (~active[w])
      return w * 64 + __builtin_ctzll(~active[w]);
  return ARRAY_SIZE(slots);
}

void flow_candidate(const struct bridger_flow_key *key) {
  struct fdb_result r;
  unsigned int slot = ARRAY_SIZE(slots);
  bool full = used == ARRAY_SIZE(slots);

  if (!netlink_ready() || key->vid >= VID_MASK || key->path > PATH_TX ||
      ((key->src[0] | key->dest[0]) & 1) ||
      !memcmp(key->src, key->dest, ETH_ALEN) ||
      (key->path == PATH_TX && !bridge_local_tx))
    return;

  struct device *src = device_get(key->ifindex);
  if (!src || src->bridge != (key->path == PATH_TX) || src->blacklisted)
    return;
  struct device *br = device_bridge(src);
  if (!br || br->blacklisted)
    return;
  int vid = device_vid(src, key);
  if (vid < 0)
    return;

  for_each_flow_slot(i, w, active[w]) {
    const struct decision *f = &slots[i];
    if (!memcmp(key, &f->key, sizeof(*key)))
      return;
    /* Only a full table may trade a cached PASS for acceleration. */
    if (full && f->action.kind == FLOW_PASS)
      slot = i;
  }
  if (!full)
    slot = first_free_slot();
  if (slot == ARRAY_SIZE(slots))
    return;

  /* Bridge TX already identifies the local source. */
  if (src != br && (!fdb_query(br->id, vid, key->src, &r) || r.local ||
                    !same_dev(r.port, src->id)))
    return;
  if (!fdb_query(br->id, vid, key->dest, &r) || !netlink_notices_empty())
    return;

  struct decision d = {.key = *key,
                       .bridge = br->id,
                       .src = src->id,
                       .dst = r.port,
                       .vid = vid,
                       .local = r.local};
  if (!decide(&d))
    return;
  if (full) {
    if (d.action.kind == FLOW_PASS)
      return;
    retire(slot);
  }
  if (bpf_install(&d.key, &d.action))
    return;
  slots[slot] = d;
  active[slot / 64] |= flow_bit(slot);
  used++;
  if (d.action.kind == FLOW_REDIRECT)
    offload_install(slot);
}

void flow_fdb_event(const struct fdb_result *r) {
  for_each_flow_slot(i, w, active[w]) {
    const struct decision *d = &slots[i];

    if (r->vid != d->vid || !same_dev(d->bridge, r->bridge))
      continue;
    if (d->key.path == PATH_PORT && !memcmp(r->mac, d->key.src, ETH_ALEN)) {
      if (r->local || !same_dev(d->src, r->port))
        retire(i);
    } else if (!memcmp(r->mac, d->key.dest, ETH_ALEN) &&
               (d->local != r->local || !same_dev(d->dst, r->port))) {
      retire(i);
    }
  }
}
