#include "bridger.h"

static_assert(BRIDGER_OFFLOAD_FLOWS % 64 == 0);
static struct decision slots[BRIDGER_OFFLOAD_FLOWS];
static uint64_t active[BRIDGER_OFFLOAD_FLOWS / 64];
static unsigned int used, accelerated;

bool flow_active(void) { return used != 0; }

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
  if (slots[slot].kind != FLOW_PASS)
    accelerated--;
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
  used = accelerated = 0;
}

static bool forwarding(const struct device *dev) {
  return dev->up && dev->carrier && !dev->blacklisted && !dev->vlan_tunnel &&
         (dev->bridge || (dev->port_forwarding && !dev->locked));
}

/* Failure means the observations no longer describe this frame. Otherwise
 * the zero action is a cacheable decision to leave forwarding to Linux. */
static bool decide(const struct decision *d, struct bridger_offload_flow *out) {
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
  *out = action;
  return true;
}

void flow_recheck_offload(void) {
  if (netlink_ready())
    offload_recheck();
}

/* Only port sources were verified against the FDB. Both endpoints stay
 * valid until flow_fdb_event() retires the decision. */
static bool endpoint(const struct decision *d, const uint8_t *mac,
                     struct fdb_result *r) {
  if (d->key.path == PATH_PORT && !memcmp(mac, d->key.src, ETH_ALEN)) {
    r->port = d->src;
    r->local = false;
  } else if (!memcmp(mac, d->key.dest, ETH_ALEN)) {
    r->port = d->dst;
    r->local = d->local;
  } else {
    return false;
  }
  return true;
}

static unsigned int first_free_slot(void) {
  for (unsigned int w = 0; w < ARRAY_SIZE(active); w++)
    if (~active[w])
      return w * 64 + __builtin_ctzll(~active[w]);
  return ARRAY_SIZE(slots);
}

void flow_candidate(const struct bridger_flow_key *key) {
  struct fdb_result src_fdb, dst_fdb = {};
  unsigned int slot = ARRAY_SIZE(slots);
  bool full = used == ARRAY_SIZE(slots);

  if (accelerated == ARRAY_SIZE(slots) || !netlink_ready() ||
      key->vid >= VID_MASK || key->path > PATH_TX ||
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

  bool src_verified = src == br;
  for_each_flow_slot(i, w, active[w]) {
    const struct decision *f = &slots[i];
    if (!memcmp(key, &f->key, sizeof(*key)))
      return;
    /* Only a full table may trade a cached PASS for acceleration. */
    if (full && f->kind == FLOW_PASS)
      slot = i;

    if (f->vid != vid || !same_dev(f->bridge, br->id))
      continue;
    if (!src_verified && endpoint(f, key->src, &src_fdb))
      src_verified = !src_fdb.local && same_dev(src_fdb.port, src->id);
    if (!dst_fdb.port.ifindex)
      endpoint(f, key->dest, &dst_fdb);
  }
  if (!full)
    slot = first_free_slot();
  if (slot == ARRAY_SIZE(slots))
    return;

  if (!src_verified && (!fdb_query(br->id, vid, key->src, &src_fdb) ||
                        src_fdb.local || !same_dev(src_fdb.port, src->id)))
    return;
  if (!dst_fdb.port.ifindex && !fdb_query(br->id, vid, key->dest, &dst_fdb))
    return;
  /* Cached endpoints also need the barrier against queued FDB changes. */
  if (!netlink_notices_empty())
    return;

  struct decision d = {.key = *key,
                       .bridge = br->id,
                       .src = src->id,
                       .dst = dst_fdb.port,
                       .vid = vid,
                       .local = dst_fdb.local};
  struct bridger_offload_flow action = {};
  if (!decide(&d, &action))
    return;
  bool fast = action.kind != FLOW_PASS;
  if (full) {
    if (!fast)
      return;
    retire(slot);
  }
  bool saturated = fast && accelerated + 1 == ARRAY_SIZE(slots);
  if (bpf_install(&d.key, &action, saturated))
    return;
  d.kind = action.kind;
  d.out_vid = action.vid;
  d.out_tag = action.tag;
  slots[slot] = d;
  active[slot / 64] |= flow_bit(slot);
  used++;
  if (fast)
    accelerated++;
  if (d.kind == FLOW_REDIRECT)
    offload_install(slot);
}

void flow_fdb_event(const struct fdb_result *r) {
  for_each_flow_slot(i, w, active[w]) {
    const struct decision *d = &slots[i];
    struct fdb_result old;

    if (r->vid == d->vid && same_dev(d->bridge, r->bridge) &&
        endpoint(d, r->mac, &old) &&
        (old.local != r->local || !same_dev(old.port, r->port)))
      retire(i);
  }
}