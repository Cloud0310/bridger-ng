#include "bridger.h"
#include <limits.h>

struct flow {
  struct flow_ref ref;
  struct decision d;
  bool retiring, software;
};

struct candidate {
  struct decision d;
  uint64_t src_query, dst_query;
};

static struct flow *slots;
static_assert(BRIDGER_OFFLOAD_FLOWS > 0 && BRIDGER_OFFLOAD_FLOWS % 64 == 0);
static uint64_t occupied[BRIDGER_OFFLOAD_FLOWS / 64];
static unsigned int capacity, used;

/* Discovery has its own budget. A pending index is never an offload ref. */
static uint32_t pending;
static struct candidate candidates[sizeof(pending) * CHAR_BIT];
static uint32_t generation;

static struct flow *next_flow(unsigned int i) {
  while (i < capacity) {
    uint64_t bits = occupied[i / 64] >> (i % 64);

    if (bits)
      return &slots[i + __builtin_ctzll(bits)];
    i = (i / 64 + 1) * 64;
  }
  return NULL;
}

#define for_each_flow(f)                                                       \
  for (struct flow *f = next_flow(0); f; f = next_flow(f->ref.slot + 1))

#define for_each_pending(c)                                                    \
  for (uint32_t bits = pending; bits; bits &= bits - 1)                        \
    for (struct candidate *c = &candidates[__builtin_ctz(bits)]; c; c = NULL)

static void discard(struct candidate *c) {
  pending &= ~(1U << (c - candidates));
}

static struct flow *resolve(struct flow_ref ref) {
  unsigned int i = ref.slot;

  if (i >= capacity || !(occupied[i / 64] & (1ULL << (i % 64))) ||
      !same_flow(slots[i].ref, ref))
    return NULL;
  return &slots[i];
}

const struct decision *flow_decision(struct flow_ref ref) {
  struct flow *f = resolve(ref);

  return f ? &f->d : NULL;
}

static struct flow *reserve(const struct decision *d) {
  for (unsigned int w = 0; w < ARRAY_SIZE(occupied); w++) {
    if (occupied[w] == UINT64_MAX)
      continue;

    unsigned int bit = __builtin_ctzll(~occupied[w]);
    unsigned int i = w * 64 + bit;

    if (i >= capacity) {
      unsigned int n = capacity ? capacity * 2 : 16;
      struct flow *p = realloc(slots, n * sizeof(*p));

      if (!p)
        break;
      slots = p;
      capacity = n;
    }
    occupied[w] |= 1ULL << bit;
    slots[i] = (struct flow){.ref = {i, ++generation}, .d = *d};
    used++;
    return &slots[i];
  }
  return NULL;
}

static void cleanup_retry(struct uloop_timeout *t);
static struct uloop_timeout cleanup = {.cb = cleanup_retry};

static void finish_retirement(struct flow *f) {
  if (f->software) {
    int err = bpf_remove(&f->d.key);

    if (err) {
      if (!cleanup.pending) {
        D("Flow removal: %s; retrying\n", strerror(-err));
        uloop_timeout_set(&cleanup, 100);
      }
      return;
    }
    f->software = false;
  }
  if (offload_busy(f->ref))
    return;

  occupied[f->ref.slot / 64] &= ~(1ULL << (f->ref.slot % 64));
  used--;
}

static void cleanup_retry(struct uloop_timeout *t) {
  for_each_flow(f) if (f->retiring && f->software) finish_retirement(f);
}

static void retire(struct flow *f) {
  if (f->retiring)
    return;
  f->retiring = true;
  if (f->software)
    offload_set(f->ref, NULL);
  finish_retirement(f);
}

void flow_hw_changed(struct flow_ref ref) {
  struct flow *f = resolve(ref);

  if (f && f->retiring)
    finish_retirement(f);
}

static bool depends_on(const struct decision *d, struct dev_ref ref) {
  return same_dev(d->bridge, ref) || same_dev(d->src, ref) ||
         same_dev(d->dst, ref);
}

void flow_invalidate(struct dev_ref ref) {
  /* An unanswered destination may refer to the old port instance.
   * Drop all waiters; late replies cannot match a new query token. */
  pending = 0;

  for_each_flow(f) if (depends_on(&f->d, ref)) retire(f);
}

void flow_local_changed(bool tx, bool rx) {
  /* The TX hook is detached asynchronously. Do not let a late FDB
   * reply consume a slot after TX is disabled.
   * RX uses the ordinary port hook; pending lookups decide at commit. */
  if (tx && !bridge_local_tx) {
    for_each_pending(c) if (c->d.key.path == PATH_TX) discard(c);
  }
  for_each_flow(f) if ((tx && f->d.key.path == PATH_TX) ||
                       (rx && f->d.key.path == PATH_PORT && f->d.local))
      retire(f);
}

void flow_flush(void) {
  pending = 0;
  for_each_flow(f) retire(f);
}

bool flow_busy(void) { return used || pending; }

void flow_stop(void) {
  uloop_timeout_cancel(&cleanup);
  free(slots);
  slots = NULL;
  capacity = used = pending = 0;
  memset(occupied, 0, sizeof(occupied));
}

static bool forwarding(const struct device *dev) {
  return dev->up && dev->carrier && !dev->blacklisted &&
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
      device_bridge(dst) != br || src->fixed || device_vid(src, key) != d->vid)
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
        (src != dst && device_same_switch(src, dst)) ||
        (dst->fixed && src != br && !same_dev(dst->upstream, src->id)))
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
  /* Revocation walks the table once. Outstanding withdrawals finish via
   * their own callbacks, not on subsequent link or VLAN changes. */
  if (!netlink_ready())
    return;

  for_each_flow(f) if (!f->retiring) offload_set(f->ref, &f->d);
}

static void commit(struct candidate *c) {
  /* Another reply may claim the last slot while this lookup is in flight. */
  struct flow *f = decide(&c->d) ? reserve(&c->d) : NULL;

  discard(c);
  if (!f)
    return;
  if (bpf_install(&f->d.key, &f->d.action)) {
    retire(f);
    return;
  }
  f->software = true;
  offload_set(f->ref, &f->d);
}

/* The waiters themselves are the in-flight index. Once the last one
 * disappears the token is no longer shareable, even before its ACK. */
static uint64_t waiting_for(const struct candidate *c, const uint8_t *mac) {
  if (c->src_query && !memcmp(mac, c->d.key.src, ETH_ALEN))
    return c->src_query;
  if (c->dst_query && !memcmp(mac, c->d.key.dest, ETH_ALEN))
    return c->dst_query;
  return 0;
}

void flow_candidate(const struct bridger_flow_key *key) {
  struct device *src, *br;
  uint64_t src_query = 0, dst_query = 0;
  int vid;

  if (!netlink_ready() || used == BRIDGER_OFFLOAD_FLOWS ||
      pending == UINT32_MAX || (key->src[0] | key->dest[0]) & 1 ||
      !memcmp(key->src, key->dest, ETH_ALEN) || key->path > PATH_TX ||
      (key->path == PATH_TX && !bridge_local_tx))
    return;

  src = device_get(key->ifindex);
  if (!src || src->bridge != (key->path == PATH_TX) || src->fixed ||
      src->blacklisted)
    return;
  br = device_bridge(src);
  if (!br || br->blacklisted)
    return;
  vid = device_vid(src, key);
  if (vid < 0)
    return;

  for_each_pending(other) {
    if (!memcmp(key, &other->d.key, sizeof(*key)))
      return;
    if (vid != other->d.vid || !same_dev(br->id, other->d.bridge))
      continue;
    if (src != br && !src_query)
      src_query = waiting_for(other, key->src);
    if (!dst_query)
      dst_query = waiting_for(other, key->dest);
  }
  for_each_flow(other) if (!memcmp(key, &other->d.key, sizeof(*key))) return;

  /* Bridge TX already identifies the local source. A port observation
   * alone cannot establish that Linux has learned the sender there. */
  if (src != br && !src_query) {
    src_query = fdb_query(br->id, vid, key->src);
    if (!src_query)
      return;
  }
  if (!dst_query) {
    dst_query = fdb_query(br->id, vid, key->dest);
    if (!dst_query)
      return;
  }

  /* netlink_submit() never completes inline. Publish only after both
   * endpoints are accounted for, so a failed lookup leaves no waiter. */
  unsigned int index = __builtin_ctz(~pending);

  candidates[index] = (struct candidate){
      .d = {.key = *key, .bridge = br->id, .src = src->id, .vid = vid},
      .src_query = src_query,
      .dst_query = dst_query,
  };
  pending |= 1U << index;
}

void flow_fdb_reply(uint64_t token, const struct fdb_result *r) {
  for_each_pending(c) {
    struct decision *d = &c->d;
    bool source = token == c->src_query;

    if (!source && token != c->dst_query)
      continue;
    if (!r || !same_dev(r->bridge, d->bridge) || r->vid != d->vid ||
        memcmp(r->mac, source ? d->key.src : d->key.dest, ETH_ALEN) ||
        (source && (r->local || !same_dev(r->port, d->src)))) {
      discard(c);
      continue;
    }

    if (source) {
      c->src_query = 0;
    } else {
      c->dst_query = 0;
      d->dst = r->port;
      d->local = r->local;
    }
    if (!c->src_query && !c->dst_query)
      commit(c);
  }
}

static bool invalidates(const struct fdb_result *r, const struct decision *d,
                        const struct candidate *waiting) {
  if (r->vid != d->vid || !same_dev(d->bridge, r->bridge))
    return false;

  if (d->key.path == PATH_PORT && !memcmp(r->mac, d->key.src, ETH_ALEN))
    return (waiting && waiting->src_query) || r->local ||
           !same_dev(d->src, r->port);
  if (!memcmp(r->mac, d->key.dest, ETH_ALEN))
    return (waiting && waiting->dst_query) || d->local != r->local ||
           !same_dev(d->dst, r->port);
  return false;
}

void flow_fdb_event(const struct fdb_result *r) {
  for_each_pending(c) if (invalidates(r, &c->d, c)) discard(c);
  for_each_flow(f) if (!f->retiring && invalidates(r, &f->d, NULL)) retire(f);
}
