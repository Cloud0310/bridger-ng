#include "bridger.h"

#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_mirred.h>
#include <linux/tc_act/tc_vlan.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

#define INGRESS TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)
#define FILTER TC_H_MAKE((uint32_t)BRIDGER_PRIO_OFFLOAD << 16, htons(ETH_P_ALL))

/* The TC handle is the nonzero low word of an installation identity.
 * The complete identity lives on the redirect, not in a shared priority. */
static const char owner[8] = "bridger\1";
struct cookie {
  char owner[sizeof(owner)];
  uint64_t id;
};
static_assert(sizeof(struct cookie) == 16 &&
              sizeof(struct cookie) <= TC_COOKIE_MAX_SIZE);

enum operation { NONE, ADD, VERIFY, DELETE };

struct rule {
  struct flow_ref ref;
  /* Keep the actual TC location until removal. A replacement resolves
   * the current path from the flow, not from this old installation. */
  struct dev_ref ingress;
  uint64_t id, token;
  uint32_t queried_generation;
  uint16_t match_vid; /* Retain the PPE key until removal is confirmed. */
  enum operation pending;
  bool retire, replace, retry, blocked, user_port;
};

/* During recovery software forwarding continues, but no new Flower is
 * installed. An orphan can borrow any free index without owning a flow. */
enum { LIMIT = BRIDGER_OFFLOAD_FLOWS };
static struct rule *rules[LIMIT];
static unsigned recovering;
static uint64_t next_id, next_token;
static void drive(unsigned slot);
static void complete(uint64_t token, int error, struct nlmsghdr *reply);

/* The bridge decision already checked forwarding, isolation and VLAN
 * membership. Submit that decision, not a prediction of driver support. */
static struct device *path(const struct decision *d, bool user_port) {
  if (d->action.kind != FLOW_REDIRECT || d->key.path != PATH_PORT)
    return NULL;

  struct device *br = device_resolve(d->bridge);
  struct device *in = device_resolve(d->src), *out = device_resolve(d->dst);
  if (!br || !in || !out || in->fixed || out->fixed ||
      mat_station_for(in) || mat_station_for(out))
    return NULL;

  if (in->dsa && !user_port) {
    struct device *cpu = device_get(in->lower_ifindex);
    if (cpu && cpu->up && cpu->carrier && !cpu->master_ifindex && !cpu->fixed &&
        !cpu->blacklisted)
      return cpu;
  }
  return in;
}

static int vlan_action(struct nl_msg *msg, int index, int op, uint16_t vid) {
  struct tc_vlan vlan = {.action = TC_ACT_PIPE, .v_action = op};
  struct nlattr *act = nla_nest_start(msg, index);
  if (!act || nla_put_string(msg, TCA_ACT_KIND, "vlan"))
    return -ENOMEM;
  struct nlattr *opts = nla_nest_start(msg, TCA_ACT_OPTIONS);
  if (!opts || nla_put(msg, TCA_VLAN_PARMS, sizeof(vlan), &vlan))
    return -ENOMEM;
  if (op != TCA_VLAN_ACT_POP &&
      (nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_ID, vid) ||
       nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_PROTOCOL, htons(ETH_P_8021Q))))
    return -ENOMEM;
  nla_nest_end(msg, opts);
  nla_nest_end(msg, act);
  return 0;
}

static int flower(struct nl_msg *msg, const struct rule *r,
                  const struct decision *d) {
  const char *name = device_resolve(r->ingress)->ifname;
  const struct tc_mirred redirect = {
      .action = TC_ACT_STOLEN,
      .eaction = TCA_EGRESS_REDIR,
      .ifindex = d->dst.ifindex,
  };
  struct cookie cookie = {.id = r->id};
  struct nlattr *opts, *actions, *act, *parms;

  bool pvid = !d->key.tag && r->match_vid;
  bool tagged = d->key.tag || pvid;

  memcpy(cookie.owner, owner, sizeof(owner));
  opts = nla_nest_start(msg, TCA_OPTIONS);
  if (!opts || nla_put_u32(msg, TCA_FLOWER_FLAGS, TCA_CLS_FLAGS_SKIP_SW) ||
      nla_put_string(msg, TCA_FLOWER_INDEV, name) ||
      nla_put_u8(msg, TCA_FLOWER_KEY_NUM_OF_VLANS, tagged) ||
      (tagged &&
       (nla_put_u16(msg, TCA_FLOWER_KEY_ETH_TYPE, htons(ETH_P_8021Q)) ||
        nla_put_u16(msg, TCA_FLOWER_KEY_VLAN_ID, r->match_vid))) ||
      nla_put(msg, TCA_FLOWER_KEY_ETH_SRC, ETH_ALEN, d->key.src) ||
      nla_put(msg, TCA_FLOWER_KEY_ETH_DST, ETH_ALEN, d->key.dest))
    return -ENOMEM;

  int index = 1;
  actions = nla_nest_start(msg, TCA_FLOWER_ACT);
  if (!actions)
    return -ENOMEM;
  /* Always strip a switch-added PVID, even before a user-port PUSH. */
  if ((pvid || (d->key.tag && !d->action.tag)) &&
      vlan_action(msg, index++, TCA_VLAN_ACT_POP, 0))
    return -ENOMEM;
  if (d->action.tag) {
    /* MODIFY preserves priority for real tagged input. MTK builds output
     * encapsulation from actions, so always express the output VID. */
    int op = d->key.tag ? TCA_VLAN_ACT_MODIFY : TCA_VLAN_ACT_PUSH;
    if (vlan_action(msg, index++, op, d->action.vid))
      return -ENOMEM;
  }
  if (!(act = nla_nest_start(msg, index)) ||
      nla_put_string(msg, TCA_ACT_KIND, "mirred") ||
      nla_put(msg, TCA_ACT_COOKIE, sizeof(cookie), &cookie))
    return -ENOMEM;
  parms = nla_nest_start(msg, TCA_ACT_OPTIONS);
  if (!parms || nla_put(msg, TCA_MIRRED_PARMS, sizeof(redirect), &redirect))
    return -ENOMEM;
  nla_nest_end(msg, parms);
  nla_nest_end(msg, act);
  nla_nest_end(msg, actions);
  nla_nest_end(msg, opts);
  return 0;
}

static uint32_t generation(uint32_t ifindex) {
  struct device *dev = device_get(ifindex);

  return dev ? dev->id.generation : 0;
}

static int submit(unsigned slot, enum operation op,
                  const struct decision *add) {
  struct rule *r = rules[slot];
  struct tcmsg tc = {
      .tcm_ifindex = r->ingress.ifindex,
      .tcm_handle = (uint32_t)r->id,
      .tcm_parent = INGRESS,
      .tcm_info = FILTER,
  };
  int cmd = RTM_GETTFILTER, flags = 0;
  enum request_kind kind = REQ_QUERY;
  struct nl_msg *msg;
  int err;

  if (op == ADD) {
    cmd = RTM_NEWTFILTER;
    flags |= NLM_F_CREATE | NLM_F_EXCL;
    kind = REQ_WRITE;
  } else if (op == DELETE) {
    cmd = RTM_DELTFILTER;
    kind = REQ_CLEANUP;
  } else {
    if (r->retire)
      kind = REQ_CLEANUP_QUERY;
    r->queried_generation = generation(r->ingress.ifindex);
  }
  msg = nlmsg_alloc_simple(cmd, flags);
  if (!msg)
    return -ENOMEM;
  if (nlmsg_append(msg, &tc, sizeof(tc), NLMSG_ALIGNTO) ||
      nla_put_u32(msg, TCA_CHAIN, 0) ||
      nla_put_string(msg, TCA_KIND, "flower") ||
      (op == ADD && flower(msg, r, add))) {
    nlmsg_free(msg);
    return -ENOMEM;
  }

  r->token = ++next_token * ARRAY_SIZE(rules) + slot;
  err = netlink_submit(msg, kind, complete, r->token);
  if (!err)
    r->pending = op;
  return err;
}

static struct nlattr *child(struct nlattr *a, int type) {
  return a ? nla_find(nla_data(a), nla_len(a), type) : NULL;
}

/* A foreign action means our installation is absent. A malformed or
 * unrelated reply never authorizes deletion or releases a slot. */
static int inspect(struct nlmsghdr *msg, const struct rule *r,
                   struct cookie *cookie) {
  struct nlattr *tc[TCA_MAX + 1], *act, *attr;
  struct tcmsg *t;

  if (!msg || msg->nlmsg_type != RTM_NEWTFILTER ||
      nlmsg_parse(msg, sizeof(*t), tc, TCA_MAX, NULL))
    return -EPROTO;
  t = nlmsg_data(msg);
  if (t->tcm_ifindex <= 0 || !t->tcm_handle || t->tcm_parent != INGRESS ||
      t->tcm_info != FILTER || !tc[TCA_KIND] ||
      nla_strcmp(tc[TCA_KIND], "flower") || !tc[TCA_CHAIN] ||
      nla_len(tc[TCA_CHAIN]) != sizeof(uint32_t) ||
      nla_get_u32(tc[TCA_CHAIN]) || !tc[TCA_OPTIONS] ||
      (r && ((uint32_t)t->tcm_ifindex != r->ingress.ifindex ||
             t->tcm_handle != (uint32_t)r->id)))
    return -EPROTO;
  struct nlattr *actions = child(tc[TCA_OPTIONS], TCA_FLOWER_ACT);
  act = child(actions, 1);
  struct nlattr *kind = child(act, TCA_ACT_KIND);
  /* A switch PVID POP and an output PUSH can precede the redirect. */
  for (int i = 2; i <= 3 && kind && !nla_strcmp(kind, "vlan"); i++) {
    act = child(actions, i);
    kind = child(act, TCA_ACT_KIND);
  }
  attr = child(act, TCA_ACT_COOKIE);
  if (!kind || nla_strcmp(kind, "mirred") || !attr ||
      nla_len(attr) != sizeof(*cookie))
    return -ENOENT;
  memcpy(cookie, nla_data(attr), sizeof(*cookie));
  if (memcmp(cookie->owner, owner, sizeof(owner)) ||
      (uint32_t)cookie->id != t->tcm_handle || (r && cookie->id != r->id))
    return -ENOENT;
  return 0;
}

static void tick(struct uloop_timeout *timer) {
  for (unsigned i = 0; i < ARRAY_SIZE(rules); i++)
    if (rules[i] && rules[i]->retry)
      drive(i);
}

static struct uloop_timeout retry_timer = {.cb = tick};

static void later(struct rule *r) {
  r->retry = true;
  if (!retry_timer.pending)
    uloop_timeout_set(&retry_timer, 100);
}

static void drop(unsigned slot) {
  free(rules[slot]);
  rules[slot] = NULL;
}

/* Duplicate bridge parents replace each other in the PPE, even across
 * different TC devices. Wait for confirmed removal, never stack them. */
static bool conflict(const struct bridger_flow_key *key, uint16_t match_vid) {
  for (unsigned i = 0; i < ARRAY_SIZE(rules); i++) {
    struct rule *other = rules[i];

    if (!other || !other->id)
      continue;
    /* Retiring slots keep their decision. An orphan has no known key. */
    const struct decision *d = flow_decision(other->ref);
    /* MTK keys on visible VID, not PVID or indev. Untagged and
     * priority-tagged VID 0 still share one hardware parent. */
    if (!d || (other->match_vid == match_vid &&
               !memcmp(d->key.src, key->src, ETH_ALEN) &&
               !memcmp(d->key.dest, key->dest, ETH_ALEN)))
      return true;
  }
  return false;
}

/* Called only in the same turn as a successful path() check. */
static void install(unsigned slot, const struct decision *d) {
  struct rule *r = rules[slot];
  int err;

  r->retry = false;
  r->match_vid = d->key.vid;
  /* Only the conduit sees the PVID stripped by DSA. device_vid() already
   * resolved it for untagged input on a VLAN-aware bridge. */
  if (!d->key.tag && d->vid && !same_dev(r->ingress, d->src) &&
      device_resolve(d->src)->untag_bridge_pvid)
    r->match_vid = d->vid;
  r->blocked = conflict(&d->key, r->match_vid);
  if (r->blocked)
    return;

  err = hooks_prepare(r->ingress.ifindex);
  if (!err) {
    if (!next_id)
      next_id = (now_ms() << 16) | (uint16_t)getpid();
    do {
      r->id = ++next_id;
    } while (!(uint32_t)r->id);
    err = submit(slot, ADD, d);
    if (!err)
      return;
    r->id = 0; /* not accepted by netlink */
  }
  if (err == -EAGAIN || err == -ENOMEM || err == -ENOBUFS)
    later(r);
  else
    drop(slot);
}

static void drive(unsigned slot) {
  struct rule *r = rules[slot];

  if (r->id) {
    /* Lost ACK, failed delete or inherited installation. */
    r->retry = false;
    if (submit(slot, VERIFY, NULL))
      later(r);
    return;
  }

  const struct decision *d = flow_decision(r->ref);
  struct device *rx = d ? path(d, r->user_port) : NULL;
  if (recovering || !rx || !netlink_ready()) {
    drop(slot);
    return;
  }
  r->ingress = rx->id;
  install(slot, d);
}

static void absent(unsigned slot) {
  struct rule *r = rules[slot];
  struct flow_ref ref = r->ref;

  if (ref.slot == LIMIT) {
    drop(slot);
    if (!--recovering)
      flow_recheck_offload();
    return;
  }
  if (r->replace) {
    r->id = 0;
    r->retire = r->replace = false;
    drive(slot);
  } else {
    drop(slot);
  }
  for (unsigned i = 0; i < LIMIT; i++)
    if (rules[i] && rules[i]->blocked)
      later(rules[i]);
  flow_hw_changed(ref);
}

static void complete(uint64_t token, int error, struct nlmsghdr *reply) {
  unsigned slot = token % ARRAY_SIZE(rules);
  struct rule *r = rules[slot];
  struct cookie cookie;
  enum operation op;

  if (!r || r->token != token)
    return;
  op = r->pending;
  r->pending = NONE;
  switch (op) {
  case ADD:
    if (!error && !r->retire)
      return;
    if (error == -EOPNOTSUPP || error == -EINVAL || error == -ENODEV ||
        error == -ENOENT) {
      /* Only a definite rejection permits another ADD. Never
       * duplicate a possibly installed rule after a lost ACK. */
      const struct decision *d = flow_decision(r->ref);
      if (!r->retire && d && !same_dev(r->ingress, d->src)) {
        r->user_port = true;
        r->replace = true;
      }
      absent(slot);
      return;
    }
    /* Late success, ambiguous failure or collision: GET before
     * adoption or cleanup. Never infer ownership from a handle. */
    drive(slot);
    return;
  case DELETE:
    if (!error || error == -ENOENT || error == -ENODEV)
      absent(slot);
    else
      later(r); /* verify again before retrying a delete */
    return;
  case VERIFY:
    if (r->queried_generation != generation(r->ingress.ifindex))
      error = -ESTALE;
    else if (!error)
      error = inspect(reply, r, &cookie);
    /* tc_get_tfilter also reports EINVAL for an absent chain or
     * a different classifier kind at this priority. */
    if (error == -ENOENT || error == -ENODEV || error == -EINVAL) {
      absent(slot);
      return;
    }
    if (error) {
      later(r);
      return;
    }
    if (r->retire && submit(slot, DELETE, NULL))
      later(r);
    return;
  case NONE:
    return;
  }
}

void offload_set(struct flow_ref ref, const struct decision *d) {
  struct rule *r = rules[ref.slot];

  if (r && !same_flow(r->ref, ref))
    return;
  if (!r && (!d || recovering))
    return;

  struct device *rx = d && netlink_ready() ? path(d, r && r->user_port) : NULL;
  if (r && !r->retire && rx && same_dev(rx->id, r->ingress))
    return;
  if (r && r->id) {
    r->replace = rx != NULL;
    if (r->retire)
      return;
    r->retire = true;
    if (r->pending || r->retry)
      return;

    /* A settled rule on the same device owns its reserved handle.
     * Late ADD completions still take the verification path. */
    bool direct = (stopping || netlink_ready()) && device_resolve(r->ingress);
    if (submit(ref.slot, direct ? DELETE : VERIFY, NULL))
      later(r);
    return;
  }

  if (!rx || recovering) {
    if (r)
      drop(ref.slot);
    return;
  }
  if (!r) {
    r = calloc(1, sizeof(*r));
    if (!r)
      return;
    rules[ref.slot] = r;
    r->ref = ref;
  }
  r->ingress = rx->id;
  install(ref.slot, d);
}

bool offload_busy(struct flow_ref ref) {
  struct rule *r = rules[ref.slot];

  return r && same_flow(r->ref, ref) && r->id;
}

void offload_observe(struct nlmsghdr *msg) {
  struct cookie cookie;
  unsigned slot = LIMIT;

  if (inspect(msg, NULL, &cookie))
    return;
  struct tcmsg *tc = nlmsg_data(msg);
  for (unsigned i = 0; i < LIMIT; i++) {
    struct rule *r = rules[i];
    if (r && r->id == cookie.id &&
        r->ingress.ifindex == (uint32_t)tc->tcm_ifindex)
      return;
    /* A deferred ADD has not touched TC. Reconsider it after cleanup. */
    if (!r || !r->id)
      slot = i;
  }
  struct rule *r;
  if (slot == LIMIT || !(r = calloc(1, sizeof(*r)))) {
    D("Cannot track orphan flower on %d\n", tc->tcm_ifindex);
    netlink_resync();
    return;
  }
  drop(slot);
  rules[slot] = r;
  r->ref.slot = LIMIT;
  r->ingress.ifindex = tc->tcm_ifindex;
  r->id = cookie.id;
  r->retire = true;
  recovering++;
  drive(slot);
}

bool offload_pending(void) {
  for (unsigned i = 0; i < ARRAY_SIZE(rules); i++)
    if (rules[i])
      return true;
  return false;
}

void offload_stop(void) {
  /* flow_flush() initiated withdrawals; netlink_stop() has now
   * delivered or cancelled every request, including orphan cleanup. */
  uloop_timeout_cancel(&retry_timer);
  for (unsigned i = 0; i < LIMIT; i++)
    drop(i);
  recovering = 0;
}
