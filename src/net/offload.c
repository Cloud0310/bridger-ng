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

struct rule {
  struct dev_ref ingress;
  uint32_t handle;
  uint16_t match_vid;
  bool user_port;
};

static struct rule rules[BRIDGER_OFFLOAD_FLOWS];
static uint64_t active_rules[BRIDGER_OFFLOAD_FLOWS / 64];
static uint64_t blocked_rules[BRIDGER_OFFLOAD_FLOWS / 64];
static uint32_t next_handle;

/* The bridge decision already checked forwarding, isolation and VLAN
 * membership. Submit that decision, not a prediction of driver support. */
static struct device *path(const struct decision *d, bool user_port) {
  if (d->action.kind != FLOW_REDIRECT || d->key.path != PATH_PORT)
    return NULL;

  struct device *br = device_resolve(d->bridge);
  struct device *in = device_resolve(d->src), *out = device_resolve(d->dst);
  if (!br || !in || !out)
    return NULL;

  if (in->dsa && !user_port) {
    struct device *cpu = device_get(in->lower_ifindex);
    if (cpu && cpu->up && cpu->carrier && !cpu->master_ifindex &&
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
  struct nlattr *opts, *actions, *act, *parms;

  bool pvid = !d->key.tag && r->match_vid;
  bool tagged = d->key.tag || pvid;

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
      nla_put_string(msg, TCA_ACT_KIND, "mirred"))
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

static int filter(const struct rule *r, const struct decision *d) {
  bool add = d != NULL;
  struct tcmsg tc = {
      .tcm_ifindex = r->ingress.ifindex,
      .tcm_handle = r->handle,
      .tcm_parent = INGRESS,
      .tcm_info = FILTER,
  };
  struct nl_msg *msg = nlmsg_alloc_simple(add ? RTM_NEWTFILTER : RTM_DELTFILTER,
                                          add ? NLM_F_CREATE | NLM_F_EXCL : 0);
  if (!msg)
    return -ENOMEM;
  if (nlmsg_append(msg, &tc, sizeof(tc), NLMSG_ALIGNTO) ||
      nla_put_u32(msg, TCA_CHAIN, 0) ||
      nla_put_string(msg, TCA_KIND, "flower") || (add && flower(msg, r, d))) {
    nlmsg_free(msg);
    return -ENOMEM;
  }
  return netlink_do(msg);
}

/* MTK keys on visible VID, not PVID or indev. Untagged and priority-tagged
 * VID 0 share a hardware parent even across different TC devices. */
static bool conflict(const struct rule *r, const struct decision *d,
                     unsigned int other) {
  if (r->match_vid != rules[other].match_vid)
    return false;
  const struct decision *o = flow_decision(other);
  return !memcmp(d->key.src, o->key.src, ETH_ALEN) &&
         !memcmp(d->key.dest, o->key.dest, ETH_ALEN);
}

static int install(unsigned int slot, const struct decision *d,
                   struct device *rx) {
  struct rule *r = &rules[slot];

  r->ingress = rx->id;
  r->match_vid = d->key.vid;
  /* Only the conduit sees the PVID stripped by DSA. device_vid() already
   * resolved it for untagged input on a VLAN-aware bridge. */
  if (!d->key.tag && d->vid && !same_dev(rx->id, d->src) &&
      device_resolve(d->src)->untag_bridge_pvid)
    r->match_vid = d->vid;

  for_each_flow_slot(i, w, active_rules[w]) {
    if (conflict(r, d, i)) {
      blocked_rules[slot / 64] |= flow_bit(slot);
      return 0;
    }
  }

  int err = hooks_ensure_clsact(rx);
  if (err)
    return err;
  if (!++next_handle)
    ++next_handle;
  r->handle = next_handle;
  err = filter(r, d);
  if (!err)
    active_rules[slot / 64] |= flow_bit(slot);
  return err;
}

static void try_install(unsigned int slot) {
  struct rule *r = &rules[slot];
  const struct decision *d = flow_decision(slot);
  struct device *rx = path(d, r->user_port);
  blocked_rules[slot / 64] &= ~flow_bit(slot);
  if (!rx)
    return;

  int err = install(slot, d, rx);
  /* Only a definite conduit rejection permits a second ADD. */
  if (!same_dev(rx->id, d->src) && (err == -EOPNOTSUPP || err == -EINVAL ||
                                    err == -ENODEV || err == -ENOENT)) {
    r->user_port = true;
    err = install(slot, d, device_resolve(d->src));
  }
  if (err)
    D("Flower install on %u: %s\n", r->ingress.ifindex, strerror(-err));
}

void offload_install(unsigned int slot) {
  rules[slot].user_port = false;
  try_install(slot);
}

void offload_remove(unsigned int slot) {
  blocked_rules[slot / 64] &= ~flow_bit(slot);
  if (!(active_rules[slot / 64] & flow_bit(slot)))
    return;

  const struct decision *d = flow_decision(slot);
  const struct rule *r = &rules[slot];
  int err = filter(r, NULL);
  if (err && err != -ENOENT && err != -ENODEV)
    D("Flower removal on %u: %s\n", r->ingress.ifindex, strerror(-err));
  active_rules[slot / 64] &= ~flow_bit(slot);
  if (!netlink_ready())
    return;

  for_each_flow_slot(i, w, blocked_rules[w]) {
    if (conflict(r, d, i))
      try_install(i);
  }
}

void offload_recheck(void) {
  for_each_flow_slot(i, w, active_rules[w] | blocked_rules[w]) {
    struct rule *r = &rules[i];
    struct device *rx = path(flow_decision(i), r->user_port);
    if (rx && same_dev(rx->id, r->ingress))
      continue;

    offload_remove(i);
    if (rx)
      offload_install(i);
  }
}

void offload_stop(void) {
  memset(active_rules, 0, sizeof(active_rules));
  memset(blocked_rules, 0, sizeof(blocked_rules));
}