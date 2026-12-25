/* A clsact is shared; chain 0 prios 0xbb00 (BPF) and 0xbb03 (Flower) are
 * reserved exclusively for bridger. */
#include "bridger.h"
#include <arpa/inet.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

#define FILTER_HANDLE 0x627267
#define FILTER_NAME "bridger:tc"
#define CLSACT_HANDLE TC_H_MAKE(TC_H_CLSACT, 0)
#define INGRESS TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)
#define EGRESS TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS)

static struct nl_msg *tc_message(int type, int flags, struct tcmsg *tc,
                                 const char *kind) {
  struct nl_msg *msg = nlmsg_alloc_simple(type, flags);
  if (!msg)
    return NULL;
  if (nlmsg_append(msg, tc, sizeof(*tc), NLMSG_ALIGNTO) ||
      (kind && nla_put_string(msg, TCA_KIND, kind))) {
    nlmsg_free(msg);
    return NULL;
  }
  return msg;
}

int hooks_ensure_clsact(struct device *dev) {
  struct tcmsg tc = {
      .tcm_ifindex = dev->id.ifindex,
      .tcm_parent = TC_H_CLSACT,
      .tcm_handle = CLSACT_HANDLE,
  };

  if (dev->hooks.clsact)
    return 0;
  struct nl_msg *msg =
      tc_message(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL, &tc, "clsact");
  if (!msg)
    return -ENOMEM;
  int err = netlink_do(msg);
  if (err == -EEXIST)
    err = 0;
  dev->hooks.clsact = !err;
  return err;
}

static void delete_filter(struct tcmsg *tc, const char *kind, bool cleanup) {
  struct nl_msg *msg = tc_message(RTM_DELTFILTER, 0, tc, kind);
  int err = msg ? netlink_do(msg) : -ENOMEM;
  if (err && err != -ENOENT && err != -ENODEV && (!cleanup || err != -EINVAL))
    D("Delete %s on %d: %s\n", kind, tc->tcm_ifindex, strerror(-err));
}

static int attach(struct device *dev, struct tcmsg *tc) {
  int err = hooks_ensure_clsact(dev);
  if (err)
    return err;

  struct nl_msg *msg =
      tc_message(RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_REPLACE, tc, "bpf");
  if (!msg)
    return -ENOMEM;
  struct nlattr *opts = nla_nest_start(msg, TCA_OPTIONS);
  if (!opts || nla_put_u32(msg, TCA_BPF_FD, bpf_hook_fd(dev->bridge)) ||
      nla_put_string(msg, TCA_BPF_NAME, FILTER_NAME) ||
      nla_put_u32(msg, TCA_BPF_FLAGS, TCA_BPF_FLAG_ACT_DIRECT) ||
      nla_put_u32(msg, TCA_BPF_FLAGS_GEN, TCA_CLS_FLAGS_SKIP_HW)) {
    nlmsg_free(msg);
    return -ENOMEM;
  }
  nla_nest_end(msg, opts);
  return netlink_do(msg);
}

void hooks_update(struct device *dev, bool enable) {
  if (enable == dev->hooks.attached)
    return;

  struct tcmsg tc = {
      .tcm_ifindex = dev->id.ifindex,
      .tcm_parent = dev->bridge ? EGRESS : INGRESS,
      .tcm_handle = FILTER_HANDLE,
      .tcm_info = TC_H_MAKE((uint32_t)BRIDGER_PRIO_BPF << 16, htons(ETH_P_ALL)),
  };
  if (enable) {
    int err = attach(dev, &tc);
    if (err) {
      D("Attach BPF on %s: %s\n", dev->ifname, strerror(-err));
      return;
    }
  } else {
    delete_filter(&tc, "bpf", false);
  }
  dev->hooks.attached = enable;
}

void hooks_cleanup_orphans(void) {
  size_t count;
  struct device *devices = device_list(&count);

  for (size_t i = 0; i < count; i++) {
    struct device *dev = &devices[i];
    if (dev->loopback)
      continue;
    struct tcmsg tc = {
        .tcm_ifindex = dev->id.ifindex,
        .tcm_parent = dev->bridge ? EGRESS : INGRESS,
        .tcm_handle = FILTER_HANDLE,
        .tcm_info =
            TC_H_MAKE((uint32_t)BRIDGER_PRIO_BPF << 16, htons(ETH_P_ALL)),
    };
    delete_filter(&tc, "bpf", true);
    if (!dev->bridge) {
      /* handle 0 removes the entire reserved Flower priority chain. */
      tc.tcm_handle = 0;
      tc.tcm_info =
          TC_H_MAKE((uint32_t)BRIDGER_PRIO_OFFLOAD << 16, htons(ETH_P_ALL));
      delete_filter(&tc, "flower", true);
    }
  }
}

void hooks_stop(void) {
  size_t count;
  struct device *devices = device_list(&count);

  for (size_t i = 0; i < count; i++)
    if (devices[i].hooks.attached)
      hooks_update(&devices[i], false);
}
