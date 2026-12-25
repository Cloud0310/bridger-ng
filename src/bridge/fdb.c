#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

#include "bridger.h"

/* A parsed identity without a trusted port still invalidates that endpoint. */
static bool parse_fdb(struct nlmsghdr *msg, struct fdb_result *r) {
  struct nlattr *a[NDA_MAX + 1];
  struct ndmsg *nd;
  struct device *br, *port;

  if (!msg ||
      (msg->nlmsg_type != RTM_NEWNEIGH && msg->nlmsg_type != RTM_DELNEIGH) ||
      msg->nlmsg_len < NLMSG_LENGTH(sizeof(*nd)))
    return false;

  nd = NLMSG_DATA(msg);
  if (nd->ndm_family != AF_BRIDGE || (nd->ndm_flags & NTF_SELF) ||
      nlmsg_parse(msg, sizeof(*nd), a, NDA_MAX, NULL) < 0 || !a[NDA_MASTER] ||
      nla_len(a[NDA_MASTER]) != sizeof(uint32_t) || !a[NDA_LLADDR] ||
      nla_len(a[NDA_LLADDR]) != ETH_ALEN ||
      (a[NDA_VLAN] && nla_len(a[NDA_VLAN]) != sizeof(uint16_t)))
    return false;

  br = device_get(nla_get_u32(a[NDA_MASTER]));
  if (!br || !br->bridge)
    return false;

  r->bridge = br->id;
  r->vid = a[NDA_VLAN] ? nla_get_u16(a[NDA_VLAN]) : 0;
  memcpy(r->mac, nla_data(a[NDA_LLADDR]), ETH_ALEN);

  if (msg->nlmsg_type != RTM_NEWNEIGH ||
      (nd->ndm_state != NUD_REACHABLE && nd->ndm_state != NUD_NOARP &&
       nd->ndm_state != NUD_PERMANENT) ||
      (a[NDA_FLAGS_EXT] && (nla_len(a[NDA_FLAGS_EXT]) != sizeof(uint32_t) ||
                            (nla_get_u32(a[NDA_FLAGS_EXT]) & NTF_EXT_LOCKED))))
    return true;

  port = device_get(nd->ndm_ifindex);
  r->local = nd->ndm_state == NUD_PERMANENT;
  if (port && device_bridge(port) == br && (r->local || port != br))
    r->port = port->id;
  return true;
}

void fdb_event(struct nlmsghdr *msg) {
  struct fdb_result r = {};

  if (parse_fdb(msg, &r) && !(r.mac[0] & 1))
    flow_fdb_event(&r);
}

static void query_done(uint64_t token, int error, struct nlmsghdr *msg) {
  struct fdb_result r = {};

  if (error || !netlink_ready() || !parse_fdb(msg, &r) || !r.port.ifindex)
    flow_fdb_reply(token, NULL);
  else
    flow_fdb_reply(token, &r);
}

static struct nl_msg *fdb_message(int type, struct ndmsg *nd, uint16_t vid,
                                  const uint8_t *mac) {
  struct nl_msg *msg = nlmsg_alloc_simple(type, 0);

  if (!msg)
    return NULL;

  if (nlmsg_append(msg, nd, sizeof(*nd), NLMSG_ALIGNTO) < 0 ||
      nla_put(msg, NDA_LLADDR, ETH_ALEN, mac) < 0 ||
      (vid && nla_put_u16(msg, NDA_VLAN, vid) < 0)) {
    nlmsg_free(msg);
    return NULL;
  }
  return msg;
}

uint64_t fdb_query(struct dev_ref bridge, uint16_t vid, const uint8_t *mac) {
  static uint64_t last_query;
  struct ndmsg nd = {.ndm_family = AF_BRIDGE};
  struct nl_msg *msg = fdb_message(RTM_GETNEIGH, &nd, vid, mac);

  if (!msg)
    return 0;

  /* rtnl_fdb_get() takes either a master or a port, never both. */
  if (nla_put_u32(msg, NDA_MASTER, bridge.ifindex) < 0) {
    nlmsg_free(msg);
    return 0;
  }
  if (netlink_submit(msg, REQ_QUERY, query_done, ++last_query))
    return 0;
  return last_query;
}

static void learn_done(uint64_t ifindex, int error, struct nlmsghdr *msg) {
  /* Retry only on another observation; the station may already have moved. */
  if (error)
    D("FDB learn on %u: %s\n", (unsigned int)ifindex, strerror(-error));
}

void fdb_learn(const struct bridger_learn *source) {
  struct ndmsg nd = {
      .ndm_family = AF_BRIDGE,
      .ndm_flags = NTF_MASTER | NTF_USE,
      .ndm_state = NUD_REACHABLE,
  };
  const uint8_t *mac = source->mac;
  uint16_t vid = source->vid;
  if (!netlink_ready() || (mac[0] & 1) ||
      !memcmp(mac, (uint8_t[ETH_ALEN]){}, ETH_ALEN))
    return;

  struct device *dev =
      device_resolve((struct dev_ref){source->ifindex, source->generation});
  if (!dev || !dev->fixed || dev->bridge || !dev->up || !dev->port_forwarding ||
      dev->locked)
    return;

  struct device *br = device_bridge(dev);
  if (!br || br->id.ifindex != source->bridge ||
      br->id.generation != source->bridge_generation ||
      br->vlan_enabled != !!vid)
    return;
  if (vid) {
    const struct vlan *v = device_vlan(dev, vid);

    if (!v || !v->forwarding)
      return;
  }

  /* Linux br_fdb_add() applies an omitted VID to 0 and all configured
   * port VLANs. Explicit NDA_VLAN=0 is invalid, not a VID-0-only write. */
  nd.ndm_ifindex = dev->id.ifindex;
  struct nl_msg *msg = fdb_message(RTM_NEWNEIGH, &nd, vid, mac);
  if (!msg)
    return;
  int err = netlink_submit(msg, REQ_WRITE, learn_done, dev->id.ifindex);
  if (err)
    D("FDB learn on %s: %s\n", dev->ifname, strerror(-err));
}
