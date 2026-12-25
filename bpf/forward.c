#include "downlink.h"
#include "flow-abi.h"
#include "notify.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, BRIDGER_OFFLOAD_FLOWS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct bridger_flow_key);
  __type(value, struct bridger_offload_flow);
} offload_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries,
         32); /* Recent discovery keys, not in-flight FDB requests. */
  __type(key, struct bridger_flow_key);
  __type(value, __u64);
} candidates SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, BRIDGER_POLICY_PORTS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, __u32);
  __type(value, struct bridger_policy);
} policies SEC(".maps");

/* Learning has its own throttle: a busy discovery cache must not suppress it.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 64); /* Distinct learned sources, not policy ports. */
  __type(key, struct bridger_learn);
  __type(value, __u64);
} sources SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 8 * 1024);
} reports SEC(".maps"), learning SEC(".maps");

struct frame {
  struct bridger_flow_key key;
  __u16 tci;
};

enum parse_result { INVALID, CONTROL, DATA };

static __always_inline int parse(struct __sk_buff *skb, struct frame *f,
                                 bool fixed) {
  void *end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  void *payload = eth + 1;

  if (payload > end)
    return INVALID;
  if (eth->h_dest[0] & 1)
    return CONTROL;
  if (eth->h_source[0] & 1 ||
      !__builtin_memcmp(eth->h_source, (const __u8[ETH_ALEN]){}, ETH_ALEN))
    return INVALID;

  __be16 proto = eth->h_proto;
  if (skb->vlan_present) {
    if (skb->vlan_proto != bpf_htons(ETH_P_8021Q))
      return INVALID;
    f->key.tag = TAG_Q;
    f->tci = skb->vlan_tci;
  } else if (proto == bpf_htons(ETH_P_8021Q)) {
    struct {
      __be16 tci, inner;
    } *vlan = payload;

    payload = vlan + 1;
    if (payload > end)
      return INVALID;
    f->key.tag = TAG_Q;
    f->tci = bpf_ntohs(vlan->tci);
    proto = vlan->inner;
  }

  /* Never treat an 802.1ad frame as untagged. An inner 802.1Q tag
   * is opaque payload on a fixed path, but not part of a flow key. */
  if (proto == bpf_htons(ETH_P_8021AD))
    return INVALID;
  if (!fixed && proto == bpf_htons(ETH_P_8021Q))
    return CONTROL;
  if (bpf_ntohs(proto) < ETH_P_802_3_MIN || proto == bpf_htons(ETH_P_ARP) ||
      proto == bpf_htons(ETH_P_MRP) || proto == bpf_htons(ETH_P_CFM) ||
      proto == bpf_htons(ETH_P_PAE))
    return CONTROL;
  if (proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip = payload;

    if ((void *)(ip + 1) > end)
      return INVALID;
    if (ip->nexthdr == IPPROTO_ICMPV6) {
      __u8 *type = (void *)(ip + 1);
      if ((void *)(type + 1) > end)
        return INVALID;
      if (*type >= 133 && *type <= 137)
        return CONTROL;
    }
  }

  __builtin_memcpy(f->key.dest, eth->h_dest, ETH_ALEN);
  __builtin_memcpy(f->key.src, eth->h_source, ETH_ALEN);
  f->key.ifindex = skb->ifindex;
  f->key.vid = f->tci & VID_MASK;
  return DATA;
}

static __always_inline int retag(struct __sk_buff *skb, const struct frame *f,
                                 bool tagged, __u16 vid) {
  if (f->key.tag) {
    if (tagged && vid == f->key.vid)
      return 0;
    if (bpf_skb_vlan_pop(skb))
      return -1;
  }
  if (!tagged)
    return 0;
  return bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q),
                           (f->tci & ~VID_MASK) | vid);
}

static __always_inline int accelerate(struct __sk_buff *skb, __u8 path) {
  struct frame f = {.key.path = path};

  if (parse(skb, &f, false) != DATA)
    return TC_ACT_UNSPEC;

  const struct bridger_offload_flow *rule =
      bpf_map_lookup_elem(&offload_flows, &f.key);
  if (!rule) {
    notify(&candidates, &reports, &f.key, sizeof(f.key), bpf_ktime_get_ns(),
           1000000000ULL);
    return TC_ACT_UNSPEC;
  }

  if (rule->kind == FLOW_PASS || retag(skb, &f, rule->tag, rule->vid))
    return TC_ACT_UNSPEC;
  return bpf_redirect(rule->target_port,
                      rule->kind == FLOW_LOCAL ? BPF_F_INGRESS : 0);
}

SEC("tc")
int br_port(struct __sk_buff *skb) { return accelerate(skb, PATH_PORT); }

SEC("tc")
int br_tx(struct __sk_buff *skb) { return accelerate(skb, PATH_TX); }

SEC("tc")
int br_fixed_in(struct __sk_buff *skb) {
  struct frame f = {};
  int type = parse(skb, &f, true);

  if (type != DATA)
    return type == CONTROL ? TC_ACT_UNSPEC : TC_ACT_SHOT;

  const struct bridger_policy *p =
      bpf_map_lookup_elem(&policies, &f.key.ifindex);
  if (!p || !p->bridge)
    return TC_ACT_SHOT;
  if (!__builtin_memcmp(f.key.dest, p->bridge_mac, ETH_ALEN))
    return TC_ACT_UNSPEC;

  __u16 vid = 0;
  if (p->vlan_enabled)
    vid = f.key.vid ? f.key.vid : p->pvid;
  __u8 action = (p->vlans[POLICY_BYTE(vid)] >> POLICY_SHIFT(vid)) & POLICY_MASK;
  if (action == POLICY_DENY)
    return TC_ACT_SHOT;

  struct bridger_learn source = {
      .ifindex = f.key.ifindex,
      .generation = p->generation,
      .bridge = p->bridge,
      .bridge_generation = p->bridge_generation,
      .vid = vid,
  };
  __builtin_memcpy(source.mac, f.key.src, ETH_ALEN);
  notify(&sources, &learning, &source, sizeof(source), bpf_ktime_get_ns(),
         1000000000ULL);
  if (!p->upstream || action == POLICY_LEARN)
    return TC_ACT_SHOT;

  /* A VLAN-unaware bridge carries the received tag unchanged. */
  if (p->vlan_enabled && retag(skb, &f, action == POLICY_TAG, vid))
    return TC_ACT_SHOT;
  return bpf_redirect(p->upstream, 0);
}

SEC("tc")
int br_fixed_out(struct __sk_buff *skb) {
  __u32 port = skb->ifindex;
  const struct bridger_policy *p = bpf_map_lookup_elem(&policies, &port);

  if (!p || !p->bridge)
    return TC_ACT_SHOT;
  if (!skb->ingress_ifindex || skb->ingress_ifindex == p->upstream)
    return TC_ACT_UNSPEC;

  struct ethhdr *eth = (void *)(long)skb->data;
  void *end = (void *)(long)skb->data_end;
  if ((void *)(eth + 1) > end)
    return TC_ACT_SHOT;

  /* This private envelope is STA -> TAP reader, not a bridge egress.
   * After translation the restored frame still traverses our ingress guard. */
  if (mat_downlink(skb, eth, end, p->mat_sta))
    return TC_ACT_UNSPEC;

  /* Routed packets can retain the incoming interface. Do not let
   * a flooded frame through just because it claims the bridge MAC. */
  if (skb->pkt_type == PACKET_HOST &&
      !__builtin_memcmp(eth->h_source, p->bridge_mac, ETH_ALEN))
    return TC_ACT_UNSPEC;
  return TC_ACT_SHOT;
}

char tc_license[] SEC("license") = "GPL";
