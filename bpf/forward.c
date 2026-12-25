#include "flow-abi.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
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
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 8 * 1024);
} reports SEC(".maps");

/* Only the CPU claiming the interval reports this key. Even if the
 * ring is full, later traffic can retry after the deadline. */
static __always_inline void discover(struct bridger_flow_key *key) {
  __u64 now = bpf_ktime_get_ns(), next = now + 1000000000ULL;
  __u64 *until = bpf_map_lookup_elem(&candidates, key);

  if (until) {
    __u64 old = *until;
    if (now < old || __sync_val_compare_and_swap(until, old, next) != old)
      return;
  } else if (bpf_map_update_elem(&candidates, key, &next, BPF_NOEXIST)) {
    return;
  }
  bpf_ringbuf_output(&reports, key, sizeof(*key), 0);
}

struct frame {
  struct bridger_flow_key key;
  __u16 tci;
};

static __always_inline bool parse(struct __sk_buff *skb, struct frame *f) {
  void *end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  void *payload = eth + 1;

  if (payload > end)
    return false;
  if (eth->h_dest[0] & 1)
    return false;
  if (eth->h_source[0] & 1 ||
      !__builtin_memcmp(eth->h_source, (const __u8[ETH_ALEN]){}, ETH_ALEN))
    return false;

  __be16 proto = eth->h_proto;
  if (skb->vlan_present) {
    if (skb->vlan_proto != bpf_htons(ETH_P_8021Q))
      return false;
    f->key.tag = TAG_Q;
    f->tci = skb->vlan_tci;
  } else if (proto == bpf_htons(ETH_P_8021Q)) {
    struct {
      __be16 tci, inner;
    } *vlan = payload;

    payload = vlan + 1;
    if (payload > end)
      return false;
    f->key.tag = TAG_Q;
    f->tci = bpf_ntohs(vlan->tci);
    proto = vlan->inner;
  }

  /* The key represents at most one 802.1Q tag. Separate checks avoid
   * redundant 16-bit masks in the Clang 21 BPF fast path. */
  if (proto == bpf_htons(ETH_P_8021AD))
    return false;
  if (proto == bpf_htons(ETH_P_8021Q))
    return false;
  if (bpf_ntohs(proto) < ETH_P_802_3_MIN || proto == bpf_htons(ETH_P_ARP) ||
      proto == bpf_htons(ETH_P_MRP) || proto == bpf_htons(ETH_P_CFM) ||
      proto == bpf_htons(ETH_P_PAE))
    return false;
  if (proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip = payload;

    if ((void *)(ip + 1) > end)
      return false;
    if (ip->nexthdr == IPPROTO_ICMPV6) {
      __u8 *type = (void *)(ip + 1);
      if ((void *)(type + 1) > end)
        return false;
      if (*type >= 133 && *type <= 137)
        return false;
    }
  }

  __builtin_memcpy(f->key.dest, eth->h_dest, ETH_ALEN);
  __builtin_memcpy(f->key.src, eth->h_source, ETH_ALEN);
  f->key.ifindex = skb->ifindex;
  f->key.vid = f->tci & VID_MASK;
  return true;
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

  if (!parse(skb, &f))
    return TC_ACT_UNSPEC;

  const struct bridger_offload_flow *rule =
      bpf_map_lookup_elem(&offload_flows, &f.key);
  if (!rule) {
    discover(&f.key);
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

char tc_license[] SEC("license") = "GPL";
