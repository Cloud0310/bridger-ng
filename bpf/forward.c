#include "flow-abi.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

#define HOT_FLOW_BITS 4
#define HOT_FLOW_BUCKETS (1U << HOT_FLOW_BITS)

struct hot_flow {
  struct bridger_flow_key key;
  struct bridger_offload_flow rule;
  __u32 gen;
};
static_assert(sizeof(struct hot_flow) == 32);

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, HOT_FLOW_BUCKETS);
  __type(key, __u32);
  __type(value, struct hot_flow);
} hot_flows SEC(".maps");

/* Userspace replaces the entire .data value. Keep this its only field.
 * Zero is reserved for empty per-CPU slots. */
volatile struct bridger_flow_state flow_state = {.gen = 1};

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
  __uint(max_entries, 4 * 1024);
} reports SEC(".maps");

/* Only the CPU claiming the interval reports this key. Even if the
 * ring is full, later traffic can retry after the deadline. */
static __always_inline void discover(struct bridger_flow_key *key) {
  __u64 now = bpf_ktime_get_coarse_ns();
  __u64 *until = bpf_map_lookup_elem(&candidates, key);

  if (until) {
    __u64 old = *until;
    if (now < old)
      return;
    __u64 next = now + 1000000000ULL;
    if (__sync_val_compare_and_swap(until, old, next) != old)
      return;
  } else {
    __u64 next = now + 1000000000ULL;
    if (bpf_map_update_elem(&candidates, key, &next, BPF_NOEXIST))
      return;
  }
  bpf_ringbuf_output(&reports, key, sizeof(*key), 0);
}

/* Ethernet headers in Linux skbs are 2-byte aligned (NET_IP_ALIGN == 2).
 * Halfword fields avoid the byte-by-byte loads emitted for packed ethhdr. */
struct eth_hdr {
  __u16 dest[3];
  __u16 src[3];
  __be16 proto;
};
static_assert(sizeof(struct eth_hdr) == ETH_HLEN);
static_assert(__builtin_offsetof(struct eth_hdr, src) == ETH_ALEN);

static __always_inline bool same_macs(const struct bridger_flow_key *key,
                                      const struct eth_hdr *eth) {
  /* Clang 21 lowers a 12-byte memcmp to byte loads and shifts. */
  __u16 macs[6];
  __builtin_memcpy(macs, key, sizeof(macs));
  return macs[0] == eth->dest[0] && macs[1] == eth->dest[1] &&
         macs[2] == eth->dest[2] && macs[3] == eth->src[0] &&
         macs[4] == eth->src[1] && macs[5] == eth->src[2];
}

/* Same layout as the final word of bridger_flow_key on either endian. */
union frame {
  struct {
    __u16 tci;
    __u8 tag, path;
  };
  __u32 word;
};

static __always_inline bool same_vlan_path(const struct bridger_flow_key *key,
                                           union frame f) {
  __u32 word;
  __builtin_memcpy(&word, &key->vid, sizeof(word));
  f.tci &= VID_MASK;
  return word == f.word;
}

static __always_inline bool parse(struct __sk_buff *skb, struct eth_hdr *eth,
                                  union frame *f) {
  void *end = (void *)(long)skb->data_end;
  void *payload = eth + 1;

  if (payload > end)
    return false;
  if (eth->dest[0] & bpf_htons(0x0100))
    return false;

  __be16 proto = eth->proto;
  if (skb->vlan_present) {
    if (skb->vlan_proto != bpf_htons(ETH_P_8021Q))
      return false;
    f->tag = TAG_Q;
    f->tci = skb->vlan_tci;
  } else if (proto == bpf_htons(ETH_P_8021Q)) {
    struct {
      __be16 tci, inner;
    } *vlan = payload;

    payload = vlan + 1;
    if (payload > end)
      return false;
    f->tag = TAG_Q;
    f->tci = bpf_ntohs(vlan->tci);
    proto = vlan->inner;
  }

  /* IPv4 and IPv6 dominate unicast traffic; check them before the cold
   * control-protocol exclusions. The key represents at most one 802.1Q tag;
   * separate VLAN checks avoid redundant masks in Clang 21. */
  if (__builtin_expect(proto != bpf_htons(ETH_P_IP), 0)) {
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
    } else {
      if (proto == bpf_htons(ETH_P_8021AD))
        return false;
      if (proto == bpf_htons(ETH_P_8021Q))
        return false;
      if (bpf_ntohs(proto) < ETH_P_802_3_MIN || proto == bpf_htons(ETH_P_ARP) ||
          proto == bpf_htons(ETH_P_PAE))
        return false;
    }
  }

  return true;
}

static __always_inline int retag(struct __sk_buff *skb, const union frame *f,
                                 bool tagged, __u16 vid) {
  if (f->tag && bpf_skb_vlan_pop(skb))
    return -1;
  if (!tagged)
    return 0;
  return bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q),
                           (f->tci & ~VID_MASK) | vid);
}

static __always_inline int accelerate(struct __sk_buff *skb, __u8 path) {
  struct eth_hdr *eth = (void *)(long)skb->data;
  union frame f = {.path = path};
  if (!parse(skb, eth, &f))
    return TC_ACT_UNSPEC;

  __u32 ifindex = skb->ifindex;
  /* Mix both MAC suffixes in directional order. A low-bit XOR ignores the
   * final octet on little-endian targets and aliases sequential clients. */
  __u32 pair = ((__u32)eth->dest[2] << 16) | eth->src[2];
  __u32 hash = (pair * 0x9e3779b1U) >> (32 - HOT_FLOW_BITS);
  __u32 idx = (hash ^ ifindex ^ f.tci ^ path) & (HOT_FLOW_BUCKETS - 1);

  /* Keep TCI, tag and path in one register across the array lookup. */
  barrier_var(f.word);
  __u16 vid = f.tci & VID_MASK;

  /* Sample before the hash lookup so a concurrent mutation cannot stamp
   * an old rule with the new generation. */
  __u32 gen = flow_state.gen;
  struct hot_flow *hot = bpf_map_lookup_elem(&hot_flows, &idx);
  const struct bridger_offload_flow *rule;
  if (hot && hot->gen == gen && hot->key.ifindex == ifindex &&
      same_vlan_path(&hot->key, f) && same_macs(&hot->key, eth)) {
    rule = &hot->rule;
  } else {
    if ((eth->src[0] & bpf_htons(0x0100)) ||
        !(eth->src[0] | eth->src[1] | eth->src[2]))
      return TC_ACT_UNSPEC;

    struct bridger_flow_key key = {.ifindex = ifindex};
    __builtin_memcpy(&key.vid, &f.word, sizeof(f.word));
    key.vid = vid;
    __builtin_memcpy(&key, eth, ETH_ALEN * 2);
    rule = bpf_map_lookup_elem(&offload_flows, &key);
    if (!rule) {
      if (flow_state.saturated || vid == VID_MASK ||
          !__builtin_memcmp(key.src, key.dest, ETH_ALEN))
        return TC_ACT_UNSPEC;
      discover(&key);
      return TC_ACT_UNSPEC;
    }
    if (hot) {
      hot->key = key;
      hot->rule = *rule;
      barrier();
      hot->gen = gen;
    }
  }

  if (rule->kind == FLOW_PASS)
    return TC_ACT_UNSPEC;
  if (__builtin_expect(rule->tag != TAG_KEEP, 0) &&
      retag(skb, &f, rule->tag, rule->vid))
    return TC_ACT_UNSPEC;
  return bpf_redirect(rule->target_port,
                      rule->kind == FLOW_LOCAL ? BPF_F_INGRESS : 0);
}

SEC("tc")
int br_port(struct __sk_buff *skb) { return accelerate(skb, PATH_PORT); }

SEC("tc")
int br_tx(struct __sk_buff *skb) { return accelerate(skb, PATH_TX); }

char tc_license[] SEC("license") = "GPL";
