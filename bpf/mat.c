#include "downlink.h"
#include "notify.h"
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct mat_link);
} link_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAT_MAX_BINDINGS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, __u8[16]);
  __type(value, struct mat_binding);
} bindings SEC(".maps");

/* Throttle only observations, never address resolution or protocol frames.
 * A contender for the same address must not suppress the current owner.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 64);
  __type(key, struct mat_notice);
  __type(value, __u64);
} recent SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 65536);
} observations SEC(".maps");

static __always_inline bool dhcp(struct udphdr *udp, void *end, __u16 first) {
  if ((void *)(udp + 1) > end)
    return true;

  __u16 src = bpf_ntohs(udp->source), dst = bpf_ntohs(udp->dest);

  return src == first || src == first + 1 || dst == first || dst == first + 1;
}

/* IPv4-mapped addresses belong to the IPv4 key space, never native v6. */
static __always_inline bool mapped(const struct in6_addr *ip) {
  return !__builtin_memcmp(ip, (const __u8[12]){[10] = 255, [11] = 255}, 12);
}

/* Only classify frames that require no protocol edits. Short/non-linear
 * headers and IPv6 extension chains go to the full userspace parser.
 */
static __always_inline bool data_ip(struct ethhdr *eth, void *end, __u32 len,
                                    bool down, __u8 *addr) {
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5 ||
        bpf_ntohs(ip->tot_len) < ip->ihl * 4 ||
        bpf_ntohs(ip->tot_len) + ETH_HLEN > len)
      return false;
    if (ip->protocol == IPPROTO_UDP &&
        ((ip->frag_off & bpf_htons(0x3fff)) ||
         dhcp((void *)ip + ip->ihl * 4, end, 67)))
      return false;
    addr[10] = addr[11] = 0xff;
    __builtin_memcpy(addr + 12, down ? &ip->daddr : &ip->saddr, 4);
    return true;
  }
  if (eth->h_proto != bpf_htons(ETH_P_IPV6))
    return false;

  struct ipv6hdr *ip = (void *)(eth + 1);

  if ((void *)(ip + 1) > end || ip->version != 6 ||
      bpf_ntohs(ip->payload_len) + sizeof(*ip) + ETH_HLEN > len ||
      mapped(&ip->saddr) || mapped(&ip->daddr))
    return false;
  switch (ip->nexthdr) {
  case IPPROTO_UDP:
    if (dhcp((void *)(ip + 1), end, 546))
      return false;
    break;
  case IPPROTO_ICMPV6: {
    __u8 *type = (void *)(ip + 1);

    if ((void *)(type + 1) > end || (*type >= 133 && *type <= 137))
      return false;
    break;
  }
  case IPPROTO_HOPOPTS:
  case IPPROTO_ROUTING:
  case IPPROTO_FRAGMENT:
  case IPPROTO_DSTOPTS:
  case IPPROTO_AH:
    return false;
  }
  __builtin_memcpy(addr, down ? &ip->daddr : &ip->saddr, 16);
  return true;
}

static __always_inline int to_reader(struct __sk_buff *skb, __u32 tap) {
  if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), MAT_DOWN_VID))
    return TC_ACT_SHOT;
  return bpf_redirect(tap, 0);
}

SEC("tc")
int mat_down(struct __sk_buff *skb) {
  const struct mat_link *link = bpf_map_lookup_elem(&link_config, &(__u32){0});
  struct ethhdr *eth = (void *)(long)skb->data;
  void *end = (void *)(long)skb->data_end;
  alignas(__u32) __u8 addr[16] = {};

  if (!link || link->sta != skb->ifindex)
    return TC_ACT_UNSPEC;
  if ((void *)(eth + 1) > end || skb->vlan_present ||
      eth->h_proto == bpf_htons(ETH_P_8021Q) ||
      eth->h_proto == bpf_htons(ETH_P_8021AD))
    return TC_ACT_SHOT;
  /* Station authentication belongs to the local supplicant, even when
   * the downstream loop guard is active. */
  if (eth->h_proto == bpf_htons(ETH_P_PAE))
    return TC_ACT_UNSPEC;
  if (eth->h_proto == bpf_htons(MAT_LOOP_PROTO))
    return to_reader(skb, link->tap);
  if (link->blocked || (eth->h_source[0] & 1) ||
      !__builtin_memcmp(eth->h_source, link->mac, ETH_ALEN))
    return TC_ACT_SHOT;
  if (!data_ip(eth, end, skb->len, true, addr))
    return to_reader(skb, link->tap);

  if (!(eth->h_dest[0] & 1)) {
    const struct mat_binding *host = bpf_map_lookup_elem(&bindings, addr);

    if (!host)
      return to_reader(skb, link->tap);
    if (bpf_skb_store_bytes(skb, 0, host->mac, ETH_ALEN, 0))
      return TC_ACT_SHOT;
  }

  /* Re-enter on the proxy, not the STA. Its ingress policy must run
   * before the ordinary classifier can consult offload_flows.
   */
  return bpf_redirect(link->tap, BPF_F_INGRESS);
}

SEC("tc")
int mat_up(struct __sk_buff *skb) {
  const struct mat_link *link = bpf_map_lookup_elem(&link_config, &(__u32){0});
  struct ethhdr *eth = (void *)(long)skb->data;
  void *end = (void *)(long)skb->data_end;
  alignas(__u32) struct mat_notice src = {};

  if (!link || link->tap != skb->ifindex || (void *)(eth + 1) > end)
    return TC_ACT_SHOT;

  if (mat_downlink(skb, eth, end, link->sta))
    return TC_ACT_UNSPEC;
  if (skb->vlan_present || eth->h_proto == bpf_htons(ETH_P_8021Q) ||
      eth->h_proto == bpf_htons(ETH_P_8021AD))
    return TC_ACT_SHOT;
  if (eth->h_proto == bpf_htons(MAT_LOOP_PROTO))
    return TC_ACT_UNSPEC;
  if (link->blocked || (eth->h_source[0] & 1) ||
      !__builtin_memcmp(eth->h_source, link->mac, ETH_ALEN))
    return TC_ACT_SHOT;
  if (!data_ip(eth, end, skb->len, false, src.addr))
    return TC_ACT_UNSPEC;

  struct mat_binding *host = bpf_map_lookup_elem(&bindings, src.addr);
  __u64 now = bpf_ktime_get_ns() / 1000000;
  if (host && !__builtin_memcmp(host->mac, eth->h_source, ETH_ALEN)) {
    if (host->activity < now)
      host->activity = now;
  } else {
    __builtin_memcpy(src.mac, eth->h_source, ETH_ALEN);
    notify(&recent, &observations, &src, sizeof(src), now, 1000);
  }
  if (bpf_skb_store_bytes(skb, ETH_ALEN, link->mac, ETH_ALEN, 0))
    return TC_ACT_SHOT;
  return bpf_redirect(link->sta, 0);
}

char mat_license[] SEC("license") = "GPL";
