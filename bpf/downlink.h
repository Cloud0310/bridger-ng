#pragma once

#include "mat-abi.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>

/* Both the egress guard and the translator must recognize the same private
 * envelope. Only the paired STA can send it to the TAP reader. */
static __always_inline bool mat_downlink(struct __sk_buff *skb,
                                         const struct ethhdr *eth, void *end,
                                         __u32 sta) {
  const __be16 *tci = (const void *)(eth + 1);

  if (!sta || skb->ingress_ifindex != sta)
    return false;
  if (skb->vlan_present)
    return skb->vlan_proto == bpf_htons(ETH_P_8021Q) &&
           (skb->vlan_tci & VID_MASK) == MAT_DOWN_VID;
  return eth->h_proto == bpf_htons(ETH_P_8021Q) &&
         (const void *)(tci + 1) <= end &&
         (bpf_ntohs(*tci) & VID_MASK) == MAT_DOWN_VID;
}
