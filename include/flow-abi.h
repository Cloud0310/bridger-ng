#pragma once
#include "vlan.h"
#include <linux/types.h>

#define BRIDGER_OFFLOAD_FLOWS 256
#define BRIDGER_POLICY_PORTS 64

enum { TAG_NONE, TAG_Q };
enum { PATH_PORT, PATH_TX };
enum { FLOW_PASS, FLOW_REDIRECT, FLOW_LOCAL };

/* MACs in wire order, all integers in host order. */
struct bridger_flow_key {
  __u8 dest[6], src[6];
  __u32 ifindex;
  __u16 vid;
  __u8 tag, path;
};

struct bridger_offload_flow {
  __u32 target_port;
  __u16 vid;
  __u8 tag, kind; /* desired output encapsulation and action */
};

static_assert(sizeof(struct bridger_flow_key) == 20);
static_assert(__builtin_offsetof(struct bridger_flow_key, dest) == 0);
static_assert(__builtin_offsetof(struct bridger_flow_key, src) == 6);
static_assert(__builtin_offsetof(struct bridger_flow_key, ifindex) == 12);
static_assert(__builtin_offsetof(struct bridger_flow_key, vid) == 16);
static_assert(__builtin_offsetof(struct bridger_flow_key, tag) == 18);
static_assert(__builtin_offsetof(struct bridger_flow_key, path) == 19);
static_assert(sizeof(struct bridger_offload_flow) == 8);
static_assert(__builtin_offsetof(struct bridger_offload_flow, target_port) ==
              0);
static_assert(__builtin_offsetof(struct bridger_offload_flow, vid) == 4);
static_assert(__builtin_offsetof(struct bridger_offload_flow, tag) == 6);
static_assert(__builtin_offsetof(struct bridger_offload_flow, kind) == 7);

/* A fixed port may carry several VLANs. Two bits per effective VID, including
 * VID 0 for a VLAN-unaware bridge. Missing output never opens the port. */
enum { POLICY_DENY, POLICY_LEARN, POLICY_UNTAG, POLICY_TAG };
#define POLICY_BITS 2
#define POLICY_MASK ((1U << POLICY_BITS) - 1)
#define POLICIES_PER_BYTE (8 / POLICY_BITS)
#define POLICY_BYTE(vid) (((vid) & VID_MASK) / POLICIES_PER_BYTE)
#define POLICY_SHIFT(vid) (POLICY_BITS * ((vid) % POLICIES_PER_BYTE))
static_assert(8 % POLICY_BITS == 0 && POLICY_TAG <= POLICY_MASK);

struct bridger_policy {
  __u32 generation, upstream, bridge, bridge_generation, mat_sta;
  __u8 bridge_mac[6];
  __u16 pvid;
  __u8 vlan_enabled;
  __u8 vlans[(VID_MASK + 1) / POLICIES_PER_BYTE];
};

/* Learning is per source, not pair. */
struct bridger_learn {
  __u32 ifindex, generation, bridge, bridge_generation;
  __u16 vid;
  __u8 mac[6];
};
static_assert(sizeof(struct bridger_learn) == 24);
