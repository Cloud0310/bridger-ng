#pragma once
#include "vlan.h"
#include <linux/types.h>

#define BRIDGER_OFFLOAD_FLOWS 256

enum { TAG_NONE, TAG_Q, TAG_KEEP }; /* KEEP is output-only in the BPF map. */
enum { PATH_PORT, PATH_TX };
enum { FLOW_PASS, FLOW_REDIRECT, FLOW_LOCAL };

struct bridger_flow_state {
  __u32 gen;
  __u32 saturated; /* All slots accelerate: no PASS is available to evict. */
};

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
