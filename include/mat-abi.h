#pragma once

#include "vlan.h"
#include <linux/types.h>

/* Addresses are 16 network-order bytes. IPv4 uses ::ffff:a.b.c.d.
 * On protocol/unknown frames the TC path sends the original frame
 * to the TAP, using outer 802.1Q VID 4095 only to indicate downlink.
 */
#define MAT_DOWN_VID VID_MASK
#define MAT_LOOP_PROTO 0x88b5

/* One binding map per address domain, mirrored by the control plane. */
#define MAT_MAX_BINDINGS 1024

/* One object per STA/TAP pair. Addresses and MACs are in wire order;
 * interface indices and monotonic ms are host order.
 */
struct mat_link {
  __u32 sta, tap;
  __u8 mac[6], blocked;
};

struct mat_binding {
  __u64 activity;
  __u8 mac[6];
};

struct mat_notice {
  __u8 addr[16], mac[6];
};

static_assert(sizeof(struct mat_link) == 16);
static_assert(sizeof(struct mat_binding) == 16);
static_assert(__builtin_offsetof(struct mat_binding, mac) == 8);
static_assert(sizeof(struct mat_notice) == 22);
