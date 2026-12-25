#pragma once

/* The Linux helper VLAN_VID_MASK is not exported to userspace. */
#define VID_MASK ((1U << 12) - 1)
