#pragma once

#include "flow-abi.h"
#include "net/hooks.h"
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <stddef.h>
#include <stdint.h>

struct dev_ref {
  uint32_t ifindex, generation;
};

struct vlan {
  uint16_t first;
  uint16_t last : 12, flags : 4;
};
static_assert(sizeof(struct vlan) == 4);

struct device {
  struct dev_ref id;
  char ifname[IFNAMSIZ];
  uint8_t addr[ETH_ALEN];
  uint32_t master_ifindex, lower_ifindex;
  uint8_t phys_switch_id[32], phys_switch_id_len;
  bool bridge, vlan, dsa, carrier, up, loopback;
  bool untag_bridge_pvid; /* DSA strips the PVID on VLAN-aware bridges. */
  bool port_forwarding, hairpin_mode, isolated, locked;
  bool vlan_enabled, vlan_tunnel, mst;
  uint16_t vlan_proto, pvid, vlan_id;
  struct vlan *vlans;
  size_t n_vlans;
  bool blacklisted;
  struct hook_state hooks;
  bool seen; /* Present in the link dump. */
};

static inline bool same_dev(struct dev_ref a, struct dev_ref b) {
  return a.ifindex == b.ifindex && a.generation == b.generation;
}

static inline bool bridge_vlan_supported(const struct device *br) {
  return !br->vlan_enabled || br->vlan_proto == ETH_P_8021Q;
}

/* All pointers are borrowed until the next topology update. */
struct device *device_list(size_t *length);
struct device *device_get(uint32_t ifindex);
struct device *device_resolve(struct dev_ref ref);
struct device *device_bridge(const struct device *dev); /* self for bridge */
bool device_same_switch(const struct device *a, const struct device *b);
int device_vid(const struct device *br, const struct device *dev,
               const struct bridger_flow_key *key);
/* Set the output tag and VID if the port admits this VLAN. */
bool device_output(const struct device *dev, uint16_t vid,
                   const struct bridger_flow_key *key,
                   struct bridger_offload_flow *action);
void topology_begin(void);
int topology_message(struct nlmsghdr *msg, bool dump);
void topology_ready(void);
void topology_config_changed(void);
void topology_stop(void);
