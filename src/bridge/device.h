#pragma once

#include "flow-abi.h"
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <stddef.h>
#include <stdint.h>

struct dev_ref {
  uint32_t ifindex, generation;
};

struct vlan {
  uint16_t vid;
  bool untagged, forwarding, tunnel;
};

struct device {
  struct dev_ref id;
  char ifname[IFNAMSIZ];
  uint8_t addr[ETH_ALEN];
  uint32_t master_ifindex, lower_ifindex;
  uint8_t phys_switch_id[32], phys_switch_id_len;
  bool bridge, vlan, dsa, carrier, up;
  bool untag_bridge_pvid; /* DSA strips the PVID on VLAN-aware bridges. */
  bool port_forwarding, hairpin_mode, isolated, locked;
  bool vlan_enabled, vlan_tunnel, tunnel_mapped, mst;
  uint16_t vlan_proto, pvid, vlan_id;
  struct vlan *vlans;
  size_t n_vlans;
  bool blacklisted, fixed;
  struct dev_ref upstream;

  bool seen;    /* Present in the link dump. */
  bool refresh; /* Hooks must not enable fixed redirects while policy is
                   pending. */
};

static inline bool same_dev(struct dev_ref a, struct dev_ref b) {
  return a.ifindex == b.ifindex && a.generation == b.generation;
}

static inline bool bridge_vlan_supported(const struct device *br) {
  return !br->vlan_enabled || br->vlan_proto == ETH_P_8021Q;
}

/* All pointers are borrowed until the next topology update. */
struct device *device_get(uint32_t ifindex);
struct device *device_get_by_name(const char *name);
struct device *device_resolve(struct dev_ref ref);
struct device *device_bridge(const struct device *dev); /* self for bridge */
bool device_same_switch(const struct device *a, const struct device *b);
const struct vlan *device_vlan(const struct device *dev, uint16_t vid);
bool device_vlan_upper(const struct device *dev, uint16_t vid);
int device_vid(const struct device *dev, const struct bridger_flow_key *key);
int device_output(const struct device *dev, uint16_t vid,
                  const struct bridger_flow_key *key,
                  struct bridger_offload_flow
                      *action); /* set output tag/vid, negative on invalid */
void topology_begin(void);
int topology_message(struct nlmsghdr *msg, bool dump);
void topology_ready(void);
void topology_config_changed(bool tx_changed);
void topology_stop(void);
