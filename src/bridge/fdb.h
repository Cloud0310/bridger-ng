#pragma once
void fdb_event(struct nlmsghdr *msg);

struct fdb_result {
  struct dev_ref bridge, port; /* zero port means lost or untrusted */
  uint16_t vid;
  uint8_t mac[ETH_ALEN];
  bool local;
};

bool fdb_query(struct dev_ref bridge, uint16_t vid, const uint8_t *mac,
               struct fdb_result *out);
