#pragma once
void fdb_event(struct nlmsghdr *msg);
void fdb_learn(const struct bridger_learn *source);

/* Internal boundary between request handling and the waiting flow slots. */
struct fdb_result {
  struct dev_ref bridge, port; /* zero port means lost or untrusted */
  uint16_t vid;
  uint8_t mac[ETH_ALEN];
  bool local;
};

uint64_t fdb_query(struct dev_ref bridge, uint16_t vid, const uint8_t *mac);
void flow_fdb_reply(uint64_t token,
                    const struct fdb_result *result); /* NULL on failure */
void flow_fdb_event(const struct fdb_result *result);
