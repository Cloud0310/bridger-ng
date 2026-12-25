#pragma once
struct flow_ref {
  uint32_t slot, generation;
};
static inline bool same_flow(struct flow_ref a, struct flow_ref b) {
  return a.slot == b.slot && a.generation == b.generation;
}
struct decision {
  struct bridger_flow_key key;
  struct bridger_offload_flow action;
  struct dev_ref bridge, src, dst;
  uint16_t vid;
  bool local; /* FDB-local destination even when RX is disabled (FLOW_PASS). */
};
/* Immutable through retirement. Borrow only until the next slot allocation. */
const struct decision *flow_decision(struct flow_ref ref);
void flow_candidate(const struct bridger_flow_key *key);
void flow_fdb_reply(uint64_t token,
                    const struct fdb_result *result); /* NULL on failure */
void flow_fdb_event(const struct fdb_result *result);
/* Drop all pending lookups; retire only decisions using this port or bridge. */
void flow_invalidate(struct dev_ref ref);
void flow_local_changed(bool tx, bool rx);
void flow_flush(void);
void flow_recheck_offload(void);
void flow_hw_changed(struct flow_ref ref); /* release fully retired slots */
bool flow_busy(void);
void flow_stop(void);
