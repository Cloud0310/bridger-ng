#pragma once

struct decision {
  struct bridger_flow_key key;
  struct dev_ref bridge, src, dst;
  /* Keep the effective VID separate from wire VIDs. A local FDB result
   * still depends on RX policy when the decision is FLOW_PASS. */
  uint16_t vid : 12, local : 1;
  /* Flower needs encapsulation, not a second copy of the target ifindex. */
  uint16_t out_vid : 12, out_tag : 1, kind : 2;
};

static inline uint64_t flow_bit(unsigned int slot) {
  return UINT64_C(1) << (slot % 64);
}

/* Re-read the word after each visit: removing a rule can also drop a
 * later blocked rule when its retry fails. */
#define for_each_flow_slot(i, w, mask)                                         \
  for (unsigned int w = 0, i; w < BRIDGER_OFFLOAD_FLOWS / 64; w++)             \
    for (uint64_t bits_ = (mask);                                              \
         bits_ && (i = w * 64 + __builtin_ctzll(bits_), true);                 \
         bits_ &= (bits_ - 1) & (mask))

bool flow_active(void);
/* Only active slots have a decision. */
const struct decision *flow_decision(unsigned int slot);
void flow_candidate(const struct bridger_flow_key *key);
void flow_fdb_event(const struct fdb_result *result);
void flow_invalidate(struct dev_ref ref);
void flow_local_changed(bool tx, bool rx);
void flow_flush(void);
void flow_stop(void);
