#pragma once
/* Pass the committed decision for ref, or NULL to withdraw it.
 * The caller retires the decision if the egress VLAN action changes. */
void offload_set(struct flow_ref ref, const struct decision *decision);
bool offload_busy(
    struct flow_ref ref); /* installed, in flight, or pending cleanup */
/* Full filter records from the recovery dump, including action cookies. */
void offload_observe(struct nlmsghdr *msg);
bool offload_pending(void); /* include orphan cleanup when draining */
void offload_stop(
    void); /* final release after flow_flush() and netlink_stop() */
