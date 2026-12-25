#pragma once

struct nl_msg;
enum request_kind { REQ_QUERY, REQ_WRITE, REQ_CLEANUP, REQ_CLEANUP_QUERY };
/* Asynchronous, takes ownership even on error. Return 0 or -errno.
 * QUERY/CLEANUP_QUERY: exactly one data message and ACK. WRITE/CLEANUP: ACK.
 * Both cleanup kinds can use reserved slots.
 * Only accepted requests complete, once, outside the submit call.
 */
typedef void (*request_cb)(uint64_t token, int error, struct nlmsghdr *reply);
int netlink_submit(struct nl_msg *msg, enum request_kind kind, request_cb cb,
                   uint64_t token);
/* Same ownership; -EAGAIN while synchronizing or another dump is active.
 * One callback per item, then a final callback with reply == NULL.
 */
int netlink_dump(struct nl_msg *msg, request_cb cb, uint64_t token);
int netlink_init(void);
bool netlink_ready(void);
void netlink_resync(void);
void netlink_stop(void);
