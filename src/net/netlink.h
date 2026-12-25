#pragma once

struct nl_msg;
/* All three operations consume msg, including on error. */
int netlink_do(struct nl_msg *msg);
int netlink_get(struct nl_msg *msg, void (*cb)(struct nlmsghdr *, void *),
                void *ctx);
int netlink_dump(struct nl_msg *msg, int (*cb)(struct nlmsghdr *, void *),
                 void *ctx);
bool netlink_notices_empty(void);
int netlink_init(void);
bool netlink_ready(void);
void netlink_resync(void);
void netlink_stop(void);
