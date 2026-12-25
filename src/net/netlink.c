#include "bridger.h"
#include <limits.h>
#include <netinet/in.h>

#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

/* One bit per slot; the low sequence bits encode the slot index. */
static uint64_t active;
enum {
  SLOTS = sizeof(active) * CHAR_BIT,
  DUMP = SLOTS - 1,
  RESERVED = 8,
  TIMEOUT_MS = 3000
};
static_assert((SLOTS & (SLOTS - 1)) == 0 && RESERVED < DUMP);
#define SLOT(i) (UINT64_C(1) << (i))

struct request {
  request_cb cb;
  uint64_t token, deadline;
  struct nlmsghdr *data;
  uint32_t seq;
  uint16_t type;
  bool query, ack;
  int dump_error;
};

static struct request requests[SLOTS];
static struct uloop_fd notices, cmd;
static uint32_t port;
static struct uloop_timeout timer;
static uint64_t retry_at, armed_at = UINT64_MAX;
static enum { WAIT, LINKS, PORTS, VLANS, DRAIN, READY } phase;

static void readable(struct uloop_fd *fd, unsigned int events);

static void close_socket(struct uloop_fd *fd) {
  uloop_fd_delete(fd);
  close(fd->fd);
}

static int open_socket(struct uloop_fd *fd) {
  static const int groups[] = {RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_BRVLAN};
  struct sockaddr_nl addr = {.nl_family = AF_NETLINK};
  socklen_t len = sizeof(addr);
  int size = 256 * 1024, one = 1;
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                 NETLINK_ROUTE);
  int error;

  if (s < 0)
    return -errno;
  if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) ||
      bind(s, (struct sockaddr *)&addr, len))
    goto fail;
  if (fd == &notices) {
    for (size_t i = 0; i < ARRAY_SIZE(groups); i++)
      if (setsockopt(s, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &groups[i],
                     sizeof(groups[i])))
        goto fail;
  } else if (getsockname(s, (struct sockaddr *)&addr, &len) ||
             setsockopt(s, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one)) ||
             setsockopt(s, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one))) {
    goto fail;
  }

  *fd = (struct uloop_fd){.fd = s, .cb = readable};
  /* ENOBUFS raises EPOLLERR; keep receiving after the error is consumed. */
  if (uloop_fd_add(fd, ULOOP_READ | ULOOP_ERROR_CB))
    goto fail;
  if (fd != &notices)
    port = addr.nl_pid;
  return 0;
fail:
  error = -errno;
  close(s);
  return error;
}

static void schedule(void) {
  uint64_t next = UINT64_MAX;

  if (phase == WAIT && !(active & SLOT(DUMP)) && !stopping)
    next = retry_at;
  for (uint64_t bits = active; bits; bits &= bits - 1) {
    struct request *r = &requests[__builtin_ctzll(bits)];
    if (r->deadline < next)
      next = r->deadline;
  }
  if (next == armed_at)
    return;
  armed_at = next;
  if (next == UINT64_MAX) {
    uloop_timeout_cancel(&timer);
  } else {
    uint64_t now = now_ms();
    uloop_timeout_set(&timer, next > now ? next - now : 0);
  }
}

static bool notices_empty(void) {
  char byte;

  if (recv(notices.fd, &byte, 1, MSG_PEEK) >= 0)
    return false;
  if (errno == EAGAIN)
    return true;
  netlink_resync();
  return false;
}

static void complete(unsigned int slot, int error) {
  struct request r = requests[slot];

  /* Invalidations may still be queued or arrive while reading cmd. */
  if (!error && r.type == RTM_GETNEIGH && !notices_empty())
    error = -EAGAIN;
  active &= ~SLOT(slot);
  /* The callback can immediately reuse this slot. */
  if (r.cb)
    r.cb(r.token, error, error ? NULL : r.data);
  free(r.data);
}

static int transmit(struct nlmsghdr *h, uint64_t allowed, bool query,
                    request_cb cb, uint64_t token) {
  struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
  struct request *r;
  unsigned int slot;
  ssize_t n;

  if (!cmd.registered)
    return -ENOTCONN;
  allowed &= ~active;
  if (!allowed)
    return -EAGAIN;
  slot = __builtin_ctzll(allowed);
  r = &requests[slot];

  h->nlmsg_pid = port;
  h->nlmsg_seq = (r->seq + SLOTS) | slot;
  if (!h->nlmsg_seq) /* Slot zero wrapped; reserve sequence zero. */
    h->nlmsg_seq = SLOTS;
  h->nlmsg_flags |= NLM_F_REQUEST;
  if (slot == DUMP)
    h->nlmsg_flags = (h->nlmsg_flags | NLM_F_DUMP) & ~NLM_F_ACK;
  else
    h->nlmsg_flags |= NLM_F_ACK;

  n = sendto(cmd.fd, h, h->nlmsg_len, 0, (struct sockaddr *)&kernel,
             sizeof(kernel));
  if (n < 0)
    return -errno;
  if (n != h->nlmsg_len)
    return -EIO;
  *r = (struct request){
      .cb = cb,
      .token = token,
      .deadline = now_ms() + TIMEOUT_MS,
      .seq = h->nlmsg_seq,
      .type = h->nlmsg_type,
      .query = query,
  };
  active |= SLOT(slot);
  /* New requests cannot postpone the already armed deadline. */
  if (r->deadline < armed_at)
    schedule();
  return 0;
}

int netlink_submit(struct nl_msg *msg, enum request_kind kind, request_cb cb,
                   uint64_t token) {
  bool cleanup = kind == REQ_CLEANUP || kind == REQ_CLEANUP_QUERY;
  bool query = kind == REQ_QUERY || kind == REQ_CLEANUP_QUERY;
  uint64_t slots = SLOT(cleanup ? DUMP : DUMP - RESERVED) - 1;
  int ret;

  if (!msg)
    return -EINVAL;
  ret = transmit(nlmsg_hdr(msg), slots, query, cb, token);
  nlmsg_free(msg);
  return ret;
}

int netlink_dump(struct nl_msg *msg, request_cb cb, uint64_t token) {
  int ret;

  if (!msg)
    return -EINVAL;
  ret = transmit(nlmsg_hdr(msg), phase == READY ? SLOT(DUMP) : 0, false, cb,
                 token);
  nlmsg_free(msg);
  return ret;
}

bool netlink_ready(void) { return phase == READY && !stopping; }

static void restart(int delay) {
  if (stopping || phase == WAIT)
    return;
  phase = WAIT;
  retry_at = now_ms() + delay;
  if (active & SLOT(DUMP))
    requests[DUMP].dump_error = -EINTR;
  /* Reset seen for the next snapshot and withdraw upstream redirects
   * immediately, even while an interrupted filter dump drains. */
  topology_begin();
  schedule();
}

void netlink_resync(void) { restart(phase == READY ? 0 : 50); }

static void start_dump(void);

static void sync_reply(uint64_t token, int error, struct nlmsghdr *h) {
  if (stopping || phase == WAIT)
    return;
  if (h) {
    if (topology_message(h, true))
      restart(500);
    return;
  }
  if (error) {
    D("topology dump %d: %s\n", phase, strerror(-error));
    restart(500);
    return;
  }
  if (++phase != DRAIN)
    start_dump();
}

static void start_dump(void) {
  struct ifinfomsg link = {.ifi_family =
                               phase == PORTS ? AF_BRIDGE : AF_UNSPEC};
  struct br_vlan_msg vlan = {.family = AF_BRIDGE};
  struct nl_msg *msg =
      nlmsg_alloc_simple(phase == VLANS ? RTM_GETVLAN : RTM_GETLINK, 0);
  int ret = -ENOMEM;

  if (msg) {
    if (phase == VLANS) {
      ret = nlmsg_append(msg, &vlan, sizeof(vlan), NLMSG_ALIGNTO);
    } else {
      ret = nlmsg_append(msg, &link, sizeof(link), NLMSG_ALIGNTO);
      if (!ret && phase == PORTS)
        ret = nla_put_u32(msg, IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN);
    }
    if (!ret)
      ret = transmit(nlmsg_hdr(msg), SLOT(DUMP), false, sync_reply, 0);
    nlmsg_free(msg);
  }
  if (ret)
    restart(500);
}

static void expire(struct uloop_timeout *t) {
  uint64_t now = now_ms();

  armed_at = UINT64_MAX;
  for (uint64_t bits = active; bits; bits &= bits - 1) {
    unsigned int slot = __builtin_ctzll(bits);
    if (requests[slot].deadline <= now)
      complete(slot, -ETIMEDOUT);
  }
  if (phase == WAIT && !stopping && !(active & SLOT(DUMP)) && now >= retry_at) {
    phase = LINKS;
    start_dump();
  }
  schedule();
}

static void response(struct nlmsghdr *h) {
  unsigned int slot = h->nlmsg_seq & (SLOTS - 1);
  struct request *r = &requests[slot];
  struct nlmsgerr *ack;
  int status;

  if (!(active & SLOT(slot)) || r->seq != h->nlmsg_seq)
    return;
  if (slot == DUMP && (h->nlmsg_flags & NLM_F_DUMP_INTR))
    r->dump_error = -EINTR;
  if (h->nlmsg_type == NLMSG_ERROR) {
    ack = nlmsg_data(h);
    if (!nlmsg_valid_hdr(h, sizeof(*ack)) || ack->msg.nlmsg_seq != r->seq ||
        ack->msg.nlmsg_type != r->type || ack->error > 0) {
      netlink_resync();
      return;
    }
    if (ack->error && (h->nlmsg_flags & NLM_F_ACK_TLVS)) {
      /* NETLINK_CAP_ACK omits the original request payload. */
      struct nlattr *why = nlmsg_find_attr(h, sizeof(*ack), NLMSGERR_ATTR_MSG);
      if (why)
        D("RTM %u: %.*s\n", r->type, nla_len(why), (char *)nla_data(why));
    }
    r->ack = true;
    if (ack->error || (slot != DUMP && (!r->query || r->data)))
      complete(slot, ack->error);
    return;
  }
  if (h->nlmsg_type == NLMSG_DONE) {
    status = -EBADMSG;
    if (slot == DUMP && nlmsg_valid_hdr(h, sizeof(status)))
      memcpy(&status, nlmsg_data(h), sizeof(status));
    if (status > 0)
      status = -EBADMSG;
    complete(slot, status ? status : r->dump_error);
    return;
  }
  if (h->nlmsg_type < NLMSG_MIN_TYPE || (!r->query && slot != DUMP))
    return;

  /* RTM_GETxxx point lookups and dumps return RTM_NEWxxx. */
  if (h->nlmsg_type + 2 != r->type || r->data) {
    complete(slot, -EBADMSG);
  } else if (slot == DUMP) {
    r->deadline = now_ms() + TIMEOUT_MS;
    if (!r->dump_error && r->cb)
      r->cb(r->token, 0, h);
  } else {
    r->data = malloc(h->nlmsg_len);
    if (!r->data) {
      complete(slot, -ENOMEM);
      return;
    }
    memcpy(r->data, h, h->nlmsg_len);
    if (r->ack)
      complete(slot, 0);
  }
}

static void notification(struct nlmsghdr *h) {
  struct ndmsg *nd = nlmsg_data(h);

  if (stopping)
    return;
  switch (h->nlmsg_type) {
  case RTM_NEWNEIGH:
  case RTM_DELNEIGH:
    if (!nlmsg_valid_hdr(h, sizeof(*nd)))
      netlink_resync();
    else if (nd->ndm_family == AF_BRIDGE)
      fdb_event(h);
    break;
  case RTM_NEWLINK:
  case RTM_DELLINK:
  case RTM_NEWVLAN:
  case RTM_DELVLAN:
    if (phase != READY || topology_message(h, false))
      netlink_resync();
    break;
  case NLMSG_ERROR:
    netlink_resync();
    break;
  }
}

static void receive(struct uloop_fd *fd) {
  /* Linux 6.12 netlink_recvmsg() caps the dump allocation hint at
   * SKB_WITH_OVERHEAD(32768). This is not a message size limit. */
  static alignas(8) unsigned char buf[32768];
  struct iovec iov = {.iov_base = buf, .iov_len = sizeof(buf)};

  for (int i = 0; i < 32; i++) {
    struct sockaddr_nl from;
    struct msghdr msg = {
        .msg_name = &from,
        .msg_namelen = sizeof(from),
        .msg_iov = &iov,
        .msg_iovlen = 1,
    };
    struct nlmsghdr *h = (void *)buf;
    int len = recvmsg(fd->fd, &msg, 0);

    if (len < 0) {
      if (errno == EINTR)
        continue;
      if (errno != EAGAIN)
        netlink_resync();
      return;
    }
    if (msg.msg_namelen != sizeof(from) || from.nl_family != AF_NETLINK ||
        from.nl_pid)
      continue;
    if (!len || (msg.msg_flags & MSG_TRUNC)) {
      netlink_resync();
      continue;
    }
    while (len > 0 && nlmsg_ok(h, len)) {
      if (h->nlmsg_type == NLMSG_OVERRUN)
        netlink_resync();
      else if (fd == &notices)
        notification(h);
      else
        response(h);
      h = nlmsg_next(h, &len);
    }
    if (len > 0)
      netlink_resync();
  }
}

static void readable(struct uloop_fd *fd, unsigned int events) {
  /* Process queued invalidations before delivering lookup results. */
  receive(&notices);
  if (fd == &cmd) {
    receive(fd);
    /* Completions and dump progress only need one deadline scan per batch. */
    schedule();
  }

  /* DONE and notifications arrive on different sockets. Do not publish
   * a snapshot until every overlapping notification has been consumed. */
  if (phase == DRAIN && !stopping && notices_empty()) {
    phase = READY;
    topology_ready();
  }
}

int netlink_init(void) {
  int ret = open_socket(&notices);

  if (ret)
    return ret;
  ret = open_socket(&cmd);
  if (ret) {
    close_socket(&notices);
    return ret;
  }
  timer.cb = expire;
  phase = WAIT;
  retry_at = now_ms();
  topology_begin();
  schedule();
  return 0;
}

void netlink_stop(void) {
  if (!cmd.registered)
    return;
  uloop_timeout_cancel(&timer);
  armed_at = UINT64_MAX;
  close_socket(&notices);
  close_socket(&cmd);
  phase = WAIT;
  while (active)
    complete(__builtin_ctzll(active), -ECANCELED);
}
