#include "bridger.h"
#include <netinet/in.h>
#include <stddef.h>
#include <sys/time.h>

#include <linux/filter.h>
#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

static struct uloop_fd notices;
static int cmd;
static struct nl_msg *outgoing;
static uint32_t port, seq;
static bool ready, orphans_cleaned;

static void readable(struct uloop_fd *fd, unsigned int events);
static void sync_topology(struct uloop_timeout *t);
static struct uloop_timeout timer = {.cb = sync_topology};

static int filter_notices(int s) {
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
               sizeof(struct nlmsghdr) + sizeof(struct ndmsg), 1, 0),
      BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),

  /* Require one complete message even without NLM_F_MULTI. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
      /* ABS loads are big-endian. For 16-bit lengths, 0x1234 becomes
       * 0x34123400 before masking to the wire bytes of nlmsg_len. */
      BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, UINT16_MAX, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
      BPF_STMT(BPF_ALU | BPF_MUL | BPF_K, 0x01000100),
      BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xffff0000),
#endif
      BPF_STMT(BPF_MISC | BPF_TAX, 0),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct nlmsghdr, nlmsg_len)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_X, 0, 0, 8),

      BPF_STMT(BPF_LD | BPF_H | BPF_ABS, offsetof(struct nlmsghdr, nlmsg_type)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_NEWNEIGH), 1, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_DELNEIGH), 0, 5),
      BPF_STMT(BPF_LD | BPF_H | BPF_ABS,
               offsetof(struct nlmsghdr, nlmsg_flags)),
      BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, htons(NLM_F_MULTI), 3, 0),
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS,
               sizeof(struct nlmsghdr) + offsetof(struct ndmsg, ndm_family)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_BRIDGE, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, 0),
      BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
  };
  struct sock_fprog prog = {.len = ARRAY_SIZE(code), .filter = code};

  return setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
}

static int open_socket(bool monitor) {
  static const int groups[] = {RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_BRVLAN};
  struct sockaddr_nl addr = {.nl_family = AF_NETLINK};
  struct timeval timeout = {.tv_sec = 2};
  socklen_t len = sizeof(addr);
  int size = 256 * 1024, one = 1;
  int flags = SOCK_RAW | SOCK_CLOEXEC | (monitor ? SOCK_NONBLOCK : 0);
  int s = socket(AF_NETLINK, flags, NETLINK_ROUTE);
  int error;

  if (s < 0)
    return -errno;
  if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) ||
      bind(s, (struct sockaddr *)&addr, len))
    goto fail;
  if (monitor) {
    if (filter_notices(s) && errno != ENOPROTOOPT && errno != EOPNOTSUPP)
      goto fail;
    for (size_t i = 0; i < ARRAY_SIZE(groups); i++)
      if (setsockopt(s, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &groups[i],
                     sizeof(groups[i])))
        goto fail;
    notices = (struct uloop_fd){.fd = s, .cb = readable};
    /* ENOBUFS raises EPOLLERR; keep receiving after consuming the error. */
    if (uloop_fd_add(&notices, ULOOP_READ | ULOOP_ERROR_CB))
      goto fail;
  } else {
    if (getsockname(s, (struct sockaddr *)&addr, &len) ||
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(s, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one)) ||
        setsockopt(s, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one)))
      goto fail;
    port = addr.nl_pid;
    cmd = s;
  }
  return 0;
fail:
  error = -errno;
  close(s);
  return error;
}

enum { CMD_BUF_SIZE = 4096, NOTICE_BUF_SIZE = 8192 };
/* Linux 6.12 caps the dump allocation hint at SKB_WITH_OVERHEAD(32768).
 * This is not a message size limit. */
enum { DUMP_BUF_SIZE = 32768 };

static int receive(int fd, void *buf, size_t size) {
  struct iovec iov = {.iov_base = buf, .iov_len = size};

  for (;;) {
    struct sockaddr_nl from;
    struct msghdr msg = {
        .msg_name = &from,
        .msg_namelen = sizeof(from),
        .msg_iov = &iov,
        .msg_iovlen = 1,
    };
    int len = recvmsg(fd, &msg, 0);
    if (len < 0) {
      if (errno == EINTR)
        continue;
      return -errno;
    }
    if (msg.msg_namelen != sizeof(from) || from.nl_family != AF_NETLINK ||
        from.nl_pid)
      continue;
    if (!len || (msg.msg_flags & MSG_TRUNC))
      return -EMSGSIZE;
    return len;
  }
}

static int ack_error(struct nlmsghdr *h) {
  struct nlmsgerr *ack = nlmsg_data(h);

  if (!nlmsg_valid_hdr(h, sizeof(*ack)))
    return -EBADMSG;
  if (bridger_debug && (h->nlmsg_flags & NLM_F_ACK_TLVS)) {
    /* NETLINK_CAP_ACK omits the original request payload. */
    struct nlattr *why = nlmsg_find_attr(h, sizeof(*ack), NLMSGERR_ATTR_MSG);
    if (why)
      D("RTM %u: %.*s\n", ack->msg.nlmsg_type, nla_len(why),
        (char *)nla_data(why));
  }
  return ack->error;
}

/* The largest request is Flower with an IFNAMSIZ name, tagged match,
 * POP, PUSH and mirred (304 bytes on Linux 6.12). Replies and dumps use
 * separate buffers. sendto() finishes before any reply callback runs. */
struct nl_msg *netlink_message(int type, int flags, void *header, size_t size) {
  if (!outgoing) {
    outgoing = nlmsg_alloc_size(384);
    if (!outgoing)
      return NULL;
  }
  *nlmsg_hdr(outgoing) = (struct nlmsghdr){
      .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = type, .nlmsg_flags = flags};
  if (nlmsg_append(outgoing, header, size, NLMSG_ALIGNTO))
    return NULL;
  return outgoing;
}

static int request(struct nl_msg *msg, void (*get)(struct nlmsghdr *, void *),
                   int (*dump)(struct nlmsghdr *, void *), void *ctx, void *buf,
                   size_t size) {
  struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
  struct nlmsghdr *h = nlmsg_hdr(msg);
  uint32_t id = ++seq;
  int error = 0;
  bool interrupted = false;

  h->nlmsg_pid = port;
  h->nlmsg_seq = id;
  h->nlmsg_flags = (h->nlmsg_flags & ~NLM_F_ACK) | NLM_F_REQUEST;
  if (dump)
    h->nlmsg_flags |= NLM_F_DUMP;
  else if (!get)
    h->nlmsg_flags |= NLM_F_ACK;

  ssize_t n = sendto(cmd, h, h->nlmsg_len, 0, (struct sockaddr *)&kernel,
                     sizeof(kernel));
  if (n < 0)
    error = -errno;
  else if ((size_t)n != h->nlmsg_len)
    error = -EIO;
  if (error)
    return error;

  for (;;) {
    int len = receive(cmd, buf, size);
    if (len < 0)
      return len;
    for (h = buf; len > 0 && nlmsg_ok(h, len); h = nlmsg_next(h, &len)) {
      if (h->nlmsg_seq != id)
        continue;
      if (h->nlmsg_type == NLMSG_OVERRUN)
        return -ENOBUFS;
      if (h->nlmsg_type == NLMSG_ERROR)
        return ack_error(h);
      if (h->nlmsg_flags & NLM_F_DUMP_INTR)
        interrupted = true;
      if (dump && h->nlmsg_type == NLMSG_DONE) {
        int status;
        if (!nlmsg_valid_hdr(h, sizeof(status)))
          return -EBADMSG;
        memcpy(&status, nlmsg_data(h), sizeof(status));
        if (interrupted)
          return -EINTR;
        return status ? status : error;
      }
      if (h->nlmsg_type < NLMSG_MIN_TYPE)
        continue;
      if (get) {
        get(h, ctx);
        return 0;
      }
      if (dump) {
        int ret = dump(h, ctx);
        if (!error)
          error = ret;
      }
    }
    if (len > 0)
      return -EBADMSG;
  }
}

int netlink_do(struct nl_msg *msg) {
  alignas(8) unsigned char buf[CMD_BUF_SIZE];

  return request(msg, NULL, NULL, NULL, buf, sizeof(buf));
}

int netlink_get(struct nl_msg *msg, void (*cb)(struct nlmsghdr *, void *),
                void *ctx) {
  alignas(8) unsigned char buf[CMD_BUF_SIZE];

  return request(msg, cb, NULL, ctx, buf, sizeof(buf));
}

int netlink_dump(struct nl_msg *msg, int (*cb)(struct nlmsghdr *, void *),
                 void *ctx) {
  alignas(8) unsigned char buf[DUMP_BUF_SIZE];

  return request(msg, NULL, cb, ctx, buf, sizeof(buf));
}

bool netlink_ready(void) { return ready && !stopping; }

void netlink_resync(void) {
  if (stopping)
    return;
  int delay = ready ? 0 : 50;
  ready = false;
  uloop_timeout_set(&timer, delay);
}

bool netlink_notices_empty(void) {
  char byte;

  if (recv(notices.fd, &byte, 1, MSG_PEEK) >= 0)
    return false;
  if (errno == EAGAIN)
    return true;
  netlink_resync();
  return false;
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
    if (topology_message(h, false))
      netlink_resync();
    break;
  case NLMSG_OVERRUN:
  case NLMSG_ERROR:
    netlink_resync();
    break;
  }
}

static void drain_notices(void) {
  /* Notification handlers can issue synchronous commands. */
  alignas(8) unsigned char buf[NOTICE_BUF_SIZE];

  while (ready) {
    int len = receive(notices.fd, buf, sizeof(buf));
    if (len == -EAGAIN)
      return;
    if (len < 0) {
      netlink_resync();
      return;
    }
    struct nlmsghdr *h = (void *)buf;
    while (len > 0 && nlmsg_ok(h, len)) {
      notification(h);
      if (!ready)
        return;
      h = nlmsg_next(h, &len);
    }
    if (len > 0)
      netlink_resync();
  }
}

static int discard_notices(void) {
  char byte;

  while (recv(notices.fd, &byte, 1, 0) >= 0 || errno == ENOBUFS ||
         errno == EINTR)
    ;
  return errno == EAGAIN ? 0 : -errno;
}

static void readable(struct uloop_fd *fd, unsigned int events) {
  if (ready)
    drain_notices();
  else
    discard_notices();
}

static int sync_reply(struct nlmsghdr *h, void *ctx) {
  return topology_message(h, true);
}

static int dump_topology(int type, void *data, size_t size) {
  struct nl_msg *msg = netlink_message(type, 0, data, size);
  return msg ? netlink_dump(msg, sync_reply, NULL) : -ENOMEM;
}

static void sync_topology(struct uloop_timeout *t) {
  struct ifinfomsg link = {.ifi_family = AF_UNSPEC};
  struct br_vlan_msg vlan = {.family = AF_BRIDGE};

  ready = false;
  topology_begin();
  int err = discard_notices();
  if (!err)
    err = dump_topology(RTM_GETLINK, &link, sizeof(link));
  if (!err)
    err = dump_topology(RTM_GETVLAN, &vlan, sizeof(vlan));
  if (err) {
    D("Topology sync: %s\n", strerror(-err));
    uloop_timeout_set(t, 500);
    return;
  }
  if (!orphans_cleaned) {
    hooks_cleanup_orphans();
    orphans_cleaned = true;
  }
  topology_ready();
  ready = true;
  drain_notices();
}

int netlink_init(void) {
  int err = open_socket(true);
  if (err)
    return err;
  err = open_socket(false);
  if (err) {
    uloop_fd_delete(&notices);
    close(notices.fd);
    return err;
  }
  uloop_timeout_set(&timer, 0);
  return 0;
}

void netlink_stop(void) {
  ready = false;
  uloop_timeout_cancel(&timer);
  uloop_fd_delete(&notices);
  close(notices.fd);
  close(cmd);
  nlmsg_free(outgoing);
  outgoing = NULL;
}
