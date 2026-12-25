/* A clsact is shared. Only our named, exact filters belong to this process. */
#include "bridger.h"
#include <arpa/inet.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

#define FILTER_HANDLE 0x627267
#define FILTER_NAME "bridger:tc"
#define CLSACT_HANDLE TC_H_MAKE(TC_H_CLSACT, 0)
#define INGRESS TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)
#define EGRESS TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS)

static const uint32_t scan_parents[] = {INGRESS, EGRESS};
enum { ISOLATION, UPSTREAM, MAT_EGRESS, MAT_INGRESS };

static const struct {
  uint16_t priority;
  uint32_t parent;
} points[] = {
    /* Establish isolation before redirecting any upstream frames. */
    [ISOLATION] = {BRIDGER_PRIO_POLICY, EGRESS},
    [UPSTREAM] = {BRIDGER_PRIO_POLICY, INGRESS},
    [MAT_EGRESS] = {BRIDGER_PRIO_MAT, EGRESS},
    [MAT_INGRESS] = {BRIDGER_PRIO_MAT, INGRESS},
    {BRIDGER_PRIO_BPF, INGRESS},
    {BRIDGER_PRIO_BPF, EGRESS},
};

struct filter {
  int fd;
  uint32_t want, installed, unconfirmed;
  uint64_t retry;
};

enum operation { SCAN, PREPARE, VERIFY, ATTACH, DETACH, CHECK_CLSACT };

/* One operation per device. Tokens, never pointers, cross callbacks: both
 * the array and the interface occupying an ifindex can change meanwhile. */
struct port {
  struct dev_ref dev;
  struct filter filters[ARRAY_SIZE(points)];
  bool clsact;
  unsigned scanned;
  uint64_t token, retry;
  enum operation op;
  unsigned point;
};

static struct port *ports;
static size_t count, capacity;
static uint64_t serial;

static void run(struct uloop_timeout *t);
static int submit(struct port *p, enum operation op);
static struct uloop_timeout work = {.cb = run};

static void wake(unsigned ms) {
  if (!work.pending || uloop_timeout_remaining64(&work) > ms)
    uloop_timeout_set(&work, ms);
}

static struct port *get_port(uint32_t index, bool create) {
  for (size_t i = 0; i < count; ++i)
    if (ports[i].dev.ifindex == index)
      return &ports[i];
  if (!create || stopping)
    return NULL;

  if (count == capacity) {
    size_t n = capacity ? capacity * 2 : 16;
    struct port *new = reallocarray(ports, n, sizeof(*ports));
    if (!new)
      return NULL;
    ports = new;
    capacity = n;
  }
  ports[count] = (struct port){.dev.ifindex = index};
  return &ports[count++];
}

void hooks_device(struct device *dev, bool removed) {
  struct port *p = get_port(dev->id.ifindex, !removed);
  if (!p)
    return;
  if (removed) {
    /* DELLINK already destroyed all filters on that instance. */
    if (!p->dev.generation || same_dev(p->dev, dev->id)) {
      *p = ports[--count];
      wake(0);
    }
    return;
  }
  if (p->dev.generation && !same_dev(p->dev, dev->id))
    *p = (struct port){};
  p->dev = dev->id;
  wake(0);
}

static bool confirmed(const struct port *p, unsigned i, bool required) {
  const struct filter *f = &p->filters[i];

  return !!f->want == required && f->installed == f->want && !f->unconfirmed &&
         !(p->token && p->point == i);
}

static bool redirect_ready(const struct port *p) {
  if (!p->clsact || p->scanned < ARRAY_SIZE(scan_parents) || !netlink_ready())
    return false;

  const struct device *dev = device_resolve(p->dev);
  return dev && !(dev->fixed && dev->refresh) &&
         confirmed(p, ISOLATION, dev->fixed) &&
         confirmed(p, UPSTREAM, dev->fixed);
}

static int attach_point(unsigned prio, uint32_t parent) {
  for (size_t i = 0; i < ARRAY_SIZE(points); ++i)
    if (points[i].priority == prio && points[i].parent == parent)
      return i;
  return -1;
}

/* The STA and TAP have independent completion streams. An ordinary
 * accelerator is optional; a required guard on either side is not. */
bool hooks_mat_ready(const struct device *dev, bool ingress) {
  struct port *p = get_port(dev->id.ifindex, false);

  return p && same_dev(p->dev, dev->id) && redirect_ready(p) &&
         confirmed(p, ingress ? MAT_INGRESS : MAT_EGRESS, true);
}

int bridger_nl_bpf_attach(int ifindex, int fd, unsigned prio, bool ingress) {
  int i = attach_point(prio, ingress ? INGRESS : EGRESS);
  struct bpf_prog_info info = {};
  uint32_t len = sizeof(info);

  if (i < 0 || ifindex <= 0 || fd < 0 || stopping)
    return -EINVAL;
  if (bpf_prog_get_info_by_fd(fd, &info, &len))
    return -errno;

  struct port *p = get_port(ifindex, true);
  if (!p)
    return -ENOMEM;
  p->filters[i].fd = fd;
  p->filters[i].want = info.id;
  wake(0);
  return 0;
}

void bridger_nl_bpf_detach(int ifindex, unsigned prio, bool ingress) {
  int i = attach_point(prio, ingress ? INGRESS : EGRESS);
  struct port *p = get_port(ifindex, false);
  if (p && i >= 0 && p->filters[i].want) {
    p->filters[i].want = 0;
    p->filters[i].retry = 0;
    wake(0);
  }
}

static struct nl_msg *message(struct port *p) {
  unsigned i = p->point;
  bool qdisc = p->op == PREPARE || p->op == CHECK_CLSACT;
  struct tcmsg tc = {.tcm_ifindex = p->dev.ifindex};
  int type, flags = 0;

  if (p->op == SCAN) {
    type = RTM_GETTFILTER;
    tc.tcm_parent = scan_parents[p->scanned];
  } else if (qdisc) {
    /* qdisc_get_notify() only reports back to the requester with ECHO. */
    type = p->op == PREPARE ? RTM_NEWQDISC : RTM_GETQDISC;
    flags = p->op == PREPARE ? NLM_F_CREATE | NLM_F_EXCL : NLM_F_ECHO;
    tc.tcm_parent = TC_H_CLSACT;
    tc.tcm_handle = CLSACT_HANDLE;
  } else {
    type = p->op == VERIFY   ? RTM_GETTFILTER
           : p->op == ATTACH ? RTM_NEWTFILTER
                             : RTM_DELTFILTER;
    tc.tcm_parent = points[i].parent;
    tc.tcm_info =
        TC_H_MAKE((uint32_t)points[i].priority << 16, htons(ETH_P_ALL));
    tc.tcm_handle = FILTER_HANDLE;
    if (p->op == ATTACH)
      flags |=
          p->filters[i].installed ? NLM_F_REPLACE : NLM_F_CREATE | NLM_F_EXCL;
  }

  struct nl_msg *msg = nlmsg_alloc_simple(type, flags);
  if (!msg)
    return NULL;
  if (nlmsg_append(msg, &tc, sizeof(tc), NLMSG_ALIGNTO) < 0)
    goto fail;
  if (p->op == SCAN)
    return msg;
  if (nla_put_string(msg, TCA_KIND, qdisc ? "clsact" : "bpf") < 0)
    goto fail;
  if (p->op == ATTACH) {
    struct nlattr *opts = nla_nest_start(msg, TCA_OPTIONS);
    if (!opts || nla_put_u32(msg, TCA_BPF_FD, p->filters[i].fd) < 0 ||
        nla_put_string(msg, TCA_BPF_NAME, FILTER_NAME) < 0 ||
        nla_put_u32(msg, TCA_BPF_FLAGS, TCA_BPF_FLAG_ACT_DIRECT) < 0 ||
        nla_put_u32(msg, TCA_BPF_FLAGS_GEN, TCA_CLS_FLAGS_SKIP_HW) < 0)
      goto fail;
    nla_nest_end(msg, opts);
  }
  return msg;
fail:
  nlmsg_free(msg);
  return NULL;
}

static bool is_clsact(const struct port *p, struct nlmsghdr *msg) {
  struct nlattr *attrs[TCA_MAX + 1];
  struct tcmsg *tc = NLMSG_DATA(msg);

  return msg->nlmsg_type == RTM_NEWQDISC &&
         !nlmsg_parse(msg, sizeof(*tc), attrs, TCA_MAX, NULL) &&
         tc->tcm_family == AF_UNSPEC &&
         tc->tcm_ifindex == (int)p->dev.ifindex &&
         tc->tcm_parent == TC_H_CLSACT && tc->tcm_handle == CLSACT_HANDLE &&
         attrs[TCA_KIND] && !nla_strcmp(attrs[TCA_KIND], "clsact");
}

/* Ignore class headers, other chains, shared blocks and foreign filters. */
static bool observe(struct port *p, struct nlmsghdr *msg) {
  struct nlattr *attrs[TCA_MAX + 1], *opts[TCA_BPF_MAX + 1];
  struct tcmsg *tc = NLMSG_DATA(msg);

  if (msg->nlmsg_type != RTM_NEWTFILTER ||
      msg->nlmsg_len < NLMSG_LENGTH(sizeof(*tc)) ||
      tc->tcm_ifindex != (int)p->dev.ifindex || !tc->tcm_handle)
    return false;
  if (p->op == SCAN && tc->tcm_parent == INGRESS)
    offload_observe(msg);

  int i = attach_point(tc->tcm_info >> 16, tc->tcm_parent);
  if (i < 0 || (p->op == VERIFY && i != (int)p->point) ||
      tc->tcm_handle != FILTER_HANDLE ||
      (uint16_t)tc->tcm_info != htons(ETH_P_ALL) ||
      nlmsg_parse(msg, sizeof(*tc), attrs, TCA_MAX, NULL) < 0 ||
      (attrs[TCA_CHAIN] &&
       (nla_len(attrs[TCA_CHAIN]) != 4 || nla_get_u32(attrs[TCA_CHAIN]))) ||
      !attrs[TCA_KIND] || nla_strcmp(attrs[TCA_KIND], "bpf") ||
      !attrs[TCA_OPTIONS] ||
      nla_parse_nested(opts, TCA_BPF_MAX, attrs[TCA_OPTIONS], NULL) < 0 ||
      !opts[TCA_BPF_NAME] || nla_strcmp(opts[TCA_BPF_NAME], FILTER_NAME) ||
      !opts[TCA_BPF_ID] || nla_len(opts[TCA_BPF_ID]) != sizeof(uint32_t))
    return false;

  struct filter *f = &p->filters[i];
  uint32_t id = nla_get_u32(opts[TCA_BPF_ID]);
  /* After discovery, a matching name alone is not enough. A lost ACK
   * can leave either the previous program or the submitted replacement. */
  if (!id || (p->op == VERIFY && id != f->installed && id != f->unconfirmed))
    return false;
  /* A dump identifies a candidate, not an installation. A successful
   * GET can confirm our running program, or authorize one write now. */
  f->installed = id;
  f->unconfirmed = p->op == SCAN || id != f->want ? id : 0;
  return true;
}

static bool can_attach(const struct port *p, unsigned i) {
  /* A TAP request can precede NEWLINK. Bind every install ACK to a
   * generation that hooks_device() will discard on ifindex reuse. */
  if (!p->dev.generation)
    return false;
  if (i == ISOLATION)
    return p->clsact;
  if (i == UPSTREAM)
    return p->clsact && confirmed(p, ISOLATION, true);
  return redirect_ready(p);
}

static void defer(struct port *p, unsigned ms) {
  uint64_t retry = now_ms() + ms;

  if (p->op == VERIFY || p->op == ATTACH || p->op == DETACH)
    p->filters[p->point].retry = retry;
  else
    p->retry = retry;
}

static void completed(uint64_t token, int error, struct nlmsghdr *reply) {
  struct port *p = NULL;
  for (size_t i = 0; i < count; ++i)
    if (ports[i].token == token) {
      p = &ports[i];
      break;
    }
  if (!p)
    return;
  if (p->op == SCAN && reply) {
    observe(p, reply);
    return;
  }

  struct filter *f = &p->filters[p->point];
  p->token = 0;
  switch (p->op) {
  case SCAN:
    if (!error)
      p->scanned++;
    break;
  case PREPARE:
    /* EXCL also returns EEXIST for a legacy ingress qdisc. */
    p->clsact = !error;
    if (error == -EEXIST && !stopping)
      error = submit(p, CHECK_CLSACT);
    break;
  case CHECK_CLSACT:
    if (!error && (!reply || !is_clsact(p, reply)))
      error = -EBADMSG;
    p->clsact = !error;
    break;
  case VERIFY:
    if (!error && reply && observe(p, reply)) {
      /* TC has no atomic compare-and-delete. Submit in this callback,
       * never carry authorization over a retry or event-loop turn. */
      if (f->want != f->installed && (!f->want || can_attach(p, p->point)))
        error = submit(p, f->want ? ATTACH : DETACH);
    } else if (!error || error == -ENOENT || error == -EINVAL ||
               error == -ENODEV) {
      /* Missing classifier/chain or a different owner's handle. */
      f->installed = f->unconfirmed = 0;
      error = !error && f->want ? -EEXIST : 0;
    }
    break;
  case ATTACH:
  case DETACH:
    if (!error || (p->op == DETACH && (error == -ENOENT || error == -ENODEV))) {
      f->installed = p->op == ATTACH ? f->unconfirmed : 0;
      /* A late ADD after withdrawal must still be verified. */
      f->unconfirmed = f->installed == f->want ? 0 : f->installed;
      error = 0;
    } else if (error == -ENOENT || error == -EINVAL) {
      p->clsact = false;
    }
    break;
  }
  if (error) {
    D("TC ifindex %u op %u: %s\n", p->dev.ifindex, p->op, strerror(-error));
    defer(p, 500);
  }
  wake(0);
}

static int submit(struct port *p, enum operation op) {
  p->op = op;
  struct nl_msg *msg = message(p);
  if (!msg)
    return -ENOMEM;

  uint64_t token = ++serial;
  enum request_kind kind = op == DETACH ? REQ_CLEANUP : REQ_WRITE;
  if (op == CHECK_CLSACT)
    kind = REQ_QUERY;
  else if (op == VERIFY)
    kind = p->filters[p->point].want ? REQ_QUERY : REQ_CLEANUP_QUERY;
  int err = op == SCAN ? netlink_dump(msg, completed, token)
                       : netlink_submit(msg, kind, completed, token);
  if (!err) {
    p->token = token;
    if (op == ATTACH || op == DETACH) {
      struct filter *f = &p->filters[p->point];

      /* The write may have succeeded even if we missed its ACK.
       * Keep the affected program ID until confirmed by ACK or
       * VERIFY, even if a reload changes want in the meantime. */
      f->unconfirmed = op == ATTACH ? f->want : f->installed;
    }
  }
  return err;
}

static bool waiting(uint64_t retry, uint64_t now) {
  if (retry <= now)
    return false;
  wake(retry - now);
  return true;
}

static void start_op(struct port *p, enum operation op) {
  int err = submit(p, op);
  if (err) {
    defer(p, err == -EAGAIN ? 10 : 500);
    wake(0);
  }
}

static void reconcile(struct port *p, uint64_t now, bool need_clsact) {
  /* Prefer removals in reverse attach order (redirects before guards).
   * They need neither a new clsact nor a successful attach elsewhere. */
  int target = -1;
  for (unsigned i = 0; i < ARRAY_SIZE(points); ++i) {
    struct filter *f = &p->filters[i];
    if (f->want)
      need_clsact = true;
    if ((!f->unconfirmed && f->want == f->installed) || waiting(f->retry, now))
      continue;
    if (!f->want || (target < 0 && can_attach(p, i)))
      target = i;
  }
  if (target >= 0) {
    struct filter *f = &p->filters[target];
    p->point = target;
    /* Only confirmed programs on this device own their reserved
     * position. Replacements, inherited and uncertain writes use GET. */
    if (!f->want && !f->unconfirmed && (stopping || netlink_ready()))
      start_op(p, DETACH);
    else
      start_op(p, f->unconfirmed || f->installed ? VERIFY : ATTACH);
  } else if (!stopping && need_clsact && !p->clsact &&
             !waiting(p->retry, now)) {
    start_op(p, PREPARE);
  }
}

int hooks_prepare(uint32_t ifindex) {
  struct port *p = get_port(ifindex, true);
  if (!p)
    return -ENOMEM;
  /* A DSA conduit may need clsact for Flower alone. Offload retries
   * while the rule is wanted, so do not latch demand on the port. */
  if (!p->clsact) {
    if (p->scanned < ARRAY_SIZE(scan_parents))
      wake(0);
    else if (!p->token)
      reconcile(p, now_ms(), true);
    return -EAGAIN;
  }

  /* A stale Flower on another device can occupy the same PPE key. */
  for (size_t i = 0; i < count; i++)
    if (ports[i].scanned < ARRAY_SIZE(scan_parents))
      return -EAGAIN;
  return redirect_ready(p) ? 0 : -EAGAIN;
}

static void run(struct uloop_timeout *t) {
  uint64_t now = now_ms();
  bool scanning = false;

  for (size_t i = 0; i < count; ++i)
    if (ports[i].token && ports[i].op == SCAN) {
      scanning = true;
      break;
    }

  for (size_t i = 0; i < count; ++i) {
    struct port *p = &ports[i];
    if (p->token)
      continue;
    if (!stopping && p->scanned < ARRAY_SIZE(scan_parents)) {
      if (scanning || !netlink_ready() || waiting(p->retry, now))
        continue;
      start_op(p, SCAN);
      scanning = p->token != 0;
    } else {
      reconcile(p, now, false);
    }
  }
  bridger_mat_reconcile();
}

void hooks_stop(void) {
  for (size_t i = 0; i < count; ++i) {
    for (size_t j = 0; j < ARRAY_SIZE(points); ++j) {
      ports[i].filters[j].want = 0;
      ports[i].filters[j].retry = 0;
    }
  }
  wake(0);
}

bool hooks_busy(void) {
  for (size_t i = 0; i < count; ++i) {
    if (ports[i].token)
      return true;
    for (size_t j = 0; j < ARRAY_SIZE(points); ++j)
      if (ports[i].filters[j].installed || ports[i].filters[j].unconfirmed)
        return true;
  }
  return false;
}

void hooks_free(void) {
  uloop_timeout_cancel(&work);
  free(ports);
  ports = NULL;
  count = capacity = 0;
}
