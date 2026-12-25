#include "bridger.h"
#include "internal.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <libubox/blobmsg.h>
#include <limits.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/random.h>

enum { RETRY_MS = 5000, PING_MS = 5000, QUIET_MS = 3 * PING_MS };
static struct mat *domains[8];
static unsigned ndomains;

static void start(struct mat *m);

static void arm(struct mat *m) {
  uint64_t first = 0;
  for (unsigned i = 0; i < MAT_TASKS; i++)
    if (m->due[i] && (!first || first > m->due[i]))
      first = m->due[i];

  if (first == m->armed)
    return;
  m->armed = first;
  if (!first) {
    uloop_timeout_cancel(&m->alarm);
    return;
  }

  uint64_t now = now_ms();
  uint64_t delay = first > now ? first - now : 0;
  uloop_timeout_set(&m->alarm, delay > INT_MAX ? INT_MAX : (int)delay);
}

void mat_deadline(struct mat *m, enum mat_task what, uint64_t when) {
  if (m->due[what] && m->due[what] <= when)
    return;
  m->due[what] = when;
  if (!m->armed || m->armed > when)
    arm(m);
}

bool mat_emit(struct mat *m, uint8_t *eth, size_t size, bool down) {
  ssize_t n;
  if (m->blocked && mat_u16(eth + 12) != MAT_LOOP_PROTO) {
    m->dropped++;
    return false;
  }
  if (down) {
    n = write(m->tap.fd, eth, size);
  } else {
    memcpy(eth + 6, m->radio, 6);
    n = send(m->packet, eth, size, 0);
  }
  if (n != (ssize_t)size) {
    m->dropped++;
    return false;
  }
  if (down)
    m->tx_down++;
  else
    m->tx_up++;
  return true;
}

static void block(struct mat *m, bool value) {
  if (value != m->blocked) {
    m->blocked = value;
    /* A guard can hide a valid answer even to a probe sent before it. */
    if (value)
      for (unsigned i = 0; i < m->count; i++)
        m->hosts[i]->probe_sent = false;
    int err = mat_path_publish(m);
    if (err)
      D("MAT %s: cannot update loop guard: %s\n", m->station, strerror(-err));
    D("MAT %s: loop guard %s\n", m->station, value ? "blocked" : "released");
  }
  m->due[MAT_RESUME] = value ? now_ms() + QUIET_MS : 0;
  arm(m);
}

static const uint8_t signature[] = {'M', 'A', 'T', 1};

static void ping(struct mat *m) {
  uint8_t frame[60] = {};
  memset(frame, 255, 6);
  mat_set16(frame + 12, MAT_LOOP_PROTO);
  memcpy(frame + 14, signature, sizeof(signature));
  memcpy(frame + 18, &m->nonce, 8);
  mat_emit(m, frame, sizeof(frame), false);
  mat_deadline(m, MAT_PING, now_ms() + PING_MS);
}

/* The lower nonce wins. Keep relaying probes while blocked: withdrawing
 * the ordinary data path must not make a persistent loop look repaired.
 */
static void loop_frame(struct mat *m, struct mat_frame *f) {
  uint64_t id, now = now_ms();
  if (f->size < 26 || memcmp(f->eth + 14, signature, sizeof(signature)))
    return;
  memcpy(&id, f->eth + 18, 8);
  if (!f->down) {
    if (id == m->nonce && (now >= m->peer_until || m->nonce > m->peer))
      block(m, true);
    return;
  }
  if (id == m->nonce)
    return;
  if (now >= m->peer_until || id <= m->peer) {
    m->peer = id;
    m->peer_until = now + QUIET_MS;
    if (m->blocked && id > m->nonce)
      block(m, false);
  }
  mat_emit(m, f->eth, f->size, true);
}

static void timeout(struct uloop_timeout *alarm) {
  struct mat *m = container_of(alarm, struct mat, alarm);
  uint64_t now = now_ms();
  m->armed = 0;
  for (unsigned i = 0; i < MAT_TASKS; i++) {
    if (!m->due[i] || m->due[i] > now)
      continue;
    m->due[i] = 0;
    switch (i) {
    case MAT_START:
      start(m);
      break;
    case MAT_PING:
      ping(m);
      break;
    case MAT_RESUME:
      block(m, false);
      break;
    default:
      mat_expire(m, i, now);
      break;
    }
  }
  arm(m);
}

static bool ip_frame(struct mat *m, struct mat_frame *f, bool v6) {
  uint8_t addr[16], *p = f->ip;
  size_t bytes = f->size - ETH_HLEN;
  if (v6) {
    if (bytes < 40 || (*p >> 4) != 6 || mat_mapped(p + 8) || mat_mapped(p + 24))
      return false;
    f->length = mat_u16(p + 4);
    if (f->length > bytes - 40)
      return false;
    f->payload = p + 40;
    unsigned next = p[6];
    bool fragmented = false, authenticated = false;
    while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
           next == IPPROTO_DSTOPTS || next == IPPROTO_FRAGMENT ||
           next == IPPROTO_AH) {
      if (f->length < 8)
        return false;
      size_t skip = 8u * (f->payload[1] + 1);
      if (next == IPPROTO_FRAGMENT) {
        if (mat_u16(f->payload + 2) & 0xfff8)
          break; /* Noninitial fragment: no upper-layer header. */
        fragmented = true;
        skip = 8;
      } else if (next == IPPROTO_AH) {
        authenticated = true;
        skip = 4u * (f->payload[1] + 2);
      }
      if (skip > f->length)
        return false;
      next = f->payload[0];
      f->length -= skip;
      f->payload += skip;
    }
    /* RFC 6980 includes atomic fragments, even when another
     * extension follows Fragment. Never rewrite authenticated data. */
    if (next == IPPROTO_ICMPV6 && f->length && f->payload[0] >= 133 &&
        f->payload[0] <= 137) {
      if (fragmented)
        return false;
      if (!authenticated)
        return mat_nd(m, f);
    }
    if (!fragmented && !authenticated && next == IPPROTO_UDP &&
        f->length >= 8 && mat_u16(f->payload) == (f->down ? 547 : 546) &&
        mat_u16(f->payload + 2) == (f->down ? 546 : 547))
      return mat_dhcp6(m, f);
    memcpy(addr, p + (f->down ? 24 : 8), 16);
  } else {
    if (bytes < 20 || (*p >> 4) != 4)
      return false;
    unsigned hdr = (*p & 15) * 4, total = mat_u16(p + 2);
    if (hdr < 20 || total < hdr || total > bytes)
      return false;
    f->payload = p + hdr;
    f->length = total - hdr;
    if (p[9] == IPPROTO_UDP && !(mat_u16(p + 6) & 0x3fff) && f->length >= 8 &&
        mat_u16(f->payload) == (f->down ? 67 : 68) &&
        mat_u16(f->payload + 2) == (f->down ? 68 : 67))
      return mat_dhcp4(m, f);
    mat_v4(addr, p + (f->down ? 16 : 12));
  }

  if (f->down)
    mat_deliver(m, f, addr);
  else {
    mat_seen(m, addr, f->eth + 6);
    mat_emit(m, f->eth, f->size, false);
  }
  return true;
}

static bool receive(struct mat *m, uint8_t *buf, size_t n) {
  if (n < ETH_HLEN)
    return false;
  bool down = mat_u16(buf + 12) == ETH_P_8021Q;
  if (down) {
    if (n < ETH_HLEN + 4 || (mat_u16(buf + 14) & VID_MASK) != MAT_DOWN_VID)
      return false;
    memmove(buf + 4, buf, 12);
    buf += 4;
    n -= 4;
    m->rx_down++;
  } else {
    m->rx_up++;
  }

  struct mat_frame f = {
      .eth = buf, .ip = buf + ETH_HLEN, .size = n, .down = down};
  unsigned type = mat_u16(buf + 12);
  if (type == MAT_LOOP_PROTO) {
    loop_frame(m, &f);
    return true;
  }
  if (m->blocked || (buf[6] & 1) || !memcmp(buf + 6, m->radio, 6))
    return false;
  if (type == ETH_P_ARP)
    return mat_arp(m, &f);
  if (type == ETH_P_IP || type == ETH_P_IPV6)
    return ip_frame(m, &f, type == ETH_P_IPV6);
  /* No address key or protocol translator for other EtherTypes. */
  return false;
}

static void tap_read(struct uloop_fd *fd, unsigned events) {
  static uint8_t buf[MAT_FRAME_SIZE + 4];
  struct mat *m = container_of(fd, struct mat, tap);
  for (int budget = 64; budget; budget--) {
    ssize_t n = read(fd->fd, buf, sizeof(buf));
    if (n <= 0)
      break;
    if (!receive(m, buf, n))
      m->dropped++;
  }
}

static bool disable_ipv6(const char *name, bool off, int packet) {
  char file[IFNAMSIZ + 64], state;
  snprintf(file, sizeof(file), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", name);
  int fd = open(file, O_CLOEXEC | O_RDWR);
  if (fd < 0)
    return false;
  /* A resync changes our generation, not the socket binding. Linux
   * af_packet invalidates the latter on NETDEV_UNREGISTER, so even a
   * reused name and ifindex cannot inherit the old STA's sysctl. */
  if (packet >= 0) {
    struct sockaddr_ll addr;
    socklen_t len = sizeof(addr);
    if (getsockname(packet, (struct sockaddr *)&addr, &len) ||
        addr.sll_ifindex <= 0 ||
        (unsigned)addr.sll_ifindex != if_nametoindex(name)) {
      close(fd);
      return false;
    }
  }
  bool changed = pread(fd, &state, 1, 0) == 1 && state == (off ? '0' : '1') &&
                 pwrite(fd, off ? "1" : "0", 1, 0) == 1;
  close(fd);
  return changed;
}

static int make_port(struct mat *m) {
  struct ifreq req = {.ifr_flags = IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL};
  strcpy(req.ifr_name, m->port);
  m->tap.fd = open("/dev/net/tun", O_NONBLOCK | O_RDWR | O_CLOEXEC);
  if (m->tap.fd < 0 || ioctl(m->tap.fd, TUNSETIFF, &req))
    return -1;
  if (ioctl(m->packet, SIOCGIFINDEX, &req))
    return -1;
  m->proxy.ifindex = req.ifr_ifindex;
  /* Names are unique, but an index can be reused before DELLINK or
   * while reconciling the previous generation after a resync. */
  if (m->proxy.ifindex == m->sta.ifindex)
    return -1;
  for (unsigned i = 0; i < ndomains; i++) {
    const struct mat *other = domains[i];
    if (!other->phase)
      continue;
    if (other->sta.ifindex == m->proxy.ifindex ||
        other->proxy.ifindex == m->proxy.ifindex ||
        other->sta.ifindex == m->sta.ifindex ||
        other->proxy.ifindex == m->sta.ifindex)
      return -1;
  }
  if (ioctl(m->packet, SIOCGIFHWADDR, &req))
    return -1;
  /* Do not source resolution requests from a local bridge FDB entry. */
  memcpy(m->local, req.ifr_hwaddr.sa_data, 6);
  m->local[0] |= 2;
  m->local[5] ^= 0x80;
  disable_ipv6(m->port, true, -1);

  strcpy(req.ifr_name, m->station);
  if (ioctl(m->packet, SIOCGIFMTU, &req))
    return -1;
  strcpy(req.ifr_name, m->port);
  /* Keep the new TAP down while TC installation is outstanding. */
  if (ioctl(m->packet, SIOCSIFMTU, &req))
    return -1;
  if (!*m->bridge)
    return 0;
  strcpy(req.ifr_name, m->bridge);
  req.ifr_ifindex = m->proxy.ifindex;
  return ioctl(m->packet, SIOCBRADDIF, &req);
}

static void stop(struct mat *m) {
  uloop_timeout_cancel(&m->alarm);
  m->armed = 0;
  memset(m->due, 0, sizeof(m->due));
  uloop_fd_delete(&m->tap);
  if (m->phase) {
    m->phase = MAT_STOPPED;
    /* Retire decisions before closing the TAP, not at the later DELLINK. */
    if (!stopping && m->proxy.generation)
      flow_invalidate(m->proxy);
    mat_path_close(m);
    mat_clear(m);
    char name[IFNAMSIZ];
    if (m->restore_ipv6 && if_indextoname(m->sta.ifindex, name))
      disable_ipv6(name, false, m->packet);
    m->restore_ipv6 = false;
  }
  if (m->tap.fd >= 0)
    close(m->tap.fd);
  if (m->packet >= 0)
    close(m->packet);
  m->packet = m->tap.fd = -1;
  m->sta = m->proxy = m->master = (struct dev_ref){};
  m->blocked = false;
  m->peer_until = 0;
}

static void retry(struct mat *m) {
  stop(m);
  mat_deadline(m, MAT_START, now_ms() + RETRY_MS);
}

static void start(struct mat *m) {
  struct device *s = device_get_by_name(m->station);
  if (!s || !netlink_ready() || m->phase)
    return;
  if (*m->bridge) {
    struct device *br = device_get_by_name(m->bridge);
    if (!br || !br->bridge)
      return; /* its link event will start us */
    m->master = br->id;
  }
  m->sta = s->id;
  m->link = s->carrier;
  memcpy(m->radio, s->addr, 6);
  struct sockaddr_ll addr = {.sll_family = AF_PACKET,
                             .sll_ifindex = s->id.ifindex};
  struct packet_mreq join = {.mr_ifindex = addr.sll_ifindex,
                             .mr_type = PACKET_MR_ALLMULTI};
  /* Protocol zero: this socket transmits only. Receive through TAP. */
  m->packet = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (m->packet < 0 ||
      bind(m->packet, (struct sockaddr *)&addr, sizeof(addr)) ||
      setsockopt(m->packet, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &join,
                 sizeof(join)) ||
      getrandom(&m->nonce, sizeof(m->nonce), GRND_NONBLOCK) !=
          sizeof(m->nonce) ||
      make_port(m) || mat_path_open(m)) {
    D("MAT %s: cannot prepare %s, retrying\n", m->station, m->port);
    retry(m);
    return;
  }
  m->phase = MAT_ATTACHING;
}

/* Both RTM_NEWLINK (including bridge membership) and TC confirmations
 * can arrive last. Neither the ordinary accelerator nor PPE is required. */
static void activate(struct mat *m) {
  if (m->phase != MAT_ATTACHING || !m->proxy.generation || !netlink_ready())
    return;
  struct device *s = device_resolve(m->sta), *p = device_resolve(m->proxy);
  if (!s || !p || !hooks_mat_ready(s, true) || !hooks_mat_ready(p, false))
    return;

  struct ifreq req = {};
  if (ioctl(m->tap.fd, TUNGETIFF, &req) || strcmp(req.ifr_name, m->port) ||
      ioctl(m->packet, SIOCGIFFLAGS, &req))
    goto fail;
  req.ifr_flags |= IFF_UP;
  if (ioctl(m->packet, SIOCSIFFLAGS, &req) ||
      uloop_fd_add(&m->tap, ULOOP_READ) || mat_path_publish(m))
    goto fail;

  m->restore_ipv6 = disable_ipv6(m->station, true, m->packet);
  m->phase = MAT_ACTIVE;
  if (m->link)
    ping(m);
  return;
fail:
  D("MAT %s: cannot activate %s, retrying\n", m->station, m->port);
  retry(m);
}

void bridger_mat_reconcile(void) {
  for (unsigned i = 0; i < ndomains; i++)
    activate(domains[i]);
}

void bridger_mat_device_update(struct device *dev) {
  for (unsigned i = 0; i < ndomains; i++) {
    struct mat *m = domains[i];
    if (m->phase && dev->id.ifindex == m->master.ifindex &&
        (!same_dev(dev->id, m->master) || strcmp(dev->ifname, m->bridge)))
      stop(m);
    if (m->phase && dev->id.ifindex == m->proxy.ifindex) {
      if (strcmp(m->port, dev->ifname) ||
          (m->proxy.generation && !same_dev(dev->id, m->proxy))) {
        retry(m);
        continue;
      }
      /* TUNSETIFF notifies before SIOCBRADDIF. Only publish the
       * proxy generation after the first requested join. */
      if (m->master.ifindex && m->master.ifindex != dev->master_ifindex) {
        if (dev->master_ifindex || m->proxy.generation)
          retry(m);
        continue;
      }
      m->proxy = dev->id;
      activate(m);
      continue;
    }
    bool match = !strcmp(m->station, dev->ifname);
    if (m->phase && (match || dev->id.ifindex == m->sta.ifindex) &&
        (!match || !same_dev(dev->id, m->sta) ||
         memcmp(m->radio, dev->addr, 6)))
      stop(m);
    if (!m->phase) {
      if (!m->due[MAT_START] && (match || !strcmp(m->bridge, dev->ifname)))
        start(m);
    } else if (match && m->link != dev->carrier) {
      m->link = dev->carrier;
      mat_clear(m);
      m->due[MAT_PING] = 0;
      m->peer_until = 0;
      if (m->link && m->phase == MAT_ACTIVE)
        ping(m);
      arm(m);
    }
  }
}

void bridger_mat_device_free(struct device *dev) {
  for (unsigned i = 0; i < ndomains; i++) {
    struct mat *m = domains[i];
    if (!m->phase)
      continue;
    if (same_dev(m->sta, dev->id) || same_dev(m->master, dev->id))
      stop(m);
    else if (dev->id.ifindex == m->proxy.ifindex &&
             (!m->proxy.generation || same_dev(m->proxy, dev->id)))
      retry(m);
  }
}

uint32_t mat_station_for(const struct device *dev) {
  for (unsigned i = 0; i < ndomains; i++) {
    struct mat *m = domains[i];
    if (m->phase && dev->id.ifindex == m->proxy.ifindex &&
        (!m->proxy.generation || same_dev(m->proxy, dev->id)))
      return m->sta.ifindex;
  }
  return 0;
}

void mat_seen(struct mat *m, const uint8_t *addr, const uint8_t *mac) {
  if (m->phase == MAT_ACTIVE && m->link && !m->blocked)
    mat_record(m, addr, mac, OBSERVED, 0);
}

int bridger_mat_set(const char *sta, const char *port, const char *bridge) {
  struct mat *m = NULL;
  for (unsigned i = 0; i < ndomains; i++) {
    struct mat *d = domains[i];
    if (!strcmp(sta, d->station))
      m = d;
    else if (!strcmp(port, d->port) || !strcmp(port, d->station) ||
             !strcmp(sta, d->port))
      return -EEXIST;
  }
  if (!m) {
    if (ndomains == ARRAY_SIZE(domains))
      return -ENOSPC;
    m = calloc(1, sizeof(*m));
    if (!m)
      return -ENOMEM;
    m->packet = m->tap.fd = -1;
    m->tap.cb = tap_read;
    m->alarm.cb = timeout;
    strcpy(m->station, sta);
    domains[ndomains++] = m;
  } else if (!strcmp(port, m->port) && !strcmp(bridge, m->bridge)) {
    return 0;
  } else {
    stop(m);
  }
  strcpy(m->port, port);
  strcpy(m->bridge, bridge);
  start(m);
  return 0;
}

static void delete_domain(unsigned i) {
  struct mat *m = domains[i];

  stop(m);
  domains[i] = domains[--ndomains];
  free(m);
}

void bridger_mat_delete(const char *sta) {
  for (unsigned i = 0; i < ndomains; i++) {
    if (strcmp(sta, domains[i]->station))
      continue;
    delete_domain(i);
    return;
  }
}

void bridger_mat_stop(void) {
  while (ndomains)
    delete_domain(ndomains - 1);
}

void bridger_mat_status(struct blob_buf *out) {
  void *all = blobmsg_open_table(out, "client_bridge");
  for (unsigned i = 0; i < ndomains; i++) {
    struct mat *m = domains[i];
    void *entry = blobmsg_open_table(out, m->station);
    blobmsg_add_string(out, "port", m->port);
    if (*m->bridge)
      blobmsg_add_string(out, "bridge", m->bridge);
    blobmsg_add_u8(out, "active", m->phase == MAT_ACTIVE);
    blobmsg_add_u8(out, "loop", m->blocked);
    blobmsg_add_u64(out, "rx_up", m->rx_up);
    blobmsg_add_u64(out, "rx_down", m->rx_down);
    blobmsg_add_u64(out, "tx_up", m->tx_up);
    blobmsg_add_u64(out, "tx_down", m->tx_down);
    blobmsg_add_u64(out, "missed", m->missed);
    blobmsg_add_u64(out, "dropped", m->dropped);
    if (m->phase == MAT_ACTIVE)
      mat_addresses(m, out);
    blobmsg_close_table(out, entry);
  }
  blobmsg_close_table(out, all);
}
