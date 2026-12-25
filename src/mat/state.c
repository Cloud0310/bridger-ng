#include "bridger.h"
#include "internal.h"

#include <arpa/inet.h>
#include <libubox/blobmsg.h>

enum { IDLE_MS = 300000, VERIFY_MS = 2000, RESOLVE_MS = 1000 };
struct mat_pending {
  uint64_t until;
  size_t size;
  uint8_t ip[16], data[];
};

/* Also return the insertion position when adding or removing a binding. */
static struct mat_host *lookup(struct mat *m, const uint8_t *ip, unsigned *at) {
  unsigned low = 0, high = m->count;
  while (low < high) {
    unsigned mid = low + (high - low) / 2;
    if (memcmp(m->hosts[mid]->ip, ip, 16) < 0)
      low = mid + 1;
    else
      high = mid;
  }
  if (at)
    *at = low;
  return low < m->count && !memcmp(m->hosts[low]->ip, ip, 16) ? m->hosts[low]
                                                              : NULL;
}

struct mat_host *mat_find(struct mat *m, const uint8_t *ip) {
  return lookup(m, ip, NULL);
}

/* Stable compaction permits replies for interleaved destinations. */
static void drain(struct mat *m, uint64_t now, const struct mat_host *host) {
  unsigned keep = 0;
  for (unsigned i = 0; i < m->nwaiting; i++) {
    struct mat_pending *q = m->waiting[i];
    if (q->until <= now) {
      m->missed++;
    } else if (host && !memcmp(host->ip, q->ip, 16)) {
      memcpy(q->data, host->mac, 6);
      mat_emit(m, q->data, q->size, true);
    } else {
      m->waiting[keep++] = q;
      continue;
    }
    free(q);
  }
  m->nwaiting = keep;
  m->due[MAT_WAIT] = 0;
  if (keep)
    mat_deadline(m, MAT_WAIT, m->waiting[0]->until);
}

void mat_deliver(struct mat *m, struct mat_frame *f, const uint8_t *ip) {
  uint8_t *dst = f->eth;
  if (*dst & 1)
    goto send;

  bool v4 = mat_mapped(ip);
  if (ip[0] == 0xff) {
    dst[0] = dst[1] = 0x33;
    memcpy(dst + 2, ip + 12, 4);
  } else if (v4 && ip[12] == 255) {
    memset(dst, 255, 6);
  } else if (v4 && (ip[12] >> 4) == 14) {
    memcpy(dst, (uint8_t[]){1, 0, 0x5e, ip[13] & 127, ip[14], ip[15]}, 6);
  } else {
    struct mat_host *h = mat_find(m, ip);
    if (h) {
      memcpy(dst, h->mac, 6);
      goto send;
    }

    uint64_t now = now_ms();
    if (m->nwaiting && m->waiting[0]->until <= now)
      drain(m, now, NULL);
    if (m->nwaiting == ARRAY_SIZE(m->waiting))
      goto missed;

    /* The first frame owns the probe and its fixed retry deadline. */
    for (unsigned i = 0; i < m->nwaiting; i++)
      if (!memcmp(ip, m->waiting[i]->ip, 16))
        goto missed;

    struct mat_pending *q = malloc(sizeof(*q) + f->size);
    if (!q)
      goto missed;
    q->until = now + RESOLVE_MS;
    q->size = f->size;
    memcpy(q->data, f->eth, f->size);
    memcpy(q->ip, ip, 16);
    m->waiting[m->nwaiting++] = q;
    mat_deadline(m, MAT_WAIT, q->until);
    mat_resolve(m, ip, NULL);
    return;
  }
send:
  mat_emit(m, dst, f->size, true);
  return;
missed:
  m->missed++;
}

static bool usable(const uint8_t *ip) {
  if (mat_mapped(ip))
    return ip[12] && ip[12] < 224;
  return ip[0] != 255 && memcmp(ip, (uint8_t[16]){}, 16);
}

void mat_remote_seen(struct mat *m, const uint8_t *ip) {
  if (!usable(ip) || mat_find(m, ip))
    return;
  unsigned i = 0, oldest = 0;
  while (i < m->nremote && memcmp(ip, m->remote[i].ip, 16)) {
    if (m->remote[i].until < m->remote[oldest].until)
      oldest = i;
    i++;
  }
  if (i == ARRAY_SIZE(m->remote))
    i = oldest;
  if (i == m->nremote)
    m->nremote++;
  struct mat_remote *entry = &m->remote[i];
  memcpy(entry->ip, ip, 16);
  entry->until = now_ms() + IDLE_MS;
  mat_deadline(m, MAT_REMOTE, entry->until);
}

static void erase(struct mat *m, unsigned at) {
  struct mat_host *h = m->hosts[at];
  if (m->phase == MAT_ACTIVE && mat_path_bind(m, h->ip, NULL))
    D("MAT %s: binding removal failed\n", m->station);
  free(h);
  m->count--;
  memmove(m->hosts + at, m->hosts + at + 1,
          (m->count - at) * sizeof(*m->hosts));
}

void mat_release(struct mat *m, const uint8_t *ip, const uint8_t *mac) {
  if (ip) {
    unsigned at;
    struct mat_host *h = lookup(m, ip, &at);
    if (h && !memcmp(h->mac, mac, 6))
      erase(m, at);
    return;
  }

  /* A DHCPv4 NAK has no yiaddr. Never tear down this host's v6 leases. */
  for (unsigned i = m->count; i--;) {
    struct mat_host *h = m->hosts[i];
    if (h->origin == LEASE && mat_mapped(h->ip) && !memcmp(mac, h->mac, 6))
      erase(m, i);
  }
}

static bool allowed(struct mat *m, const uint8_t *mac) {
  unsigned n = 0;
  for (unsigned i = 0; i < m->count; i++)
    if (!memcmp(mac, m->hosts[i]->mac, 6) && ++n == 16)
      return false;
  return true;
}

static uint64_t check_at(struct mat_host *h) {
  if (h->probe_until)
    return h->probe_until;
  return h->lease ? h->lease : h->seen + IDLE_MS;
}

static void verify(struct mat *m, struct mat_host *h, uint64_t now) {
  h->probe_until = now + VERIFY_MS;
  mat_deadline(m, MAT_CHECK, h->probe_until);
  h->probe_sent = !m->blocked && mat_resolve(m, h->ip, h->mac);
}

void mat_record(struct mat *m, const uint8_t *ip, const uint8_t *mac,
                enum mat_origin origin, uint32_t seconds) {
  uint64_t now = now_ms();
  if (!usable(ip) || (*mac & 1) || !memcmp(mac, m->radio, 6) ||
      !memcmp(mac, m->local, 6) || !memcmp(mac, (uint8_t[6]){}, 6))
    return;
  if (origin != LEASE)
    for (unsigned i = 0; i < m->nremote; i++)
      if (m->remote[i].until > now && !memcmp(ip, m->remote[i].ip, 16))
        return;

  unsigned at;
  struct mat_host *h = lookup(m, ip, &at);
  if (h && !memcmp(mac, h->mac, 6)) {
    h->seen = now;
    h->probe_until = 0;
    if (origin > h->origin)
      h->origin = origin;
    if (origin == LEASE)
      h->lease = now + 1000ULL * seconds;
    mat_deadline(m, MAT_CHECK, check_at(h));
    return;
  }
  if ((!h && m->count == MAT_MAX_BINDINGS) || !allowed(m, mac))
    return;
  /* Data alone cannot replace a binding. ARP/ND can move an address
   * unless it still has a lease. Verify only the current owner. */
  if (h && (origin == OBSERVED || (origin == NEIGHBOUR && h->lease > now))) {
    if (!h->probe_until)
      verify(m, h, now);
    return;
  }
  if (!h) {
    /* Growing or reordering the sorted array moves only pointers,
     * not the bindings themselves. */
    if (m->count == m->allocated) {
      unsigned cap = m->count ? 2 * m->count : 16;
      void *next = realloc(m->hosts, cap * sizeof(*m->hosts));
      if (!next)
        return;
      m->hosts = next;
      m->allocated = cap;
    }
    h = calloc(1, sizeof(*h));
    if (!h)
      return;
    memcpy(h->ip, ip, 16);
    memmove(m->hosts + at + 1, m->hosts + at,
            (m->count - at) * sizeof(*m->hosts));
    m->hosts[at] = h;
    m->count++;
  }
  if (mat_path_bind(m, ip, mac)) {
    erase(m, at);
    return;
  }
  memcpy(h->mac, mac, 6);
  h->origin = origin;
  h->seen = now;
  h->lease = seconds ? now + 1000ULL * seconds : 0;
  h->probe_until = 0;
  mat_deadline(m, MAT_CHECK, check_at(h));
  drain(m, now, h);
}

static void check_hosts(struct mat *m, uint64_t now) {
  for (unsigned i = m->count; i--;) {
    struct mat_host *h = m->hosts[i];
    uint64_t due = check_at(h);
    if (due <= now) {
      uint64_t seen = mat_path_activity(m, h->ip);
      if (seen > h->seen)
        h->seen = seen;
      if (h->lease && h->lease <= now) {
        h->lease = 0;
        h->origin = NEIGHBOUR;
      }
      if (h->probe_until && seen <= h->probe_until - VERIFY_MS) {
        if (h->probe_sent)
          erase(m, i);
        else
          verify(m, h, now);
        continue;
      }
      h->probe_until = 0;
      due = check_at(h);
      if (due <= now) {
        verify(m, h, now);
        continue;
      }
    }
    mat_deadline(m, MAT_CHECK, due);
  }
}

void mat_expire(struct mat *m, enum mat_task task, uint64_t now) {
  switch (task) {
  case MAT_CHECK:
    check_hosts(m, now);
    break;
  case MAT_WAIT:
    drain(m, now, NULL);
    break;
  case MAT_REMOTE:
    for (unsigned i = m->nremote; i--;)
      if (m->remote[i].until <= now)
        m->remote[i] = m->remote[--m->nremote];
      else
        mat_deadline(m, task, m->remote[i].until);
    break;
  case MAT_DISCOVERY:
    for (unsigned i = m->narp; i--;)
      if (m->arp[i].until <= now)
        m->arp[i] = m->arp[--m->narp];
      else
        mat_deadline(m, task, m->arp[i].until);
    break;
  case MAT_TRANSACTION:
    for (unsigned i = m->ndhcp; i--;)
      if (m->dhcp[i].until <= now)
        m->dhcp[i] = m->dhcp[--m->ndhcp];
      else
        mat_deadline(m, task, m->dhcp[i].until);
    break;
  default:
    break;
  }
}

void mat_clear(struct mat *m) {
  for (unsigned i = MAT_CHECK; i < MAT_TASKS; i++)
    m->due[i] = 0;
  while (m->count)
    erase(m, m->count - 1);
  free(m->hosts);
  m->hosts = NULL;
  m->allocated = 0;
  m->nremote = m->narp = m->ndhcp = 0;
  drain(m, UINT64_MAX, NULL);
}

static void add_mac(struct blob_buf *out, const uint8_t *mac) {
  blobmsg_printf(out, "mac", "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
                 mac[2], mac[3], mac[4], mac[5]);
}

void mat_addresses(struct mat *m, struct blob_buf *out) {
  static const char *const names[] = {"data", "neigh", "dhcp"};
  char buf[INET6_ADDRSTRLEN];
  uint64_t now = now_ms();
  void *hosts = blobmsg_open_array(out, "bindings");
  for (unsigned i = 0; i < m->count; i++) {
    struct mat_host *h = m->hosts[i];
    bool v4 = mat_mapped(h->ip);
    inet_ntop(v4 ? AF_INET : AF_INET6, h->ip + (v4 ? 12 : 0), buf, sizeof(buf));
    void *row = blobmsg_open_table(out, NULL);
    blobmsg_add_string(out, "address", buf);
    add_mac(out, h->mac);
    blobmsg_add_string(out, "source", names[h->origin]);
    blobmsg_add_u32(out, "age", now > h->seen ? (now - h->seen) / 1000 : 0);
    if (h->lease)
      blobmsg_add_u32(out, "expires",
                      h->lease > now ? (h->lease - now) / 1000 : 0);
    if (h->probe_until)
      blobmsg_add_u8(out, "probing", true);
    blobmsg_close_table(out, row);
  }
  blobmsg_close_array(out, hosts);
}
