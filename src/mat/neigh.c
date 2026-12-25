#include "bridger.h"
#include "internal.h"

#include <net/if_arp.h>
#include <netinet/icmp6.h>

/* The pseudo-header uses the adjacent source and destination addresses. */
uint16_t mat_checksum(const uint8_t *data, size_t len, const uint8_t *pair,
                      size_t pair_len, unsigned proto) {
  uint32_t total = len + proto;
  for (size_t i = 0; i < pair_len; i += 2)
    total += mat_u16(pair + i);
  for (size_t i = 1; i < len; i += 2)
    total += mat_u16(data + i - 1);
  if (len % 2)
    total += data[len - 1] * 256;
  while (total >> 16)
    total = (total & 65535) + (total >> 16);
  return (uint16_t)~total;
}

static struct mat_discovery *discovery(struct mat *m, const uint8_t *ip,
                                       bool create) {
  uint64_t now = now_ms();
  for (unsigned i = 0; i < m->narp; i++)
    if (!memcmp(m->arp[i].ip, ip, 4) && m->arp[i].until > now)
      return &m->arp[i];

  if (!create)
    return NULL;
  if (m->narp == ARRAY_SIZE(m->arp)) {
    mat_expire(m, MAT_DISCOVERY, now);
    if (m->narp == ARRAY_SIZE(m->arp))
      return NULL;
  }
  struct mat_discovery *slot = &m->arp[m->narp++];
  memcpy(slot->ip, ip, 4);
  return slot;
}

bool mat_arp(struct mat *m, struct mat_frame *f) {
  uint8_t *arp = f->ip, *eth = f->eth, address[16];
  if (f->size < ETH_HLEN + 28 || mat_u16(arp) != ARPHRD_ETHER ||
      mat_u16(arp + 2) != ETH_P_IP || arp[4] != 6 || arp[5] != 4)
    return false;
  unsigned op = mat_u16(arp + 6);
  if (op != ARPOP_REQUEST && op != ARPOP_REPLY)
    return false;

  uint8_t *sender = arp + 8, *spa = arp + 14, *target = arp + 18,
          *tpa = arp + 24;
  if (f->down && !memcmp(sender, m->radio, 6))
    return false;
  if (memcmp(spa, (uint8_t[4]){}, 4)) {
    mat_v4(address, spa);
    if (f->down)
      mat_remote_seen(m, address);
    else
      mat_record(m, address, eth + 6, NEIGHBOUR, 0);
  } else if (!f->down && op == ARPOP_REQUEST) {
    struct mat_discovery *slot = discovery(m, tpa, true);
    if (!slot)
      return false;
    memcpy(slot->mac, eth + 6, 6);
    slot->until = now_ms() + 5000;
    mat_deadline(m, MAT_DISCOVERY, slot->until);
  }

  if (!f->down) {
    if (!memcmp(eth, m->local, 6))
      return true;
    memcpy(sender, m->radio, 6);
  } else if (!(eth[0] & 1)) {
    mat_v4(address, tpa);
    struct mat_host *host = mat_find(m, address);
    const uint8_t *dest;
    if (host) {
      dest = host->mac;
    } else {
      /* A probe reply can have 0.0.0.0 as target protocol address. */
      struct mat_discovery *slot =
          op == ARPOP_REPLY ? discovery(m, spa, false) : NULL;
      if (!slot)
        return false;
      dest = slot->mac;
    }
    memcpy(eth, dest, 6);
    if (!memcmp(target, m->radio, 6))
      memcpy(target, dest, 6);
  }
  mat_emit(m, eth, f->size, f->down);
  return true;
}

static bool valid_v6(const uint8_t *p) {
  return *p != 255 && !mat_mapped(p) && memcmp(p, (uint8_t[16]){}, 16);
}

bool mat_nd(struct mat *m, struct mat_frame *f) {
  uint8_t *icmp = f->payload, *src = f->ip + 8, *dst = f->ip + 24;
  unsigned type = icmp[0], base;
  switch (type) {
  case ND_ROUTER_SOLICIT:
    base = 8;
    break;
  case ND_ROUTER_ADVERT:
    base = 16;
    break;
  case ND_NEIGHBOR_SOLICIT:
  case ND_NEIGHBOR_ADVERT:
    base = 24;
    break;
  case ND_REDIRECT:
    base = 40;
    break;
  default:
    return false;
  }
  if (f->length < base || f->ip[7] != 255 || icmp[1] ||
      mat_checksum(icmp, f->length, src, 32, IPPROTO_ICMPV6))
    return false;

  bool unspec = !memcmp(src, (uint8_t[16]){}, 16);
  bool ns = type == ND_NEIGHBOR_SOLICIT, na = type == ND_NEIGHBOR_ADVERT;
  uint8_t *target = icmp + 8;
  /* ip_frame already rejects mapped IPv6 sources, but not ND targets. */
  if (src[0] == 255 || (unspec && !ns && type != ND_ROUTER_SOLICIT) ||
      ((ns || na) && !valid_v6(target)) || (unspec && ns && dst[0] != 255) ||
      (na && (icmp[4] & 0x40) && dst[0] == 255))
    return false;

  bool edited = false;
  for (size_t i = base; i < f->length;) {
    uint8_t *opt = icmp + i;
    if (f->length - i < 2 || !opt[1] || 8u * opt[1] > f->length - i)
      return false;
    i += 8u * opt[1];
    if (opt[0] != ND_OPT_SOURCE_LINKADDR && opt[0] != ND_OPT_TARGET_LINKADDR)
      continue;
    if (opt[1] != 1 || (unspec && opt[0] == ND_OPT_SOURCE_LINKADDR))
      return false;
    if (!f->down) {
      memcpy(opt + 2, m->radio, 6);
      edited = true;
    } else if (!memcmp(opt + 2, m->radio, 6)) {
      /* Do not reflect a neighbour advertisement proxied by the AP. */
      if (type != ND_REDIRECT || opt[0] != ND_OPT_TARGET_LINKADDR ||
          !valid_v6(target))
        return false;
      struct mat_host *h = mat_find(m, target);
      if (!h)
        return false;
      memcpy(opt + 2, h->mac, 6);
      edited = true;
    }
  }

  if (f->down) {
    if (!unspec)
      mat_remote_seen(m, src);
    if (na)
      mat_remote_seen(m, target);
  } else {
    if (!unspec)
      mat_record(m, src, f->eth + 6, NEIGHBOUR, 0);
    if (na || (ns && unspec))
      mat_record(m, target, f->eth + 6, na ? NEIGHBOUR : OBSERVED, 0);
    if (!memcmp(f->eth, m->local, 6))
      return true;
  }
  if (edited) {
    mat_set16(icmp + 2, 0);
    mat_set16(icmp + 2, mat_checksum(icmp, f->length, src, 32, IPPROTO_ICMPV6));
  }
  if (f->down)
    mat_deliver(m, f, dst);
  else
    mat_emit(m, f->eth, f->size, false);
  return true;
}

bool mat_resolve(struct mat *m, const uint8_t *ip, const uint8_t *dest) {
  uint8_t frame[ETH_HLEN + 40 + 32] = {};
  uint8_t *p = frame + ETH_HLEN;
  memcpy(frame + 6, m->local, 6);
  if (dest)
    memcpy(frame, dest, 6);
  if (mat_mapped(ip)) {
    if (!dest)
      memset(frame, 255, 6);
    mat_set16(frame + 12, ETH_P_ARP);
    mat_set16(p, ARPHRD_ETHER);
    mat_set16(p + 2, ETH_P_IP);
    p[4] = 6;
    p[5] = 4;
    mat_set16(p + 6, ARPOP_REQUEST);
    memcpy(p + 8, m->local, 6);
    memcpy(p + 24, ip + 12, 4);
    return mat_emit(m, frame, ETH_HLEN + 28, true);
  }
  if (!valid_v6(ip))
    return false;
  mat_set16(frame + 12, ETH_P_IPV6);
  p[0] = 0x60;
  mat_set16(p + 4, 32);
  p[6] = IPPROTO_ICMPV6;
  p[7] = 255;

  /* A private link-local source makes answers return to this TAP, not
   * the bridge's host stack. Use solicited-node multicast for discovery. */
  uint8_t *src = p + 8, *dst = p + 24, *ns = p + 40;
  src[0] = 0xfe;
  src[1] = 0x80;
  memcpy(src + 8, m->local, 3);
  src[8] ^= 2;
  src[11] = 255;
  src[12] = 254;
  memcpy(src + 13, m->local + 3, 3);
  if (dest) {
    memcpy(dst, ip, 16);
  } else {
    dst[0] = dst[12] = 255;
    dst[1] = 2;
    dst[11] = 1;
    memcpy(dst + 13, ip + 13, 3);
    frame[0] = frame[1] = 0x33;
    memcpy(frame + 2, dst + 12, 4);
  }
  ns[0] = ND_NEIGHBOR_SOLICIT;
  memcpy(ns + 8, ip, 16);
  ns[24] = ND_OPT_SOURCE_LINKADDR;
  ns[25] = 1;
  memcpy(ns + 26, m->local, 6);
  mat_set16(ns + 2, mat_checksum(ns, 32, src, 32, IPPROTO_ICMPV6));
  return mat_emit(m, frame, sizeof(frame), true);
}
