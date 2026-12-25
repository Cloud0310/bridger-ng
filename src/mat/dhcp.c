#include "bridger.h"
#include "internal.h"
#include <netinet/in.h>

enum {
  BOOT_FIXED = 240,
  BOOT_FLAGS = 10,
  CIADDR = 12,
  YIADDR = 16,
  CHADDR = 28,
  OPT_ADDRESS = 50,
  OPT_LEASE = 51,
  OPT_TYPE = 53,
  DECLINE = 4,
  ACK = 5,
  NAK = 6,
  RELEASE = 7,
};

struct offer {
  const uint8_t *requested;
  uint32_t seconds;
  uint8_t type;
};

static uint32_t word(const uint8_t *p) {
  return ((uint32_t)mat_u16(p) << 16) | mat_u16(p + 2);
}

static bool options(struct offer *offer, const uint8_t *p,
                    const uint8_t *limit) {
  while (p < limit) {
    unsigned code = *p++;
    if (code == 0)
      continue;
    if (code == 255)
      return true;
    if (p == limit)
      return false;
    unsigned len = *p++;
    if (len > (size_t)(limit - p))
      return false;
    if (code == OPT_TYPE && len == 1)
      offer->type = *p;
    if (code == OPT_ADDRESS && len == 4)
      offer->requested = p;
    if (code == OPT_LEASE && len == 4)
      offer->seconds = word(p);
    p += len;
  }
  return true;
}

static struct mat_transaction *transaction(struct mat *m, const uint8_t *boot) {
  uint32_t xid = word(boot + 4);
  for (unsigned i = 0; i < m->ndhcp; i++) {
    struct mat_transaction *x = &m->dhcp[i];
    if (x->xid == xid && !memcmp(x->mac, boot + CHADDR, 6))
      return x;
  }
  return NULL;
}

static bool remember(struct mat *m, const uint8_t *boot) {
  uint64_t now = now_ms();
  if (m->ndhcp == ARRAY_SIZE(m->dhcp))
    mat_expire(m, MAT_TRANSACTION, now);
  struct mat_transaction *x = transaction(m, boot);
  if (!x) {
    if (m->ndhcp == ARRAY_SIZE(m->dhcp))
      return false;
    x = &m->dhcp[m->ndhcp++];
    x->xid = word(boot + 4);
    memcpy(x->mac, boot + CHADDR, 6);
  }
  x->broadcast = boot[BOOT_FLAGS] & 0x80;
  x->until = now + 60000;
  mat_deadline(m, MAT_TRANSACTION, x->until);
  return true;
}

bool mat_dhcp4(struct mat *m, struct mat_frame *f) {
  uint8_t *udp = f->payload;
  if (f->length < 8 + BOOT_FIXED || mat_u16(udp + 4) != f->length)
    return false;
  bool checksum = mat_u16(udp + 6) != 0;
  if (checksum && mat_checksum(udp, f->length, f->ip + 12, 8, IPPROTO_UDP))
    return false;

  uint8_t *boot = udp + 8;
  const uint8_t *chaddr = boot + CHADDR;
  struct offer opt = {};
  if (boot[0] != (f->down ? 2 : 1) || boot[1] != 1 || boot[2] != 6 ||
      word(boot + 236) != 0x63825363 ||
      !options(&opt, boot + BOOT_FIXED, udp + f->length))
    return false;

  uint8_t ip[16];
  if (!f->down) {
    uint8_t *mac = f->eth + 6;
    if (memcmp(chaddr, mac, 6))
      return false;
    /* RFC 2131: neither release nor decline expects a response. */
    if (opt.type == RELEASE || opt.type == DECLINE) {
      if (opt.type == RELEASE || opt.requested) {
        mat_v4(ip, opt.type == RELEASE ? boot + CIADDR : opt.requested);
        mat_release(m, ip, mac);
      }
    } else if (!remember(m, boot)) {
      return false;
    }
    boot[BOOT_FLAGS] |= 0x80;
  } else {
    const struct mat_transaction *x = transaction(m, boot);
    if (!x || x->until <= now_ms()) {
      /* Unrelated upstream broadcast: never install its lease. */
      if (!(f->eth[0] & 1) || !memcmp(chaddr, m->radio, 6))
        return false;
      mat_emit(m, f->eth, f->size, true);
      return true;
    }
    boot[BOOT_FLAGS] = (boot[BOOT_FLAGS] & 0x7f) | (x->broadcast ? 0x80 : 0);
    if ((x->broadcast || opt.type == NAK) && word(f->ip + 16) == UINT32_MAX)
      memset(f->eth, 255, 6);
    else
      memcpy(f->eth, x->mac, 6);
    if (opt.type == NAK) {
      mat_release(m, NULL, x->mac);
    } else if (opt.type == ACK && opt.seconds && word(boot + YIADDR)) {
      mat_v4(ip, boot + YIADDR);
      mat_record(m, ip, x->mac, LEASE, opt.seconds);
    }
  }
  if (checksum) {
    mat_set16(udp + 6, 0);
    uint16_t sum = mat_checksum(udp, f->length, f->ip + 12, 8, IPPROTO_UDP);
    mat_set16(udp + 6, sum ? sum : 0xffff);
  }
  mat_emit(m, f->eth, f->size, f->down);
  return true;
}

enum { IA_NA = 3, IA_TA = 4, IA_ADDR = 5 };

static void allocations(struct mat *m, const uint8_t *mac, bool in_ia,
                        const uint8_t *p, size_t size) {
  while (size >= 4) {
    unsigned type = mat_u16(p), len = mat_u16(p + 2);
    if (len > size - 4)
      return;
    const uint8_t *v = p + 4;
    if (!in_ia && (type == IA_NA || type == IA_TA)) {
      unsigned skip = type == IA_TA ? 4 : 12;
      if (len >= skip)
        allocations(m, mac, true, v + skip, len - skip);
    } else if (in_ia && type == IA_ADDR && len >= 24 && !mat_mapped(v) &&
               word(v + 16) <= word(v + 20)) {
      uint32_t valid = word(v + 20);
      if (valid)
        mat_record(m, v, mac, LEASE, valid);
      else
        mat_release(m, v, mac);
    }
    size -= 4 + len;
    p = v + len;
  }
}

bool mat_dhcp6(struct mat *m, struct mat_frame *f) {
  uint8_t *udp = f->payload, *dst = f->ip + 24;
  if (f->length < 12 || mat_u16(udp + 4) != f->length || !mat_u16(udp + 6) ||
      mat_checksum(udp, f->length, f->ip + 8, 32, IPPROTO_UDP))
    return false;
  if (!f->down) {
    mat_record(m, f->ip + 8, f->eth + 6, NEIGHBOUR, 0);
    mat_emit(m, f->eth, f->size, false);
    return true;
  }
  if (udp[8] == 7) { /* Reply */
    struct mat_host *client = mat_find(m, dst);
    if (client) {
      /* An IA can release the very binding used to identify the client. */
      uint8_t mac[6];
      memcpy(mac, client->mac, 6);
      allocations(m, mac, false, udp + 12, f->length - 12);
    }
  }
  mat_deliver(m, f, dst);
  return true;
}
