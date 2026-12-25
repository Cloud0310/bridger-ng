#pragma once

#include "path.h"

enum { MAT_FRAME_SIZE = 65536 };
enum mat_origin { OBSERVED, NEIGHBOUR, LEASE };
enum mat_task {
  MAT_START,
  MAT_PING,
  MAT_RESUME,
  MAT_CHECK,
  MAT_REMOTE,
  MAT_WAIT,
  MAT_DISCOVERY,
  MAT_TRANSACTION,
  MAT_TASKS
};

struct mat_host {
  uint8_t ip[16], mac[6];
  enum mat_origin origin;
  bool probe_sent;
  uint64_t seen, lease, probe_until;
};

struct mat_remote {
  uint8_t ip[16];
  uint64_t until;
};

struct mat_discovery {
  uint8_t ip[4], mac[6];
  uint64_t until;
};

struct mat_transaction {
  uint32_t xid;
  uint8_t mac[6];
  bool broadcast;
  uint64_t until;
};

/* One independent address domain per TAP. No device-array pointers survive
 * a callback; the instance itself owns the uloop registrations.
 */
struct mat {
  char station[IFNAMSIZ], port[IFNAMSIZ], bridge[IFNAMSIZ];
  struct dev_ref sta, proxy, master;
  uint8_t radio[6], local[6];
  enum { MAT_STOPPED, MAT_ATTACHING, MAT_ACTIVE } phase;
  bool link, blocked, restore_ipv6;
  int packet;
  struct mat_path path;
  struct uloop_fd tap;
  struct uloop_timeout alarm;
  uint64_t due[MAT_TASKS], armed;
  uint64_t nonce, peer, peer_until;

  struct mat_host **hosts;
  struct mat_remote remote[256];
  struct mat_discovery arp[64];
  struct mat_transaction dhcp[256];
  struct mat_pending *waiting[64];
  unsigned count, allocated, nremote, narp, ndhcp, nwaiting;
  uint64_t rx_up, rx_down, tx_up, tx_down, missed, dropped;
};

struct mat_frame {
  uint8_t *eth, *ip, *payload;
  size_t size,
      length; /* Ethernet frame and transport payload including header */
  bool down;
};

static inline uint16_t mat_u16(const uint8_t *p) {
  return ((unsigned)p[0] << 8) | p[1];
}

static inline void mat_set16(uint8_t *p, uint16_t x) {
  p[0] = x >> 8;
  p[1] = x;
}

static inline void mat_v4(uint8_t *dst, const uint8_t *src) {
  memset(dst, 0, 10);
  dst[10] = dst[11] = 255;
  memcpy(dst + 12, src, 4);
}

static inline bool mat_mapped(const uint8_t *ip) {
  return !memcmp(ip, (uint8_t[12]){[10] = 255, [11] = 255}, 12);
}

uint16_t mat_checksum(const uint8_t *data, size_t len, const uint8_t *pair,
                      size_t pair_len, unsigned proto);
void mat_deadline(struct mat *m, enum mat_task what, uint64_t when);
bool mat_emit(struct mat *m, uint8_t *eth, size_t size, bool down);
bool mat_resolve(struct mat *m, const uint8_t *ip, const uint8_t *dest);
bool mat_arp(struct mat *m, struct mat_frame *f);
bool mat_nd(struct mat *m, struct mat_frame *f);
bool mat_dhcp4(struct mat *m, struct mat_frame *f);
bool mat_dhcp6(struct mat *m, struct mat_frame *f);

struct mat_host *mat_find(struct mat *m, const uint8_t *ip);
void mat_seen(struct mat *m, const uint8_t *addr, const uint8_t *mac);
void mat_record(struct mat *m, const uint8_t *ip, const uint8_t *mac,
                enum mat_origin origin, uint32_t seconds);
void mat_release(struct mat *m, const uint8_t *ip, const uint8_t *mac);
void mat_remote_seen(struct mat *m, const uint8_t *ip);
void mat_deliver(struct mat *m, struct mat_frame *f, const uint8_t *ip);
void mat_expire(struct mat *m, enum mat_task task, uint64_t now);
void mat_clear(struct mat *m);
void mat_addresses(struct mat *m, struct blob_buf *out);
