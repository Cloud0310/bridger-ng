#pragma once

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <libubox/uloop.h>
#include <libubox/utils.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "bridge/device.h"
#include "bridge/fdb.h"
#include "bridge/flow.h"
#include "config/config.h"
#include "flow-abi.h"
#include "mat/mat.h"
#include "net/bpf.h"
#include "net/hooks.h"
#include "net/netlink.h"
#include "net/offload.h"

#define D(format, ...)                                                         \
  do {                                                                         \
    if (bridger_debug)                                                         \
      fprintf(stderr, "%s(%d) " format, __func__,                              \
              __LINE__ __VA_OPT__(, ) __VA_ARGS__);                            \
  } while (0)

extern bool stopping;

static inline uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define BRIDGER_PROG_PATH "/lib/bpf/bridger-ng-bpf.o"
#define BRIDGER_MAT_PROG_PATH "/lib/bpf/bridger-ng-mat-bpf.o"
#define BRIDGER_PRIO_POLICY 0xba00
#define BRIDGER_PRIO_MAT 0xba10
#define BRIDGER_PRIO_BPF 0xbb00
#define BRIDGER_PRIO_OFFLOAD 0xbb03
