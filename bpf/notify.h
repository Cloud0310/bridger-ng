#pragma once

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>

/* The record is also the LRU key. Only the CPU that claims this interval
 * reports it. Even a full ring leaves a finite deadline; new traffic retries.
 * Use the caller's clock units (ns for forwarding, ms for MAT activity). */
static __always_inline void notify(void *map, void *ring, void *record,
                                   __u32 size, __u64 now, __u64 interval) {
  __u64 next = now + interval;
  __u64 *until = bpf_map_lookup_elem(map, record);

  if (until) {
    __u64 old = *until;

    if (now < old || __sync_val_compare_and_swap(until, old, next) != old)
      return;
  } else if (bpf_map_update_elem(map, record, &next, BPF_NOEXIST)) {
    return;
  }
  bpf_ringbuf_output(ring, record, size, 0);
}
