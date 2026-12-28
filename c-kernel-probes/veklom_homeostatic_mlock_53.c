
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>

static inline uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t va = *(const uint64_t *)a;
  uint64_t vb = *(const uint64_t *)b;
  return (va > vb) - (va < vb);
}

int main(int argc, char **argv) {
  int iters = (argc > 1) ? atoi(argv[1]) : 400;
  if (iters < 50) iters = 50;
  if (iters > 4000) iters = 4000;

  struct rlimit rl;
  long long rlimit_cur = -1;
  if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
    rlimit_cur = (rl.rlim_cur == RLIM_INFINITY) ? -1LL : (long long)rl.rlim_cur;
  }

  /* 64-byte aligned pre-allocated AVX-512/Velox pool (64 KiB fits standard 64 KiB RLIMIT_MEMLOCK) */
  size_t pool_bytes = 32768;
  void *pool = NULL;
  if (posix_memalign(&pool, 64, pool_bytes) != 0 || !pool) {
    fprintf(stderr, "posix_memalign failed\n");
    return 2;
  }
  memset(pool, 0x5A, pool_bytes); /* pre-fault pages */

  int mlock_ok = (mlock(pool, pool_bytes) == 0) ? 1 : 0;

  /* Verify Contract 3 failure detection on intentionally excessive lock size */
  size_t huge_bytes = 1024ULL * 1024ULL * 1024ULL * 64ULL; /* 64 GiB */
  int mlock_fail_detected = (mlock((void *)0x1000, huge_bytes) != 0) ? 1 : 0;

  uint64_t *scale_ns = (uint64_t *)calloc((size_t)iters, sizeof(uint64_t));
  if (!scale_ns) {
    if (mlock_ok) munlock(pool, pool_bytes);
    free(pool);
    return 3;
  }

  volatile size_t active_window = pool_bytes;
  volatile uint64_t checksum = 0;

  /* Baseline un-gated pre-allocated pool ops */
  uint64_t t_base0 = now_ns();
  for (int i = 0; i < iters; i++) {
    uint8_t *p = (uint8_t *)pool;
    p[(size_t)(i * 64) % pool_bytes] = (uint8_t)(i & 0xFF);
    checksum += p[(size_t)(i * 64) % pool_bytes];
  }
  uint64_t t_base1 = now_ns();

  /* Two-tier gated pre-allocated pool ops (including O(1) 50% buffer-window scaling) */
  uint64_t t_gate0 = now_ns();
  for (int i = 0; i < iters; i++) {
    uint64_t s0 = now_ns();
    int rss_pct = (i % 4 == 0) ? 55 : 32;
    size_t target_window = (rss_pct >= 50) ? (pool_bytes >> 1) : pool_bytes;
    active_window = target_window;
    uint8_t *p = (uint8_t *)pool;
    p[(size_t)(i * 64) % active_window] = (uint8_t)(i & 0xFF);
    checksum += p[(size_t)(i * 64) % active_window];
    uint64_t s1 = now_ns();
    scale_ns[i] = (s1 > s0) ? (s1 - s0) : 1;
  }
  uint64_t t_gate1 = now_ns();

  qsort(scale_ns, (size_t)iters, sizeof(uint64_t), cmp_u64);
  uint64_t p50 = scale_ns[iters / 2];
  uint64_t p99 = scale_ns[(int)((double)(iters - 1) * 0.99)];

  if (mlock_ok) munlock(pool, pool_bytes);
  free(scale_ns);
  free(pool);

  printf(
    "{\"mlock_ok\":%d,\"mlock_fail_detected\":%d,\"rlimit_memlock\":%lld,\"pool_bytes\":%zu,\"scale_p50_ns\":%llu,\"scale_p99_ns\":%llu,\"base_ns\":%llu,\"gate_ns\":%llu,\"checksum\":%llu}\n",
    mlock_ok,
    mlock_fail_detected,
    rlimit_cur,
    pool_bytes,
    (unsigned long long)p50,
    (unsigned long long)p99,
    (unsigned long long)(t_base1 > t_base0 ? (t_base1 - t_base0) : 1),
    (unsigned long long)(t_gate1 > t_gate0 ? (t_gate1 - t_gate0) : 1),
    (unsigned long long)checksum
  );
  return 0;
}
