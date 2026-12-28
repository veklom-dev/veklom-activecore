
#define _GNU_SOURCE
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

static void volatile_zeroize(void *ptr, size_t len) {
  volatile unsigned char *p = (volatile unsigned char *)ptr;
  while (len--) {
    *p++ = 0;
  }
  __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t va = *(const uint64_t *)a;
  uint64_t vb = *(const uint64_t *)b;
  return (va > vb) - (va < vb);
}

int main(int argc, char **argv) {
  int iters = (argc > 1) ? atoi(argv[1]) : 500;
  if (iters < 50) iters = 50;
  if (iters > 5000) iters = 5000;

  struct rlimit rl;
  long long rlimit_cur = -1;
  if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
    rlimit_cur = (rl.rlim_cur == RLIM_INFINITY) ? -1LL : (long long)rl.rlim_cur;
  }

  /* Allocate page-aligned 4096B key slab (holds 32-byte AES-256 key) and pin via mlock() */
  size_t slab_bytes = 4096;
  void *key_slab = NULL;
  if (posix_memalign(&key_slab, 4096, slab_bytes) != 0 || !key_slab) return 2;
  memset(key_slab, 0xA5, 32);

  int mlock_ok = (mlock(key_slab, slab_bytes) == 0) ? 1 : 0;

  /* Verify Contract 2: excessive mlock request fails cleanly */
  size_t huge_bytes = 1024ULL * 1024ULL * 1024ULL * 64ULL;
  int mlock_fail_trapped = (mlock((void *)0x1000, huge_bytes) != 0) ? 1 : 0;

  uint64_t *wipe_ns = (uint64_t *)calloc((size_t)iters, sizeof(uint64_t));
  if (!wipe_ns) {
    if (mlock_ok) munlock(key_slab, slab_bytes);
    free(key_slab);
    return 3;
  }

  int all_zero_ok = 1;
  for (int i = 0; i < iters; i++) {
    /* Populate 32-byte ephemeral branch key */
    unsigned char *k = (unsigned char *)key_slab;
    for (int b = 0; b < 32; b++) k[b] = (unsigned char)((i + b * 17 + 1) & 0xFF);

    uint64_t t0 = now_ns();
    volatile_zeroize(key_slab, 32);
    uint64_t t1 = now_ns();
    wipe_ns[i] = (t1 > t0) ? (t1 - t0) : 1;

    for (int b = 0; b < 32; b++) {
      if (k[b] != 0) all_zero_ok = 0;
    }
  }

  qsort(wipe_ns, (size_t)iters, sizeof(uint64_t), cmp_u64);
  uint64_t p50 = wipe_ns[iters / 2];
  uint64_t p99 = wipe_ns[(int)((double)(iters - 1) * 0.99)];

  if (mlock_ok) munlock(key_slab, slab_bytes);
  free(wipe_ns);
  free(key_slab);

  printf(
    "{\"mlock_ok\":%d,\"mlock_fail_trapped\":%d,\"rlimit_memlock\":%lld,\"all_zero\":%d,\"p50_ns\":%llu,\"p99_ns\":%llu}\n",
    mlock_ok,
    mlock_fail_trapped,
    rlimit_cur,
    all_zero_ok,
    (unsigned long long)p50,
    (unsigned long long)p99
  );
  return 0;
}
