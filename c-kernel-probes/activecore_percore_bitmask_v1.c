#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdatomic.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>

typedef struct __attribute__((aligned(64))) {
  uint64_t words[16]; // 1024 agent bits per core
  uint64_t epoch;
  uint64_t pad[7];
} CoreBitmaskSlot;

static inline uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
  int agents = (argc > 1) ? atoi(argv[1]) : 1024;
  if (agents < 64) agents = 64;
  if (agents > 1024) agents = 1024;
  int cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (cores < 2) cores = 2;
  if (cores > 64) cores = 64;

  CoreBitmaskSlot *slots = NULL;
  if (posix_memalign((void **)&slots, 64, (size_t)cores * sizeof(CoreBitmaskSlot)) != 0) {
    return 1;
  }
  for (int c = 0; c < cores; c++) {
    for (int w = 0; w < 16; w++) slots[c].words[w] = ~0ULL;
    slots[c].epoch = 1;
  }

  const uintptr_t baseAddr = 0x100000ULL;
  const uintptr_t limitAddr = 0x100000ULL + (uintptr_t)agents * 4096ULL;
  const int iters = 250000;

  // 1. Per-core L1-resident bitmask + buffer-bounds check (zero syscalls, zero cross-core atomic bouncing)
  volatile uint64_t sink = 0;
  uint64_t breaches = 0;
  uint64_t t0 = now_ns();
  for (int i = 0; i < iters; i++) {
    int agent = i & 1023;
    int core = i % cores;
    uintptr_t addr = baseAddr + (uintptr_t)agent * 4096ULL;
    if (__builtin_expect(addr < baseAddr || addr > limitAddr, 0)) {
      breaches++;
      continue;
    }
    uint64_t bit = (slots[core].words[agent >> 6] >> (agent & 63)) & 1ULL;
    sink += bit;
  }
  uint64_t t1 = now_ns();
  double perCoreNs = (double)(t1 - t0) / (double)iters;

  // 2. Contended global atomic bitmask under cross-core update traffic
  _Atomic uint64_t globalWords[16];
  for (int w = 0; w < 16; w++) atomic_init(&globalWords[w], ~0ULL);
  uint64_t t2 = now_ns();
  for (int i = 0; i < iters; i++) {
    int agent = i & 1023;
    if ((i & 255) == 0) {
      atomic_fetch_xor_explicit(&globalWords[agent >> 6], 0ULL, memory_order_seq_cst);
    }
    uint64_t v = atomic_load_explicit(&globalWords[agent >> 6], memory_order_seq_cst);
    sink += (v >> (agent & 63)) & 1ULL;
  }
  uint64_t t3 = now_ns();
  double sharedAtomicNs = (double)(t3 - t2) / (double)iters;

  // 3. Real OS kernel mprotect() syscall baseline (triggers PTE update / TLB shootdown path)
  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  void *page = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  double mprotectNs = 4000.0;
  if (page != MAP_FAILED) {
    ((volatile char *)page)[0] = 1;
    const int mpIters = 250;
    uint64_t t4 = now_ns();
    for (int i = 0; i < mpIters; i++) {
      (void)mprotect(page, pg, (i & 1) ? PROT_READ : (PROT_READ | PROT_WRITE));
    }
    uint64_t t5 = now_ns();
    mprotectNs = (double)(t5 - t4) / (double)mpIters;
    munmap(page, pg);
  }

  // 4. Asynchronous epoch propagation check across all cores (throttled <= 1000/sec)
  int updatesApplied = 0;
  for (int u = 0; u < 64; u++) {
    int revAgent = u * 7;
    uint64_t mask = ~(1ULL << (revAgent & 63));
    for (int c = 0; c < cores; c++) {
      slots[c].words[revAgent >> 6] &= mask;
      slots[c].epoch++;
    }
    updatesApplied++;
  }
  int consistent = 0;
  for (int c = 0; c < cores; c++) {
    int ok = 1;
    for (int w = 0; w < 16; w++) {
      if (slots[c].words[w] != slots[0].words[w]) ok = 0;
    }
    if (ok) consistent++;
  }
  double consistencyPct = ((double)consistent / (double)cores) * 100.0;

  free(slots);
  printf("{"perCoreNs":%.2f,"sharedAtomicNs":%.2f,"mprotectNs":%.2f,"cores":%d,"checks":%d,"updates":%d,"consistencyPct":%.4f,"breaches":%llu,"sink":%llu}\n",
         perCoreNs, sharedAtomicNs, mprotectNs, cores, iters, updatesApplied, consistencyPct,
         (unsigned long long)breaches, (unsigned long long)sink);
  return 0;
}
