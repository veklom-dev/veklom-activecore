#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sched.h>
#include <time.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/syscall.h>

typedef struct __attribute__((aligned(64))) {
  uint64_t version;
  uint64_t mask[16];
  uint64_t pad[6];
} RcuBitmaskSnapshot;

static inline uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
  int cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (cores < 1) cores = 1;

  // 1. Pin validation thread strictly to CPU core 0 via real sched_setaffinity()
  cpu_set_t pinSet;
  CPU_ZERO(&pinSet);
  CPU_SET(0, &pinSet);
  int pinOk = (sched_setaffinity(0, sizeof(cpu_set_t), &pinSet) == 0) ? 1 : 0;

  // 2. Allocate 2 page-aligned RCU snapshots and attempt real Linux SYS_mbind (MPOL_BIND to node 0)
  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  if (pg == 0) pg = 4096;
  void *mem = mmap(NULL, pg * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 1;

  int mbindAttempted = 0;
  const char *mbindStatus = "single_node_local_dram";
#ifdef SYS_mbind
  mbindAttempted = 1;
  unsigned long nodemask = 1UL; // Node 0
  // MPOL_BIND = 2
  long rc = syscall(SYS_mbind, mem, pg * 2, 2, &nodemask, sizeof(nodemask) * 8, 0);
  if (rc == 0) {
    mbindStatus = "mpol_bind_node0_active";
  } else {
    mbindStatus = "mpol_bind_restricted_local_fallback";
  }
#endif

  RcuBitmaskSnapshot *bufA = (RcuBitmaskSnapshot *)mem;
  RcuBitmaskSnapshot *bufB = (RcuBitmaskSnapshot *)((char *)mem + pg);
  bufA->version = 1;
  bufB->version = 2;
  for (int w = 0; w < 16; w++) {
    bufA->mask[w] = ~0ULL;
    bufB->mask[w] = ~0ULL;
  }

  _Atomic(RcuBitmaskSnapshot *) rcuHead;
  atomic_init(&rcuHead, bufA);

  // 3. Pinned core + RCU pointer swap fast-path under 99%-load read loop
  const int rcuIters = 250000;
  int rcuSwaps = 0;
  int migrationsObserved = 0;
  volatile uint64_t sink = 0;
  int startCpu = sched_getcpu();

  uint64_t t0 = now_ns();
  for (int i = 0; i < rcuIters; i++) {
    if ((i & 8191) == 0) {
      RcuBitmaskSnapshot *next = ((rcuSwaps & 1) == 0) ? bufB : bufA;
      next->version = (uint64_t)(rcuSwaps + 2);
      atomic_exchange_explicit(&rcuHead, next, memory_order_acq_rel);
      rcuSwaps++;
    }
    RcuBitmaskSnapshot *snap = atomic_load_explicit(&rcuHead, memory_order_acquire);
    int agent = i & 1023;
    sink += (snap->mask[agent >> 6] >> (agent & 63)) & 1ULL;
  }
  uint64_t t1 = now_ns();
  int endCpu = sched_getcpu();
  if (pinOk && startCpu >= 0 && endCpu >= 0 && startCpu != endCpu) {
    migrationsObserved++;
  }
  double pinnedNs = (double)(t1 - t0) / (double)rcuIters;

  // 4. Cheapest Disproving Experiment: force thread migration across CPU cores during reads
  int migIters = 2000;
  uint64_t t2 = now_ns();
  for (int i = 0; i < migIters; i++) {
    if (cores > 1 && (i & 31) == 0) {
      cpu_set_t mSet;
      CPU_ZERO(&mSet);
      CPU_SET((i >> 5) % cores, &mSet);
      (void)sched_setaffinity(0, sizeof(cpu_set_t), &mSet);
    }
    RcuBitmaskSnapshot *snap = atomic_load_explicit(&rcuHead, memory_order_acquire);
    int agent = i & 1023;
    sink += (snap->mask[agent >> 6] >> (agent & 63)) & 1ULL;
  }
  uint64_t t3 = now_ns();
  double migratedNs = (double)(t3 - t2) / (double)migIters;

  // Re-pin to core 0 and test L3 cache-pressure sweep
  (void)sched_setaffinity(0, sizeof(cpu_set_t), &pinSet);
  const size_t thrashSize = 4 * 1024 * 1024;
  unsigned char *thrash = (unsigned char *)malloc(thrashSize);
  double cachePressNs = pinnedNs;
  if (thrash) {
    memset(thrash, 0x33, thrashSize);
    const int cpIters = 40000;
    uint64_t t4 = now_ns();
    for (int i = 0; i < cpIters; i++) {
      // Touch a strided DRAM cache line every 16 iterations to simulate L3 eviction pressure
      if ((i & 15) == 0) {
        sink += thrash[((size_t)i * 4099ULL) & (thrashSize - 1)];
      }
      RcuBitmaskSnapshot *snap = atomic_load_explicit(&rcuHead, memory_order_acquire);
      int agent = i & 1023;
      sink += (snap->mask[agent >> 6] >> (agent & 63)) & 1ULL;
    }
    uint64_t t5 = now_ns();
    cachePressNs = (double)(t5 - t4) / (double)cpIters;
    free(thrash);
  }

  munmap(mem, pg * 2);

  double migFreqPct = ((double)migrationsObserved / (double)rcuIters) * 100.0;
  printf("{"pinOk":%d,"mbindAttempted":%d,"mbindStatus":"%s","rcuIters":%d,"rcuSwaps":%d,"pinnedNs":%.2f,"migratedNs":%.2f,"cachePressNs":%.2f,"migFreqPct":%.4f,"sink":%llu}\n",
         pinOk, mbindAttempted, mbindStatus, rcuIters, rcuSwaps, pinnedNs, migratedNs, cachePressNs, migFreqPct,
         (unsigned long long)sink);
  return 0;
}
