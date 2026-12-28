#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_trapped = 0;

static void segv_handler(int sig) {
  (void)sig;
  g_trapped = 1;
  siglongjmp(g_jmp, 1);
}

static inline double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

int main(int argc, char **argv) {
  int iters = (argc > 1) ? atoi(argv[1]) : 400;
  if (iters < 100) iters = 100;
  if (iters > 2000) iters = 2000;

  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  if (pg == 0) pg = 4096;

  // 1. Allocate read-only shared policy region (1 page of static Landlock class rules)
  uint64_t *policyPage = (uint64_t *)mmap(
      NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (policyPage == MAP_FAILED) return 1;
  for (int c = 0; c < 64; c++) policyPage[c] = 0x0000000FULL | ((uint64_t)c << 32);

  // Flip to kernel-enforced PROT_READ
  double u0 = now_us();
  if (mprotect(policyPage, pg, PROT_READ) != 0) return 2;
  double atomicPolicyUpdateUs = now_us() - u0;

  // 2. Verify hardware SIGSEGV write trap on PROT_READ policy page
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = segv_handler;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGSEGV, &sa, NULL);

  int writeAllowed = 0;
  if (sigsetjmp(g_jmp, 1) == 0) {
    ((volatile uint64_t *)policyPage)[0] = 0xDEADBEEFULL;
    writeAllowed = 1; // Must never be reached
  }

  // 3. Pre-pinned agent VMA slab (zero runtime mmap/mprotect/munmap VMA churn)
  size_t pinnedBytes = pg * 64; // 256 KiB static pre-pinned agent reservation
  unsigned char *pinnedSlab = (unsigned char *)mmap(
      NULL, pinnedBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pinnedSlab == MAP_FAILED) return 3;
  memset(pinnedSlab, 0x11, pinnedBytes);

  volatile uint64_t sink = 0;
  double t0 = now_us();
  for (int i = 0; i < iters; i++) {
    uint64_t rule = policyPage[i & 63];
    size_t off = (size_t)(i & 63) * pg;
    pinnedSlab[off] = (unsigned char)(rule & 0xFF);
    sink += pinnedSlab[off] + rule;
  }
  double pinnedPerOpUs = (now_us() - t0) / (double)iters;

  // 4. Baseline: dynamic VMA churn (mmap + mprotect + touch + munmap every cycle -> IPI TLB shootdowns)
  double t1 = now_us();
  for (int i = 0; i < iters; i++) {
    unsigned char *dyn = (unsigned char *)mmap(
        NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dyn != MAP_FAILED) {
      dyn[0] = (unsigned char)(i & 0xFF);
      (void)mprotect(dyn, pg, PROT_READ);
      sink += dyn[0];
      munmap(dyn, pg);
    }
  }
  double dynamicPerOpUs = (now_us() - t1) / (double)iters;

  munmap(pinnedSlab, pinnedBytes);
  munmap(policyPage, pg);

  printf("{"pinnedUs":%.4f,"dynamicUs":%.4f,"sigsegvTrapped":%d,"writeAllowed":%d,"updateUs":%.2f,"pinnedBytes":%zu,"sink":%llu}\n",
         pinnedPerOpUs, dynamicPerOpUs, (int)g_trapped, writeAllowed, atomicPolicyUpdateUs,
         pinnedBytes, (unsigned long long)sink);
  return 0;
}
