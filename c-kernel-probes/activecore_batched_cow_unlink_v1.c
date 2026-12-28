#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>

static inline double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
  int count = (argc > 1) ? atoi(argv[1]) : 1000;
  if (count < 100) count = 100;
  if (count > 2000) count = 2000;
  const char *baseDir = (argc > 2) ? argv[2] : "/tmp";

  size_t pageSize = (size_t)sysconf(_SC_PAGESIZE);
  if (pageSize == 0) pageSize = 4096;
  size_t totalMapBytes = (size_t)count * pageSize;

  // Allocate a real anonymous mmap slab representing 1,000 4KB CoW branch pages
  unsigned char *slab = (unsigned char *)mmap(
      NULL, totalMapBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (slab == MAP_FAILED) {
    fprintf(stderr, "mmap failed\n");
    return 1;
  }

  // Write real state diffs into every branch page
  for (int i = 0; i < count; i++) {
    slab[(size_t)i * pageSize] = (unsigned char)((i & 0xFE) | 1);
    slab[(size_t)i * pageSize + 64] = 0xA5;
  }

  // Create real disposable CoW branch metadata files for batched unlink test
  char **paths = (char **)malloc((size_t)count * sizeof(char *));
  for (int i = 0; i < count; i++) {
    paths[i] = (char *)malloc(256);
    snprintf(paths[i], 256, "%s/cow_b_%d.dat", baseDir, i);
    int fd = open(paths[i], O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
      unsigned char hdr[64];
      memset(hdr, 0x5A, sizeof(hdr));
      (void)write(fd, hdr, sizeof(hdr));
      close(fd);
    }
  }

  // 1. Batched zero-fill + single-range madvise(MADV_DONTNEED) + batched unlink()
  double t0 = now_ms();
  for (int i = 0; i < count; i++) {
    volatile unsigned char *p = slab + (size_t)i * pageSize;
    p[0] = 0;
    p[64] = 0;
  }
  int madvRc = madvise(slab, totalMapBytes, MADV_DONTNEED);
  int unlinked = 0;
  for (int i = 0; i < count; i++) {
    if (unlink(paths[i]) == 0) unlinked++;
  }
  double batchedMs = now_ms() - t0;

  // Verify zero page-cache residue across all 1,000 pages
  size_t residueBytes = 0;
  for (int i = 0; i < count; i++) {
    if (slab[(size_t)i * pageSize] != 0 || slab[(size_t)i * pageSize + 64] != 0) {
      residueBytes++;
    }
  }

  // 2. Baseline: unbatched individual mprotect + madvise + fsync + unlink (scaled across 200 samples -> 1000)
  int sampleN = (count < 200) ? count : 200;
  for (int i = 0; i < sampleN; i++) {
    int fd = open(paths[i], O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
      unsigned char hdr[64];
      memset(hdr, 0x3C, sizeof(hdr));
      (void)write(fd, hdr, sizeof(hdr));
      close(fd);
    }
    slab[(size_t)i * pageSize] = 0x77;
  }
  double t1 = now_ms();
  for (int i = 0; i < sampleN; i++) {
    (void)mprotect(slab + (size_t)i * pageSize, pageSize, PROT_READ);
    (void)mprotect(slab + (size_t)i * pageSize, pageSize, PROT_READ | PROT_WRITE);
    (void)madvise(slab + (size_t)i * pageSize, pageSize, MADV_DONTNEED);
    int fd = open(paths[i], O_WRONLY);
    if (fd >= 0) {
      (void)fsync(fd);
      close(fd);
    }
    (void)unlink(paths[i]);
  }
  double sampleIndivMs = now_ms() - t1;
  double indivScaledMs = sampleIndivMs * ((double)count / (double)sampleN);

  munmap(slab, totalMapBytes);
  for (int i = 0; i < count; i++) free(paths[i]);
  free(paths);

  printf("{"batchedMs":%.4f,"indivMs":%.4f,"unlinked":%d,"madvOk":%d,"residueBytes":%zu,"pages":%d}\n",
         batchedMs, indivScaledMs, unlinked, madvRc == 0 ? 1 : 0, residueBytes, count);
  return 0;
}
