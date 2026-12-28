
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define SCHEMA_MAGIC 0x5653U
#define SCHEMA_VERSION 1U
#define FRAME_BYTES 1024

typedef struct __attribute__((packed)) {
  uint16_t magic;
  uint16_t version;
  uint32_t payload_len;
  uint64_t epoch_us;
  double spend_cap_usd;
  uint64_t hop_flags;
  uint8_t body[992];
} AgentFrameV1;

static inline double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
  double da = *(const double *)a;
  double db = *(const double *)b;
  return (da > db) - (da < db);
}

// Compile-time generated zero-branch fixed-offset serializer
static inline size_t serialize_agent_frame_v1(const AgentFrameV1 *in, uint8_t *out) {
  memcpy(out, in, sizeof(AgentFrameV1));
  return sizeof(AgentFrameV1);
}

// Versioned header fail-closed validator
static inline int validate_header_v1(const uint8_t *buf) {
  uint16_t magic, ver;
  memcpy(&magic, buf, 2);
  memcpy(&ver, buf + 2, 2);
  return (magic == SCHEMA_MAGIC && ver == SCHEMA_VERSION) ? 1 : 0;
}

// Dynamic dictionary-style JSON serializer baseline for comparison
static size_t serialize_dynamic_json_1kb(const AgentFrameV1 *in, char *out, size_t cap) {
  const char *keys[5] = {"epoch_us", "hop_flags", "payload_len", "spend_cap_usd", "version"};
  int n = snprintf(out, cap, "{\"%s\":%llu,\"%s\":%llu,\"%s\":%u,\"%s\":%.6f,\"%s\":%u,\"body\":\"",
                   keys[0], (unsigned long long)in->epoch_us,
                   keys[1], (unsigned long long)in->hop_flags,
                   keys[2], in->payload_len,
                   keys[3], in->spend_cap_usd,
                   keys[4], (unsigned)in->version);
  if (n < 0 || (size_t)n + 900 >= cap) return 0;
  size_t pos = (size_t)n;
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < 440; i++) {
    uint8_t b = in->body[i];
    out[pos++] = hex[b >> 4];
    out[pos++] = hex[b & 0x0F];
  }
  out[pos++] = '"';
  out[pos++] = '}';
  out[pos] = '\0';
  return pos;
}

int main(int argc, char **argv) {
  int iters = (argc > 1) ? atoi(argv[1]) : 100000;
  if (iters < 1000) iters = 1000;
  if (iters > 200000) iters = 200000;

  AgentFrameV1 frame;
  frame.magic = SCHEMA_MAGIC;
  frame.version = SCHEMA_VERSION;
  frame.payload_len = FRAME_BYTES;
  frame.epoch_us = 1796040000000ULL;
  frame.spend_cap_usd = 25.50;
  frame.hop_flags = 0x0000000400000001ULL;
  for (int i = 0; i < 992; i++) frame.body[i] = (uint8_t)((i * 31 + 7) & 0xFF);

  uint8_t outBin[FRAME_BYTES];
  char outJson[2048];
  volatile uint64_t sink = 0;

  // Measure static compile-time serializer across 100k iterations in 200 sample batches for p99
  int batches = 200;
  int perBatch = iters / batches;
  if (perBatch < 1) perBatch = 1;
  double staticBatchUs[200];
  double dynBatchUs[200];

  double sTotal0 = now_us();
  for (int b = 0; b < batches; b++) {
    double bt0 = now_us();
    for (int i = 0; i < perBatch; i++) {
      frame.epoch_us++;
      size_t n = serialize_agent_frame_v1(&frame, outBin);
      sink += outBin[(i & 1023)] + (uint64_t)n;
    }
    staticBatchUs[b] = (now_us() - bt0) / (double)perBatch;
  }
  double staticMeanUs = (now_us() - sTotal0) / (double)(batches * perBatch);

  // Measure dynamic JSON serializer baseline across 10k iterations (scaled cleanly)
  int dynPerBatch = perBatch > 50 ? 50 : perBatch;
  double dTotal0 = now_us();
  for (int b = 0; b < batches; b++) {
    double bt0 = now_us();
    for (int i = 0; i < dynPerBatch; i++) {
      frame.epoch_us++;
      size_t n = serialize_dynamic_json_1kb(&frame, outJson, sizeof(outJson));
      sink += (uint64_t)outJson[10] + (uint64_t)n;
    }
    dynBatchUs[b] = (now_us() - bt0) / (double)dynPerBatch;
  }
  double dynMeanUs = (now_us() - dTotal0) / (double)(batches * dynPerBatch);

  qsort(staticBatchUs, (size_t)batches, sizeof(double), cmp_double);
  qsort(dynBatchUs, (size_t)batches, sizeof(double), cmp_double);
  double staticP99 = staticBatchUs[197];
  double dynP99 = dynBatchUs[197];

  // Live schema evolution version-mismatch probes
  int mismatchRejected = 0;
  int mismatchBypasses = 0;
  for (uint16_t badVer = 2; badVer <= 11; badVer++) {
    uint8_t probe[FRAME_BYTES];
    memcpy(probe, outBin, FRAME_BYTES);
    memcpy(probe + 2, &badVer, 2);
    if (validate_header_v1(probe) == 0) {
      mismatchRejected++;
    } else {
      mismatchBypasses++;
    }
  }

  printf("{"iters":%d,"staticMeanUs":%.4f,"staticP99Us":%.4f,"dynMeanUs":%.4f,"dynP99Us":%.4f,"mismatchRej":%d,"mismatchByp":%d,"sink":%llu}\n",
         batches * perBatch, staticMeanUs, staticP99, dynMeanUs, dynP99, mismatchRejected, mismatchBypasses,
         (unsigned long long)sink);
  return 0;
}
