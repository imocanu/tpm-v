#pragma once
#include <stdint.h>

#include "storage.h"

// Reading and writing the big-endian fields of TPM commands, and their constants

enum {
  kAttributes = 0x082, kHash = 0x083, kValue = 0x084, kHierarchy = 0x085, kMode = 0x089, kType = 0x08a,
  kHandle = 0x08b, kKdf = 0x08c, kNonce = 0x08f, kScheme = 0x092, kSize = 0x095,
  kSymmetric = 0x096, kTag = 0x097, kInsufficient = 0x09a, kKey = 0x09c, kIntegrity = 0x09f, kTicket = 0x0a0,
  kBadAuth = 0x0a2, kCurve = 0x0a6, kSequence = 0x103, kAuthMissing = 0x125,
  kAuthSize = 0x144, kAuthContext = 0x145,
  kObjectMemory = 0x902, kSessionMemory = 0x903, kNotLoaded = 0x910, kSessionNotLoaded = 0x918,
};
#define PARAMETER(n) (0x40u | (n) << 8)
#define HANDLE1 0x100u
#define SESSION1 0x900u

enum {
  kAlgSha256 = 0x000b, kAlgNull = 0x0010, kAlgEcdsa = 0x0018,
  kAlgKdf = 0x0022, kAlgEcc = 0x0023, kCurveP256 = 0x0003,
  kTicketCreation = 0x8021, kTicketHashcheck = 0x8024,
};
#define RH_OWNER 0x40000001u
#define RH_NULL 0x40000007u
#define RS_PASSWORD 0x40000009u

#define BUFFER_SIZE 3968u  // largest command and answer
#define MAX_DATA 1024u     // largest input of one Hash command

typedef struct {
  uint8_t *b;
  uint32_t at, end;
  int missing;  // something was read beyond the end
} cursor_t;

static inline uint32_t get(cursor_t *c, uint32_t n) {
  uint32_t v = 0;
  if (c->end - c->at < n) {
    c->missing = 1;
    c->at = c->end;
    return 0;
  }
  while (n--) v = v << 8 | c->b[c->at++];
  return v;
}

static inline void put(cursor_t *c, uint32_t n, uint32_t v) {
  while (n--) c->b[c->at++] = (uint8_t)(v >> 8 * n);
}

static inline void put_bytes(cursor_t *c, const uint8_t *from, uint32_t n) {
  while (n--) c->b[c->at++] = *from++;
}

// Read a length and that many bytes, padded with zeros. 0 if longer than `room`.
static inline int get_sized(cursor_t *c, uint8_t *to, uint32_t room, uint32_t *length) {
  uint32_t n = get(c, 2);
  if (n > room) return 0;
  for (uint32_t i = 0; i < room; i++) to[i] = i < n ? (uint8_t)get(c, 1) : 0;
  if (length) *length = n;
  return 1;
}

static inline void to_bytes(const uint32_t digest[8], uint8_t b[32]) {
  for (uint32_t i = 0; i < 32; i++) b[i] = (uint8_t)(digest[i / 4] >> 8 * (3 - i % 4));
}

static inline void hash(const uint8_t *data, uint32_t length, uint8_t out[32]) {
  uint32_t digest[8];
  sha256(data, length, digest);
  to_bytes(digest, out);
}

// The key is padded with zeros to 64 bytes
static inline void hmac(const void *key, const uint8_t *data, uint32_t length, uint8_t out[32]) {
  uint32_t digest[8];
  hmac_sha256(key, data, length, digest);
  to_bytes(digest, out);
}

// Takes the same time wherever the two differ
static inline int same(const uint8_t a[32], const uint8_t b[32]) {
  uint32_t d = 0;
  for (uint32_t i = 0; i < 32; i++) d |= a[i] ^ b[i];
  return d == 0;
}
