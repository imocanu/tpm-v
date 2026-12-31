// The card's command firmware (host.c, keys.c, storage.c) as a program on the computer.
// Reads one command per line in hex and prints the answer. "reset" stands for a
// restart of the host, "flash" shows the stored record. Flash and cryptography are made up or come from OpenSSL.
// scripts/test_keys.sh builds it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host.h"
#include "p256.h"
#include "storage.h"

uint32_t mailbox[1024];
static uint16_t flash[2][0x20000];

int flash_present(void) { return 1; }
int flash_run(uint32_t op, uint32_t a, uint32_t d, uint32_t *r) {
  uint16_t *b = flash[a >> 17 & 1];
  uint32_t w = a % 0x20000;
  *r = 0x80;
  if (op == kFlashRead) *r = b[w];
  if (op == kFlashId) *r = w ? 0x887e : 0x0089;
  if (op == kFlashErase) memset(b, 0xff, sizeof flash[0]);
  if (op == kFlashProgram) b[w] &= (uint16_t)d;
  if (op == kFlashBlank) for (uint32_t i = 0; i < 0x20000; i++) if (b[i] != 0xffff) *r = 0xa0;
  return 1;
}

// ---- cryptography, from OpenSSL; declared here so that no headers are needed
typedef struct bn BN; typedef struct gr GROUP; typedef struct pt POINT;
unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);
unsigned char *HMAC(const void *, const void *, int, const unsigned char *, size_t, unsigned char *, unsigned *);
const void *EVP_sha256(void);
int RAND_bytes(unsigned char *, int);
void *BN_CTX_new(void);
BN *BN_new(void);
void BN_free(BN *);
BN *BN_bin2bn(const unsigned char *, int, BN *);
int BN_bn2binpad(const BN *, unsigned char *, int);
int BN_nnmod(BN *, const BN *, const BN *, void *);
int BN_mod_mul(BN *, const BN *, const BN *, const BN *, void *);
int BN_mod_add(BN *, const BN *, const BN *, const BN *, void *);
BN *BN_mod_inverse(BN *, const BN *, const BN *, void *);
GROUP *EC_GROUP_new_by_curve_name(int);
const BN *EC_GROUP_get0_order(const GROUP *);
POINT *EC_POINT_new(const GROUP *);
void EC_POINT_free(POINT *);
int EC_POINT_mul(const GROUP *, POINT *, const BN *, const POINT *, const BN *, void *);
int EC_POINT_get_affine_coordinates(const GROUP *, const POINT *, BN *, BN *, void *);

static void to_words(const uint8_t b[32], uint32_t w[8]) {
  for (int i = 0; i < 8; i++) w[i] = (uint32_t)b[4*i] << 24 | (uint32_t)b[4*i+1] << 16 | (uint32_t)b[4*i+2] << 8 | b[4*i+3];
}
void sha256(const uint8_t *p, uint32_t n, uint32_t d[8]) { uint8_t b[32]; SHA256(p, n, b); to_words(b, d); }
typedef struct { uint32_t h[8], low, high, data[16], used, size; } SHA;
int SHA256_Init(SHA *);
int SHA256_Update(SHA *, const void *, size_t);
int SHA256_Final(unsigned char *, SHA *);
void sha256_part(uint32_t s[8], uint64_t blocks, const uint8_t *p, uint32_t n, int last) {
  SHA c; uint8_t b[32];
  if (!last && n % 64) abort();
  SHA256_Init(&c);
  if (blocks) memcpy(c.h, s, 32);
  c.low = (uint32_t)(blocks << 9);
  c.high = (uint32_t)(blocks >> 23);
  SHA256_Update(&c, p, n);
  memcpy(s, c.h, 32);
  if (last) { SHA256_Final(b, &c); to_words(b, s); }
}
void hmac_sha256(const uint8_t k[64], const uint8_t *p, uint32_t n, uint32_t d[8]) {
  uint8_t b[32]; unsigned l; HMAC(EVP_sha256(), k, 64, p, n, b, &l); to_words(b, d);
}
void stretch(const uint8_t p[64], const uint32_t salt[8], uint32_t out[8]) { hmac_sha256(p, (const uint8_t *)salt, 32, out); }
void random_words(uint32_t r[8]) { if (RAND_bytes((unsigned char *)r, 32) != 1) abort(); }

static GROUP *group;
static void *ctx;
static void base_multiple(const BN *k, BN *x, BN *y) {
  POINT *p = EC_POINT_new(group);
  if (!EC_POINT_mul(group, p, k, 0, 0, ctx) || !EC_POINT_get_affine_coordinates(group, p, x, y, ctx)) abort();
  EC_POINT_free(p);
}
void p256_make(const uint32_t seed[10], p256_key_t *key, uint8_t x[32], uint8_t y[32]) {
  uint8_t b[40];
  memset(key, 0, sizeof *key);
  for (int i = 0; i < 40; i++) b[i] = (uint8_t)(seed[(39 - i) / 4] >> 8 * ((39 - i) % 4));
  BN *d = BN_bin2bn(b, 40, 0), *px = BN_new(), *py = BN_new();
  BN_nnmod(d, d, EC_GROUP_get0_order(group), ctx);
  BN_bn2binpad(d, (uint8_t *)key->share[0], 32);
  base_multiple(d, px, py);
  BN_bn2binpad(px, x, 32);
  BN_bn2binpad(py, y, 32);
  BN_free(d); BN_free(px); BN_free(py);
}
void p256_sign(const p256_key_t *key, const uint8_t x_[32], const uint8_t y_[32],
               const uint8_t digest[32], uint8_t r[32], uint8_t s[32]) {
  (void)x_, (void)y_;  // the check of the signature is not played here
  const BN *n = EC_GROUP_get0_order(group);
  uint8_t b[32];
  RAND_bytes(b, 32);
  BN *k = BN_bin2bn(b, 32, 0), *d = BN_bin2bn((const uint8_t *)key->share[0], 32, 0);
  BN *z = BN_bin2bn(digest, 32, 0), *x = BN_new(), *y = BN_new();
  BN_nnmod(k, k, n, ctx);
  base_multiple(k, x, y);
  BN_nnmod(x, x, n, ctx);
  BN_bn2binpad(x, r, 32);
  BN_mod_mul(d, d, x, n, ctx);
  BN_mod_add(d, d, z, n, ctx);
  BN_mod_inverse(k, k, n, ctx);
  BN_mod_mul(d, d, k, n, ctx);
  BN_bn2binpad(d, s, 32);
  BN_free(k); BN_free(d); BN_free(z); BN_free(x); BN_free(y);
}

int main(void) {
  static char line[9000];
  group = EC_GROUP_new_by_curve_name(415);  // P-256
  ctx = BN_CTX_new();
  memset(flash, 0xff, sizeof flash);
  storage_start();
  while (fgets(line, sizeof line, stdin)) {
    if (!strncmp(line, "reset", 5)) {
      mailbox[0] = 0;
      host_poll();
      puts("");
    } else if (!strncmp(line, "flash", 5)) {
      for (int i = 0; i < 68; i++) printf("%04x", flash[0][i / 8 * 16 | i % 8]);
      puts("");
    } else {
      uint8_t *b = (uint8_t *)&mailbox[32];
      unsigned v;
      for (size_t i = 0; 2 * i + 1 < strcspn(line, "\n") && i < 3968; i++) {
        sscanf(line + 2 * i, "%2x", &v);
        b[i] = (uint8_t)v;
      }
      mailbox[0] = 5;
      mailbox[1] = 0;
      host_poll();
      if (mailbox[1] != 1) abort();
      uint32_t size = (uint32_t)b[2] << 24 | (uint32_t)b[3] << 16 | (uint32_t)b[4] << 8 | b[5];
      if (size < 10 || size > 3968) abort();
      for (uint32_t i = 0; i < size; i++) printf("%02x", b[i]);
      puts("");
    }
    fflush(stdout);
  }
}
