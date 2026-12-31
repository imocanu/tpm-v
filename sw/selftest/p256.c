// Runs OpenTitan's P-256 program (sw/otbn/crypto/run_p256.s) on OTBN. Every use ends
// with a secure wipe: OTBN changes the key that scrambles its data memory, so what
// the program left there, private keys included, cannot be read again.
#include "p256.h"

#include "otbn_regs.h"
#include "hw.h"
#include "storage.h"  // random_words, wipe
#include "run_p256.h"  // made by scripts/prepare.sh: program, constants, addresses

#define OTBN 0x41130000u
#define DMEM(at) ((volatile uint32_t *)(OTBN + OTBN_DMEM_REG_OFFSET + (at)))
enum { kExecute = 0xd8, kWipeDmem = 0xc3, kTrue = 0x739 };

void p256_load(void) {
  volatile uint32_t *imem = (volatile uint32_t *)(OTBN + OTBN_IMEM_REG_OFFSET);
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 1);
  for (uint32_t i = 0; i < sizeof run_p256 / 4; i++) imem[i] = run_p256[i];
}

// OTBN reads 256 bits at a time, and after a wipe only words written since are valid.
// So every input is written in full.
static void put(uint32_t at, const uint32_t *from, uint32_t words, uint32_t room) {
  for (uint32_t i = 0; i < room; i++) DMEM(at)[i] = i < words ? from[i] : 0;
}

static void put_key(uint32_t at0, uint32_t at1, const p256_key_t *key) {
  put(at0, key->share[0], 10, 16);
  put(at1, key->share[1], 10, 16);
}

static void put_bytes(uint32_t at, const uint8_t from[32]) {
  for (uint32_t i = 0; i < 8; i++, from += 4) {
    DMEM(at)[7 - i] = (uint32_t)from[0] << 24 | (uint32_t)from[1] << 16 | (uint32_t)from[2] << 8 | from[3];
  }
}

static void get_bytes(uint32_t at, uint8_t to[32]) {
  for (uint32_t i = 0; i < 32; i++) to[31 - i] = (uint8_t)(DMEM(at)[i / 4] >> 8 * (i % 4));
}

static void start(void) { put(0, run_p256_data, sizeof run_p256_data / 4, sizeof run_p256_data / 4); }

static void run(uint32_t mode) {
  *DMEM(P256_mode) = mode;
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 2);
  REG(OTBN, OTBN_INTR_STATE) = 1;
  REG(OTBN, OTBN_CMD) = kExecute;
  WAIT(OTBN, OTBN_INTR_STATE, 1, 1, 3);
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 4);
  check(REG(OTBN, OTBN_ERR_BITS) == 0, 5);
}

static void finish(void) {
  REG(OTBN, OTBN_CMD) = kWipeDmem;
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 6);
}

void p256_make(const uint32_t seed[10], p256_key_t *key, uint8_t x[32], uint8_t y[32]) {
  uint32_t mask[16];
  random_words(mask);
  random_words(mask + 8);
  for (uint32_t i = 0; i < 10; i++) {
    key->share[0][i] = seed[i] ^ mask[i];
    key->share[1][i] = mask[i];
  }
  wipe(mask, sizeof mask);
  start();
  // From an XOR of two shares to a sum modulo the order; the result replaces the input
  put_key(P256_d0_io, P256_d1_io, key);
  run(P256_MODE_ARITH_SHARE_SECRET_KEY);
  for (uint32_t i = 0; i < 20; i++) key->share[i / 10][i % 10] = DMEM(i < 10 ? P256_d0_io : P256_d1_io)[i % 10];
  run(P256_MODE_BASE_POINT_MULT);
  get_bytes(P256_x, x);
  get_bytes(P256_y, y);
  finish();
}

static void sign(const p256_key_t *key, const uint8_t digest[32], uint32_t mode, uint8_t r[32], uint8_t s[32]) {
  put_bytes(P256_msg, digest);
  put_key(P256_d0_io, P256_d1_io, key);
  run(mode);
  get_bytes(P256_r, r);
  get_bytes(P256_s, s);
  finish();
}

// Works on the bytes that are to go out, in memory that has been wiped since they were made
static int valid(const uint8_t x[32], const uint8_t y[32], const uint8_t digest[32], const uint8_t r[32],
                 const uint8_t s[32]) {
  uint8_t again[32];
  start();
  put_bytes(P256_msg, digest);
  put_bytes(P256_r, r);
  put_bytes(P256_s, s);
  put_bytes(P256_x, x);
  put_bytes(P256_y, y);
  run(P256_MODE_VERIFY);
  // Two answers: whether the numbers are in range, and if so, the r that belongs to them
  uint32_t wrong = *DMEM(P256_ok) ^ kTrue;
  if (!wrong) {
    get_bytes(P256_x_r, again);
    for (uint32_t i = 0; i < 32; i++) wrong |= again[i] ^ r[i];
  }
  finish();
  return wrong == 0;
}

void p256_sign(const p256_key_t *key, const uint8_t x[32], const uint8_t y[32],
               const uint8_t digest[32], uint8_t r[32], uint8_t s[32]) {
  start();
  sign(key, digest, P256_MODE_SIGN, r, s);
  check(valid(x, y, digest, r, s), 7);
}

// RFC 6979, A.2.5: SHA-256 of "sample", with the random number k given. The signature
// must be accepted, and refused for another digest.
void p256_test(void) {
  static const p256_key_t d = {{{0x120f6721, 0x7b8a622b, 0x36e89b12, 0x4e50c3db,
                                 0x67b1d693, 0x6b5c2157, 0x45ba7516, 0xc9afa9d8}}};
  static const p256_key_t k = {{{0x3d8aad60, 0x4d612949, 0x3382b0f2, 0x3b17aa87,
                                 0x8355dd4c, 0x08653839, 0xd01abe90, 0xa6e3c57d}}};
  static const uint8_t digest[32] = {
      0xaf, 0x2b, 0xdb, 0xe1, 0xaa, 0x9b, 0x6e, 0xc1, 0xe2, 0xad, 0xe1, 0xd6, 0x94, 0xf4, 0x1f, 0xc7,
      0x1a, 0x83, 0x1d, 0x02, 0x68, 0xe9, 0x89, 0x15, 0x62, 0x11, 0x3d, 0x8a, 0x62, 0xad, 0xd1, 0xbf};
  static const uint8_t want[64] = {
      0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
      0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
      0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
      0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8};
  static const uint8_t public[64] = {
      0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
      0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
      0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
      0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99};
  uint8_t got[64], other[32];
  start();
  put_key(P256_k0_io, P256_k1_io, &k);
  sign(&d, digest, P256_MODE_SIGN_CONFIG_K, got, got + 32);
  for (uint32_t i = 0; i < 64; i++) check(got[i] == want[i], 10 + i);
  check(valid(public, public + 32, digest, got, got + 32), 8);
  for (uint32_t i = 0; i < 32; i++) other[i] = digest[i];
  other[31] ^= 1;
  check(!valid(public, public + 32, other, got, got + 32), 9);
}
