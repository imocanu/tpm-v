// Runs the storage firmware (sw/selftest/storage.c) on the computer with a made-up
// flash, and cuts the power at random moments. scripts/test_storage.sh builds it.
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "storage.h"

#define CHECK(x) do { if (!(x)) { printf("RESULT FAIL: line %d, seed %u: %s\n", __LINE__, seed, #x); exit(1); } } while (0)
static unsigned seed;

// ---- flash: two blocks, single words only where address bit 3 is 0
#define WORDS 0x20000
static uint16_t flash[2][WORDS];
static int power = -1;    // operations left before the power goes; -1: never
static int broken = -1;   // block that refuses every change
static int changes;       // erases and programmed words
static jmp_buf off;

int flash_present(void) { return 1; }

int flash_run(uint32_t op, uint32_t a, uint32_t d, uint32_t *r) {
  uint32_t b = a >> 17 & 1, w = a % WORDS;
  int cut = power >= 0 && power-- == 0;
  *r = 0x80;
  if (op == kFlashRead) *r = flash[b][w];
  if (op == kFlashId) *r = w ? 0x887e : 0x0089;
  if (op == kFlashBlank) {
    for (uint32_t i = 0; i < WORDS; i++) if (flash[b][i] != 0xffff) *r = 0xa0;
  }
  if (op == kFlashErase || op == kFlashProgram) {
    changes++;
    if ((int)b == broken) { *r = op == kFlashErase ? 0xa0 : 0x90; return 1; }
  }
  if (op == kFlashErase) {
    if (!cut) memset(flash[b], 0xff, sizeof flash[b]);
    else {  // anything from untouched to erased, with some bits cleared on the way
      int kind = rand() % 4;
      for (uint32_t i = 0; i < 4096; i++) {
        if (kind == 1) flash[b][i] = 0;
        if (kind == 2) flash[b][i] |= (uint16_t)rand();
        if (kind == 3) flash[b][i] = (uint16_t)rand();
      }
    }
  }
  if (op == kFlashProgram) {
    CHECK(!(w & 8));
    flash[b][w] &= (uint16_t)(d | (cut ? (uint32_t)rand() : 0));
  }
  if (cut) longjmp(off, 1);
  return 1;
}

// ---- cryptography, from OpenSSL's one-shot functions
unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);
unsigned char *HMAC(const void *, const void *, int, const unsigned char *, size_t, unsigned char *, unsigned *);
const void *EVP_sha256(void);

static void to_words(const uint8_t b[32], uint32_t w[8]) {
  for (int i = 0; i < 8; i++) w[i] = (uint32_t)b[4*i] << 24 | (uint32_t)b[4*i+1] << 16 | (uint32_t)b[4*i+2] << 8 | b[4*i+3];
}
void sha256(const uint8_t *p, uint32_t n, uint32_t d[8]) { uint8_t b[32]; SHA256(p, n, b); to_words(b, d); }
void hmac_sha256(const uint8_t k[64], const uint8_t *p, uint32_t n, uint32_t d[8]) {
  uint8_t b[32]; unsigned l; HMAC(EVP_sha256(), k, 64, p, n, b, &l); to_words(b, d);
}
void stretch(const uint8_t p[64], const uint32_t salt[8], uint32_t out[8]) { hmac_sha256(p, (const uint8_t *)salt, 32, out); }
void random_words(uint32_t r[8]) { for (int i = 0; i < 8; i++) r[i] = (uint32_t)rand() << 16 ^ (uint32_t)rand(); }

void keys_forget(void) {}

// ---- tests
static const uint8_t A[64] = "correct horse", B[64] = "battery staple", C[64] = "something else";
static uint32_t mac[8], again[8];
static int same(void) { return storage_mac((const uint8_t *)"x", 1, again) == kOk && !memcmp(mac, again, 32); }

static void fresh(void) {
  power = broken = -1;
  memset(flash, 0xff, sizeof flash);
  storage_start();
  CHECK(storage.state == kStorageEmpty);
}

static void basics(void) {
  static uint16_t old[2][WORDS];
  fresh();
  CHECK(storage_mac((const uint8_t *)"x", 1, mac) == kUninitialized && storage_unlock(A) == kUninitialized);
  CHECK(storage_setup(A) == kOk && storage.state == kStorageUnlocked && storage.copies == 2);
  CHECK(storage_setup(B) == kDefined);
  CHECK(storage_mac((const uint8_t *)"x", 1, mac) == kOk);
  storage_lock();
  CHECK(storage_mac((const uint8_t *)"x", 1, again) == kLocked);
  storage_start();
  CHECK(storage.state == kStorageLocked && storage.copies == 2);
  changes = 0;
  CHECK(storage_unlock(B) == kAuthFail && storage.state == kStorageLocked && storage_unlock(A) == kOk && same());
  CHECK(changes == 0);  // unlocking does not wear the flash
  CHECK(storage_change(B, C) == kAuthFail && changes == 0);
  memcpy(old, flash, sizeof old);
  CHECK(storage_change(A, B) == kOk && storage.sequence == 2 && storage.copies == 2 && same());
  // Nothing sealed with the old passphrase is left: salt, secret and tag are all new
  for (int b = 0; b < 2; b++) {
    for (int i = 8; i < 68; i++) {
      int w = i / 8 * 16 | i % 8, differ = 0;
      for (int j = i & ~3; j < (i & ~3) + 4; j++) differ += flash[b][j / 8 * 16 | j % 8] != old[b][j / 8 * 16 | j % 8];
      if (differ == 0 && w) CHECK(!"old data left");
    }
  }
  storage_start();
  CHECK(storage_unlock(A) == kAuthFail && storage_unlock(B) == kOk && same());

  // Every single changed bit in both copies must be noticed
  memcpy(old, flash, sizeof old);
  for (int bit = 0; bit < 68 * 16; bit++) {
    int w = bit / 16 / 8 * 16 | bit / 16 % 8;
    flash[0][w] ^= (uint16_t)(1 << bit % 16);
    storage_start();
    CHECK(storage.state == kStorageLocked && storage.copies == 1);
    flash[1][w] ^= (uint16_t)(1 << bit % 16);
    storage_start();
    CHECK(storage.state == kStorageDamaged && storage_unlock(B) == kUninitialized && storage_setup(A) == kUninitialized);
    memcpy(flash, old, sizeof old);
  }
  // With the checksum put right again, the passphrase check must still catch it
  for (int bit = 32; bit < 26 * 32; bit++) {
    uint32_t r[34], d[8];
    for (int i = 0; i < 68; i++) ((uint16_t *)r)[i] = old[0][i / 8 * 16 | i % 8];
    r[bit / 32] ^= 1u << bit % 32;
    sha256((uint8_t *)r, 104, d);
    memcpy(&r[26], d, 32);
    for (int b = 0; b < 2; b++) for (int i = 0; i < 68; i++) flash[b][i / 8 * 16 | i % 8] = ((uint16_t *)r)[i];
    storage_start();
    CHECK(storage.state == kStorageLocked && storage_unlock(B) == kAuthFail);
  }
  // Foreign data is never overwritten without an erase
  memset(flash, 0xff, sizeof flash);
  flash[1][WORDS - 1] = 0xfffe;
  storage_start();
  changes = 0;
  CHECK(storage.state == kStorageDamaged && storage_setup(A) == kUninitialized && changes == 0);
  CHECK(storage_erase() == kOk && storage.state == kStorageEmpty);

  // One block wears out
  for (int b = 0; b < 2; b++) {
    fresh();
    CHECK(storage_setup(A) == kOk);
    storage_mac((const uint8_t *)"x", 1, mac);
    broken = b;
    for (int n = 0; n < 3; n++) {
      uint32_t rc = storage_change(A, B);
      storage_start();
      CHECK(storage.state == kStorageLocked && storage_unlock(rc == kOk ? B : A) == kOk && same());
      if (rc == kOk) CHECK(storage_change(B, A) != 99);
      storage_start();
      if (storage_unlock(A) != kOk) { CHECK(storage_unlock(B) == kOk && same()); break; }
    }
  }
}

// Cut the power while the passphrase changes; the secret must survive, under the old
// passphrase or the new one, and unlocking must finish the job.
static void cuts(void) {
  fresh();
  CHECK(storage_setup(A) == kOk);
  CHECK(storage_mac((const uint8_t *)"x", 1, mac) == kOk);
  const uint8_t *volatile now = A, *volatile next = B;
  for (volatile int n = 0; n < 6; n++) {
    power = rand() % 480;
    if (!setjmp(off)) {
      uint32_t rc = storage_change(now, next);
      power = -1;
      CHECK(rc == kOk);
      const uint8_t *t = now; now = next; next = t;
    }
    // Perhaps again while the unlock repairs the other block
    power = rand() % 3 ? -1 : 136 + 2 + rand() % 300;
    if (!setjmp(off)) { storage_start(); (void)(storage_unlock(now) && storage_unlock(next)); }
    power = -1;
    storage_start();
    CHECK(storage.state == kStorageLocked);
    if (storage_unlock(now) != kOk) {
      CHECK(storage_unlock(next) == kOk);
      const uint8_t *t = now; now = next; next = t;
    }
    CHECK(same() && storage.copies == 2);
    CHECK(storage_unlock(next) == kAuthFail);
  }
  // Only one good copy left, and the power goes during the next change as well
  for (volatile int n = 0; n < 4; n++) {
    int bad = rand() % 2;
    flash[bad][rand() % 2] = 0;  // in the marker word, which is never 0
    storage_start();
    CHECK(storage.state == kStorageLocked && storage.copies == 1);
    power = rand() % 480;
    if (!setjmp(off)) storage_change(now, next);
    power = -1;
    storage_start();
    CHECK(storage.state == kStorageLocked);
    if (storage_unlock(now) != kOk) {
      CHECK(storage_unlock(next) == kOk);
      const uint8_t *t = now; now = next; next = t;
    }
    CHECK(same() && storage.copies == 2);
  }
  // During setup or erase: ends empty, locked or damaged, and erasing always recovers
  power = rand() % 400;
  if (!setjmp(off)) { storage_erase(); storage_setup(A); }
  power = -1;
  storage_start();
  if (storage.state == kStorageLocked) CHECK(storage_unlock(A) == kOk || storage_unlock(now) == kOk);
  else CHECK(storage.state == kStorageEmpty || storage.state == kStorageDamaged);
  CHECK(storage_erase() == kOk && storage.state == kStorageEmpty && storage_setup(C) == kOk);
}

int main(int argc, char **argv) {
  unsigned first = argc > 1 ? (unsigned)atoi(argv[1]) : 0, count = argc > 2 ? (unsigned)atoi(argv[2]) : 100;
  if (first == 0) basics();
  for (seed = first; seed < first + count; seed++) { srand(seed); cuts(); }
  printf("RESULT PASS: %u runs from %u\n", count, first);
}
