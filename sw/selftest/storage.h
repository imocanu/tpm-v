#pragma once
#include <stdint.h>

// Keys that survive a power-off, locked with a passphrase. See docs/storage.md.

enum {
  kStorageNone = 0,      // no flash, or not the expected one
  kStorageEmpty = 1,     // erased, ready for setup
  kStorageLocked = 2,    // holds a secret; needs the passphrase
  kStorageUnlocked = 3,
  kStorageDamaged = 4,   // no valid copy, but not erased either
};

typedef struct {
  uint32_t state;
  uint32_t copies;    // good copies of the newest record, 0 to 2
  uint32_t sequence;  // counts the records written
  uint32_t chip;      // manufacturer and device ID of the flash
  uint32_t status;    // status register after the last change of the flash
} storage_info_t;
extern storage_info_t storage;

// All results are TPM 2.0 result codes
enum {
  kOk = 0,
  kAuthFail = 0x08e,        // wrong passphrase
  kLocked = 0x148,          // unlock first
  kUninitialized = 0x14a,   // nothing stored, or damaged
  kDefined = 0x14c,         // something is stored already
  kUnavailable = 0x923,     // the flash is missing or did not do as told
};

#define PASSPHRASE_MIN 8u
#define PASSPHRASE_MAX 64u

void storage_start(void);
// Passphrases come padded with zeros to 64 bytes
uint32_t storage_setup(const uint8_t passphrase[64]);
uint32_t storage_unlock(const uint8_t passphrase[64]);
uint32_t storage_change(const uint8_t old[64], const uint8_t new[64]);
uint32_t storage_erase(void);
void storage_lock(void);
// Key for one purpose, named by the label
uint32_t storage_derive(const char *label, uint32_t out[8]);
uint32_t storage_mac(const uint8_t *data, uint32_t length, uint32_t digest[8]);

// ---- what it needs from others

void keys_forget(void);  // keys.c: whatever was made from the secret goes when it locks

// ---- what it needs from the hardware (flash.c, selftest.c)

enum { kFlashRead = 1, kFlashProgram = 2, kFlashErase = 3, kFlashBlank = 4, kFlashId = 5 };
int flash_present(void);
// Returns 0 if the flash takes too long. Address and result as in tpmv_flash_bpi.sv
int flash_run(uint32_t op, uint32_t address, uint32_t data, uint32_t *result);

void random_words(uint32_t r[8]);
void sha256(const uint8_t *data, uint32_t length, uint32_t digest[8]);
// One part of a longer hash. `state` is what the part before it, of `blocks` blocks of 64
// bytes, has left. The last part leaves the digest; all others must be whole blocks.
void sha256_part(uint32_t state[8], uint64_t blocks, const uint8_t *data, uint32_t length, int last);
void hmac_sha256(const uint8_t key[64], const uint8_t *data, uint32_t length, uint32_t digest[8]);
void stretch(const uint8_t passphrase[64], const uint32_t salt[8], uint32_t out[8]);

// Clears memory in a way the compiler keeps
static inline void wipe(void *p, uint32_t size) {
  for (volatile uint8_t *b = p; size--; b++) *b = 0;
}
