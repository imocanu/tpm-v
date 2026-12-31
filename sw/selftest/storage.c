// One random secret, kept in flash and locked with a passphrase. Keys for each
// purpose are derived from it, so the secret itself is never used directly.
//
// The same record is kept in two erase blocks. A change erases and writes one
// block, checks it, and only then does the other, so a power cut at any moment
// leaves at least one good record. Afterwards no record made with an older
// passphrase is left.
#include "storage.h"

#define BLOCK_WORDS 0x20000u
#define CHIP 0x0089887eu  // Micron MT28GU512, address and data not multiplexed
#define READY 0x0080u     // flash status: done, no error
#define MAGIC 0x54504d31u // "TPM1"; a new layout gets a new one

typedef struct {
  uint32_t magic;
  uint32_t sequence;
  uint32_t salt[8];
  uint32_t sealed[8];  // the secret, encrypted
  uint32_t tag[8];     // over everything above; needs the passphrase
  uint32_t digest[8];  // over everything above; tells a complete record without it
} record_t;
#define TAGGED (18 * 4u)
#define DIGESTED (26 * 4u)
_Static_assert(sizeof(record_t) == 34 * 4, "record layout");

storage_info_t storage;
static uint32_t current;    // block with the newest record
static record_t record;     // that record
static uint32_t secret[8];  // zero while locked

static uint32_t differ(const uint32_t *a, const uint32_t *b, uint32_t words) {
  uint32_t d = 0;  // takes the same time wherever they differ
  while (words--) d |= *a++ ^ *b++;
  return d;
}

// Key for one purpose. The label keeps the purposes apart.
static void derive(const uint32_t from[8], const char *label, uint32_t out[8]) {
  uint32_t key[16] = {0}, n = 0;
  for (uint32_t i = 0; i < 8; i++) key[i] = from[i];
  while (label[n]) n++;
  hmac_sha256((const uint8_t *)key, (const uint8_t *)label, n, out);
  wipe(key, sizeof key);
}

static void mac_with(const uint32_t from[8], const char *label, const uint8_t *data,
                     uint32_t length, uint32_t out[8]) {
  uint32_t key[16] = {0};
  derive(from, label, key);
  hmac_sha256((const uint8_t *)key, data, length, out);
  wipe(key, sizeof key);
}

// ---- blocks

// Only half of the flash takes single words: 8 words, then 8 unused
static uint32_t place(uint32_t block, uint32_t i) { return block * BLOCK_WORDS + (i / 8 * 16 | i % 8); }

static int read_record(uint32_t block, record_t *r) {
  uint32_t *w = (uint32_t *)r, low, high;
  for (uint32_t i = 0; i < sizeof *r / 4; i++) {
    if (!flash_run(kFlashRead, place(block, 2 * i), 0, &low) ||
        !flash_run(kFlashRead, place(block, 2 * i + 1), 0, &high)) return 0;
    w[i] = low | high << 16;
  }
  return 1;
}

static int valid(const record_t *r) {
  uint32_t digest[8];
  if (r->magic != MAGIC) return 0;
  sha256((const uint8_t *)r, DIGESTED, digest);
  return !differ(digest, r->digest, 8);
}

static int change(uint32_t op, uint32_t address, uint32_t data) {
  return flash_run(op, address, data, &storage.status) && storage.status == READY;
}

static int write_record(uint32_t block, const record_t *r) {
  const uint32_t *w = (const uint32_t *)r;
  record_t back;
  if (!change(kFlashErase, block * BLOCK_WORDS, 0)) return 0;
  for (uint32_t i = 0; i < sizeof *r / 2; i++) {
    if (!change(kFlashProgram, place(block, i), w[i / 2] >> 16 * (i % 2) & 0xffff)) return 0;
  }
  return read_record(block, &back) && !differ((uint32_t *)&back, w, sizeof *r / 4);
}

// Write `r` to both blocks, the older one first. Once that is done the new record
// counts, even if the second block fails; storage.copies tells.
static int store(const record_t *r) {
  uint32_t first = storage.copies ? !current : 0;
  if (!write_record(first, r)) {
    if (storage.copies > 1) storage.copies = 1;
    return 0;
  }
  record = *r;
  current = first;
  storage.sequence = r->sequence;
  storage.copies = 1;
  if (write_record(!first, r)) storage.copies = 2;
  return 1;
}

static int blank(void) {
  uint32_t status;
  for (uint32_t block = 0; block < 2; block++) {
    if (!flash_run(kFlashBlank, block * BLOCK_WORDS, 0, &status) || status != READY) return 0;
  }
  return 1;
}

// ---- records

// Encrypt the secret under a passphrase. The salt is new every time, so the key
// stream derived from it is used once.
static void seal(const uint8_t passphrase[64], const uint32_t plain[8], uint32_t sequence, record_t *r) {
  uint32_t key[8], stream[8];
  r->magic = MAGIC;
  r->sequence = sequence;
  random_words(r->salt);
  stretch(passphrase, r->salt, key);
  derive(key, "tpm-v storage encrypt", stream);
  for (uint32_t i = 0; i < 8; i++) r->sealed[i] = plain[i] ^ stream[i];
  mac_with(key, "tpm-v storage tag", (const uint8_t *)r, TAGGED, r->tag);
  sha256((const uint8_t *)r, DIGESTED, r->digest);
  wipe(key, sizeof key);
  wipe(stream, sizeof stream);
}

static uint32_t open(const uint8_t passphrase[64], uint32_t plain[8]) {
  uint32_t key[8], stream[8], tag[8], wrong;
  stretch(passphrase, record.salt, key);
  mac_with(key, "tpm-v storage tag", (const uint8_t *)&record, TAGGED, tag);
  wrong = differ(tag, record.tag, 8);
  if (!wrong) {
    derive(key, "tpm-v storage encrypt", stream);
    for (uint32_t i = 0; i < 8; i++) plain[i] = record.sealed[i] ^ stream[i];
    wipe(stream, sizeof stream);
  }
  wipe(key, sizeof key);
  return wrong ? kAuthFail : kOk;
}

// ---- commands

// Only reads the flash
void storage_start(void) {
  record_t r[2];
  uint32_t maker, device, good[2];
  storage_lock();
  storage = (storage_info_t){0};
  if (!flash_present() || !flash_run(kFlashId, 0, 0, &maker) || !flash_run(kFlashId, 1, 0, &device)) return;
  storage.chip = maker << 16 | device;
  if (storage.chip != CHIP) return;
  for (uint32_t i = 0; i < 2; i++) {
    if (!read_record(i, &r[i])) return;
    good[i] = (uint32_t)valid(&r[i]);
  }
  if (!good[0] && !good[1]) {
    storage.state = blank() ? kStorageEmpty : kStorageDamaged;
    return;
  }
  current = good[0] && good[1] ? r[1].sequence > r[0].sequence : good[1];
  record = r[current];
  storage.sequence = record.sequence;
  storage.copies = differ((uint32_t *)&r[0], (uint32_t *)&r[1], sizeof record / 4) ? 1 : 2;
  storage.state = kStorageLocked;
}

static uint32_t absent(void) {
  return storage.state == kStorageNone ? kUnavailable : kUninitialized;
}

uint32_t storage_setup(const uint8_t passphrase[64]) {
  record_t r;
  uint32_t fresh[8];
  if (storage.state == kStorageNone) return kUnavailable;
  if (storage.state == kStorageDamaged) return kUninitialized;
  if (storage.state != kStorageEmpty) return kDefined;
  random_words(fresh);
  seal(passphrase, fresh, 1, &r);
  int ok = store(&r);
  if (ok) {
    for (uint32_t i = 0; i < 8; i++) secret[i] = fresh[i];
    storage.state = kStorageUnlocked;
  } else {
    storage.state = kStorageDamaged;
  }
  wipe(fresh, sizeof fresh);
  return ok ? kOk : kUnavailable;
}

uint32_t storage_unlock(const uint8_t passphrase[64]) {
  if (storage.state != kStorageLocked && storage.state != kStorageUnlocked) return absent();
  storage_lock();
  uint32_t result = open(passphrase, secret);
  if (result) return result;
  storage.state = kStorageUnlocked;
  // An interrupted change left the other block bad, or with the old passphrase
  if (storage.copies < 2 && write_record(!current, &record)) storage.copies = 2;
  return kOk;
}

uint32_t storage_change(const uint8_t old[64], const uint8_t new[64]) {
  record_t r;
  uint32_t plain[8];
  if (storage.state != kStorageLocked && storage.state != kStorageUnlocked) return absent();
  uint32_t result = open(old, plain);
  if (result) return result;
  seal(new, plain, storage.sequence + 1, &r);
  wipe(plain, sizeof plain);
  return store(&r) ? kOk : kUnavailable;
}

// Destroys the secret. Needs no passphrase: it may be forgotten.
uint32_t storage_erase(void) {
  if (storage.state == kStorageNone) return kUnavailable;
  storage_lock();
  int ok = change(kFlashErase, 0, 0);
  ok &= change(kFlashErase, BLOCK_WORDS, 0);
  uint32_t status = storage.status;
  storage_start();
  storage.status = status;
  return ok && storage.state == kStorageEmpty ? kOk : kUnavailable;
}

void storage_lock(void) {
  keys_forget();
  wipe(secret, sizeof secret);
  if (storage.state == kStorageUnlocked) storage.state = kStorageLocked;
}

uint32_t storage_derive(const char *label, uint32_t out[8]) {
  if (storage.state == kStorageLocked) return kLocked;
  if (storage.state != kStorageUnlocked) return absent();
  derive(secret, label, out);
  return kOk;
}

// HMAC-SHA-256 with a key that only this card has
uint32_t storage_mac(const uint8_t *data, uint32_t length, uint32_t digest[8]) {
  if (storage.state == kStorageLocked) return kLocked;
  if (storage.state != kStorageUnlocked) return absent();
  mac_with(secret, "tpm-v host mac", data, length, digest);
  return kOk;
}
