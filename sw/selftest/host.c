// Commands from the host, in TPM 2.0 format, through the mailbox.
//
// Only Startup, SelfTest, GetRandom, Hash (SHA-256) and signing keys (keys.c) exist
// so far, and this project's own commands for the key storage (docs/storage.md).
#include "host.h"
#include "keys.h"
#include "storage.h"

#ifdef FAKE_CARD  // a test on the computer (sim/fake_card.c)
extern uint32_t mailbox[1024];
#define MAILBOX (uintptr_t)mailbox
#else
#define MAILBOX 0x42000000u
#endif
#define STATUS (*(volatile uint32_t *)(MAILBOX + 0x00))
#define CONTROL (*(volatile uint32_t *)(MAILBOX + 0x04))
#define BUFFER ((volatile uint32_t *)(MAILBOX + 0x80))
#define BUFFER_SIZE 3968u
#define MAX_DATA 1024u  // largest input of one Hash command

enum {
  kNoSessions = 0x8001, kSessions = 0x8002,
  kStartup = 0x144, kSelfTest = 0x143, kGetRandom = 0x17b, kHash = 0x17d,
  kSuccess = 0, kBadTag = 0x01e, kInitialize = 0x100, kCommandSize = 0x142, kAuthContext = 0x145,
  kCommandCode = 0x143, kInsufficient = 0x09a, kSize = 0x095, kValue = 0x084, kHashAlg = 0x083,
  kSha256 = 0x000b, kTicketHashcheck = 0x8024,
  // Not in the TPM standard, which leaves these numbers to the vendor
  kStorageStatus = 0x20000001, kStorageSetup, kStorageUnlock, kStorageChange, kStorageLock,
  kStorageErase, kStorageMac,
};
#define ERASE_WORD 0x45524153u  // "ERAS": an erase must be meant
#define PARAMETER(n) (0x40u | (n) << 8)
#define RH_NULL 0x40000007u

// The command is copied in and the answer copied out; both live here
static union {
  uint32_t word[BUFFER_SIZE / 4];
  uint8_t byte[BUFFER_SIZE];
} buf;
static uint32_t started;

static uint32_t get(uint32_t at, uint32_t n) {
  uint32_t v = 0;
  while (n--) v = v << 8 | buf.byte[at++];
  return v;
}

static uint32_t put(uint32_t at, uint32_t n, uint32_t v) {
  for (uint32_t i = 0; i < n; i++) buf.byte[at + i] = (uint8_t)(v >> 8 * (n - 1 - i));
  return at + n;
}

// Take a passphrase (2 bytes length, then the text) as parameter `n`
static uint32_t passphrase(uint32_t *at, uint32_t size, uint32_t n, uint8_t out[64]) {
  if (size < *at + 2) return kInsufficient | PARAMETER(n);
  uint32_t length = get(*at, 2);
  if (length < PASSPHRASE_MIN || length > PASSPHRASE_MAX) return kSize | PARAMETER(n);
  if (size < *at + 2 + length) return kInsufficient | PARAMETER(n);
  for (uint32_t i = 0; i < 64; i++) out[i] = i < length ? buf.byte[*at + 2 + i] : 0;
  *at += 2 + length;
  return kSuccess;
}

static uint32_t storage_command(uint32_t code, uint32_t size, uint32_t *end) {
  uint8_t first[64], second[64];
  uint32_t at = 10, result = kSuccess;
  switch (code) {
    case kStorageSetup:
    case kStorageUnlock:
    case kStorageChange:
      result = passphrase(&at, size, 1, first);
      if (!result && code == kStorageChange) result = passphrase(&at, size, 2, second);
      if (!result && size > at) result = kSize;
      if (!result) {
        result = code == kStorageSetup    ? storage_setup(first)
                 : code == kStorageUnlock ? storage_unlock(first)
                                          : storage_change(first, second);
      }
      wipe(first, sizeof first);
      wipe(second, sizeof second);
      return result;
    case kStorageErase:
      if (size < 14) return kInsufficient | PARAMETER(1);
      if (size > 14) return kSize;
      if (get(10, 4) != ERASE_WORD) return kValue | PARAMETER(1);
      return storage_erase();
    case kStorageMac: {
      if (size < 12) return kInsufficient | PARAMETER(1);
      uint32_t length = get(10, 2), digest[8];
      if (length > MAX_DATA) return kSize | PARAMETER(1);
      if (size < 12 + length) return kInsufficient | PARAMETER(1);
      if (size > 12 + length) return kSize;
      result = storage_mac(&buf.byte[12], length, digest);
      if (result) return result;
      at = put(10, 2, 32);
      for (uint32_t i = 0; i < 8; i++) at = put(at, 4, digest[i]);
      *end = at;
      return kSuccess;
    }
    default:  // kStorageLock, kStorageStatus
      if (size > 10) return kSize;
      if (code == kStorageLock) {
        storage_lock();
        return kSuccess;
      }
      at = put(at, 1, storage.state);
      at = put(at, 1, storage.copies);
      at = put(at, 4, storage.sequence);
      at = put(at, 4, storage.chip);
      *end = put(at, 2, storage.status);
      return kSuccess;
  }
}

// Run the command of `size` bytes. Returns the result code and the end of the
// answer, whose parameters start at byte 10.
static uint32_t run(uint32_t size, int sessions, uint32_t *end) {
  uint32_t code = get(6, 4);
  if (!started && code != kStartup) return kInitialize;
  if (code == kCreatePrimary || code == kSign || code == kReadPublic || code == kFlushContext) {
    return keys_command(code, sessions, buf.byte, size, end);
  }
  if (sessions) return kAuthContext;  // nothing below asks for authorization
  switch (code) {
    case kStartup:
      if (started) return kInitialize;
      if (size < 12) return kInsufficient | PARAMETER(1);
      if (size > 12) return kSize;
      if (get(10, 2) != 0) return kValue | PARAMETER(1);  // no saved state to resume
      started = 1;
      return kSuccess;
    case kSelfTest:  // ran at power-on; a failure never gets here
      if (size < 11) return kInsufficient | PARAMETER(1);
      if (size > 11) return kSize;
      if (buf.byte[10] > 1) return kValue | PARAMETER(1);
      return kSuccess;
    case kGetRandom: {
      if (size < 12) return kInsufficient | PARAMETER(1);
      if (size > 12) return kSize;
      uint32_t length = get(10, 2);
      if (length > 32) length = 32;  // at most one digest, as the TPM standard says
      uint32_t r[8];
      random_words(r);
      put(10, 2, length);
      for (uint32_t i = 0; i < length; i++) buf.byte[12 + i] = (uint8_t)(r[i / 4] >> 8 * (i % 4));
      for (uint32_t i = 0; i < 8; i++) ((volatile uint32_t *)r)[i] = 0;
      *end = 12 + length;
      return kSuccess;
    }
    case kHash: {
      if (size < 12) return kInsufficient | PARAMETER(1);
      uint32_t length = get(10, 2);
      if (length > MAX_DATA) return kSize | PARAMETER(1);
      if (size < 12 + length) return kInsufficient | PARAMETER(1);
      if (size < 14 + length) return kInsufficient | PARAMETER(2);
      if (size < 18 + length) return kInsufficient | PARAMETER(3);
      if (size > 18 + length) return kSize;
      if (get(12 + length, 2) != kSha256) return kHashAlg | PARAMETER(2);
      // Other hierarchies would need a ticket signed with a secret of the device
      if (get(14 + length, 4) != RH_NULL) return kValue | PARAMETER(3);
      uint32_t digest[8];
      sha256(&buf.byte[12], length, digest);
      uint32_t at = put(10, 2, 32);
      for (uint32_t i = 0; i < 8; i++) at = put(at, 4, digest[i]);
      at = put(at, 2, kTicketHashcheck);
      at = put(at, 4, RH_NULL);
      *end = put(at, 2, 0);
      return kSuccess;
    }
    default:
      if (code >= kStorageStatus && code <= kStorageMac) return storage_command(code, size, end);
      return kCommandCode;
  }
}

void host_poll(void) {
  // Bit 2 is low while the host is in reset. Bit 1 keeps that until the next
  // command starts, and is also the host's own cancel. Lock again on either: after
  // a restart someone else may be at the computer.
  if ((STATUS & 6) != 4) storage_lock();
  if (!(STATUS & 1)) return;
  for (uint32_t i = 0; i < 3; i++) buf.word[i] = BUFFER[i];
  uint32_t tag = get(0, 2), size = get(2, 4), end = 10, used = 3, result;
  if (size < 10 || size > BUFFER_SIZE) {
    result = kCommandSize;
  } else if (tag != kNoSessions && tag != kSessions) {
    result = kBadTag;
  } else {
    used = (size + 3) / 4;
    for (uint32_t i = 3; i < used; i++) buf.word[i] = BUFFER[i];
    result = run(size, tag == kSessions, &end);
  }
  put(0, 2, result == kBadTag ? 0x00c4 : result ? kNoSessions : tag);
  put(2, 4, end);
  put(6, 4, result);
  // What is left of the command, perhaps a passphrase, goes from both buffers
  uint32_t answer = (end + 3) / 4;
  for (uint32_t i = 0; i < answer || i < used; i++) BUFFER[i] = i < answer ? buf.word[i] : 0;
  wipe(buf.word, 4 * (used > answer ? used : answer));
  CONTROL = 1;
}

void host_fatal(void) { CONTROL = 2; }
