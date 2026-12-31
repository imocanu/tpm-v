#pragma once
#include "fields.h"

// TPM 2.0 signing keys made from the stored secret. See docs/keys.md.

enum {
  kCreatePrimary = 0x131, kSign = 0x15d, kContextLoad = 0x161, kContextSave = 0x162,
  kFlushContext = 0x165, kReadPublic = 0x173,
};
#define SLOTS 3u  // the least a TPM may have
#define FIRST_HANDLE 0x80000000u
#define TEMPLATE_MAX 92u  // both unique fields full
// Saved key: sequence, handle, hierarchy, length; sealed password, template, HMAC
#define CONTEXT_MAX (8 + 4 + 4 + 2 + 32 + TEMPLATE_MAX + 32)

// Runs the command of `size` bytes in `b` and writes the answer over it, header
// excepted. `sessions` tells whether an authorization area is there.
uint32_t keys_command(uint32_t code, int sessions, uint8_t *b, uint32_t size, uint32_t *end);
int keys_used(uint32_t i);  // by a key or a hash sequence
// Proves later that the card itself made this digest. The storage must be unlocked.
uint32_t hash_ticket(const uint8_t digest[32], uint8_t out[32]);
// Write a digest and its ticket. `first` are the first 4 bytes of the data, or less.
uint32_t put_hashed(cursor_t *c, const uint8_t digest[32], uint32_t hierarchy, uint32_t first);
