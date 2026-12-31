#pragma once
#include <stdint.h>

// TPM 2.0 signing keys made from the stored secret. See docs/keys.md.

enum { kCreatePrimary = 0x131, kSign = 0x15d, kFlushContext = 0x165, kReadPublic = 0x173 };

// Runs the command of `size` bytes in `b` and writes the answer over it, header
// excepted. `sessions` tells whether an authorization area is there.
uint32_t keys_command(uint32_t code, int sessions, uint8_t *b, uint32_t size, uint32_t *end);
