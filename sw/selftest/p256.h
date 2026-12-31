#pragma once
#include <stdint.h>

// ECDSA on the NIST curve P-256, by OpenTitan's program for OTBN. Numbers in bytes
// have the most significant byte first.

// The private key is the sum of the two shares, so neither tells it alone
typedef struct { uint32_t share[2][10]; } p256_key_t;

void p256_load(void);  // once, before anything else
void p256_test(void);  // known answer
// Private key = `seed`, a 320-bit number with the least significant word first,
// modulo the order of the curve. The 64 extra bits keep that close to uniform.
void p256_make(const uint32_t seed[10], p256_key_t *key, uint8_t x[32], uint8_t y[32]);
void p256_sign(const p256_key_t *key, const uint8_t digest[32], uint8_t r[32], uint8_t s[32]);
