#pragma once
#include "fields.h"

// Authorization: a password in the clear, or an HMAC session, which only proves that the
// host knows the password. See docs/commands.md.

enum { kStartAuthSession = 0x176 };
#define SESSIONS 3u  // the least a TPM may have
#define FIRST_SESSION 0x02000000u

typedef struct {
  uint32_t session;  // SESSIONS for a password
  uint32_t attributes, nonce_size;
  uint8_t nonce[32];   // the host's
  uint8_t secret[32];  // password or HMAC
} auth_t;

uint32_t session_start(cursor_t *c, uint32_t *end);
int session_used(uint32_t i);
void session_forget(uint32_t i);

// Read the authorization area. The parameters of the command follow it.
uint32_t auth_get(cursor_t *c, auth_t *a);
// Is it right for this command, on the object with this Name and password? Writes over
// the bytes in front of the parameters.
uint32_t auth_check(const auth_t *a, cursor_t *c, uint32_t code, const uint8_t *name, uint32_t name_size,
                    const uint8_t password[32]);
// Close an answer. Its parameters start after the length field at `at`.
void auth_put(const auth_t *a, cursor_t *c, uint32_t at, uint32_t code, const uint8_t password[32]);
