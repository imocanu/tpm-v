#include "sequence.h"
#include "keys.h"
#include "session.h"

typedef struct {
  uint32_t used;
  uint8_t password[32];
  uint32_t state[8];  // after `blocks` blocks of 64 bytes
  uint64_t blocks;
  uint8_t rest[64];   // bytes that do not fill a block yet
  uint32_t rest_size;
  uint32_t first, first_size;  // up to 4 bytes from the start of the data
} sequence_t;
static sequence_t sequence[SLOTS];

int sequence_used(uint32_t i) { return i < SLOTS && sequence[i].used; }
void sequence_forget(uint32_t i) { wipe(&sequence[i], sizeof sequence[i]); }

uint32_t sequence_start(cursor_t *c, uint32_t free, uint32_t *end) {
  uint8_t password[32];
  if (!get_sized(c, password, 32, 0)) return kSize | PARAMETER(1);
  if (c->missing) return kInsufficient | PARAMETER(1);
  uint32_t algorithm = get(c, 2);
  if (c->missing) return kInsufficient | PARAMETER(2);
  if (algorithm != kAlgSha256) return kHash | PARAMETER(2);
  if (c->at != c->end) return kSize;
  if (free >= SLOTS) return kObjectMemory;
  sequence_t *s = &sequence[free];
  s->used = 1;
  for (uint32_t i = 0; i < 32; i++) s->password[i] = password[i];
  wipe(password, sizeof password);
  c->at = 10;
  put(c, 4, FIRST_HANDLE + free);
  *end = c->at;
  return kOk;
}

static void add(sequence_t *s, const uint8_t *data, uint32_t length) {
  for (uint32_t i = 0; i < length && s->first_size < 4; i++, s->first_size++) {
    s->first = s->first << 8 | data[i];
  }
  if (s->rest_size) {
    while (length && s->rest_size < 64) {
      s->rest[s->rest_size++] = *data++;
      length--;
    }
    if (s->rest_size < 64) return;
    sha256_part(s->state, s->blocks++, s->rest, 64, 0);
    s->rest_size = 0;
  }
  uint32_t whole = length / 64;
  if (whole) sha256_part(s->state, s->blocks, data, 64 * whole, 0);
  s->blocks += whole;
  for (uint32_t i = 64 * whole; i < length; i++) s->rest[s->rest_size++] = data[i];
}

uint32_t sequence_more(uint32_t code, cursor_t *c, uint32_t i, uint32_t *end) {
  auth_t auth;
  uint8_t password[32], digest[32] = {0};
  sequence_t *s = &sequence[i];
  uint32_t result = auth_get(c, &auth);
  // A sequence has no Name
  if (!result) result = auth_check(&auth, c, code, 0, 0, s->password);
  wipe(auth.secret, sizeof auth.secret);
  if (result) return result;
  uint32_t length = get(c, 2);
  if (c->missing) return kInsufficient | PARAMETER(1);
  if (length > MAX_DATA) return kSize | PARAMETER(1);
  if (length > c->end - c->at) return kInsufficient | PARAMETER(1);
  const uint8_t *data = &c->b[c->at];
  c->at += length;
  uint32_t hierarchy = RH_NULL;
  if (code == kSequenceComplete) {
    hierarchy = get(c, 4);
    if (c->missing) return kInsufficient | PARAMETER(2);
    if (hierarchy != RH_NULL && hierarchy != RH_OWNER) return kValue | PARAMETER(2);
  }
  if (c->at != c->end) return kSize;
  // A ticket needs the secret. Find out before the sequence is used up.
  if (hierarchy == RH_OWNER && (result = hash_ticket(digest, digest))) return result;

  add(s, data, length);
  c->at = 14;
  if (code == kSequenceComplete) {
    sha256_part(s->state, s->blocks, s->rest, s->rest_size, 1);
    to_bytes(s->state, digest);
    (void)put_hashed(c, digest, hierarchy, s->first);
    for (uint32_t n = 0; n < 32; n++) password[n] = s->password[n];
    sequence_forget(i);
    auth_put(&auth, c, 10, code, password);
    wipe(password, sizeof password);
  } else {
    auth_put(&auth, c, 10, code, s->password);
  }
  *end = c->at;
  return kOk;
}
