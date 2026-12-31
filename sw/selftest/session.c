// HMAC sessions with SHA-256, without salt or a bound object, and the authorization
// areas of commands and answers.
#include "session.h"

static struct {
  uint32_t used;
  uint32_t nonce_size;
  uint8_t nonce[32];  // the card's last one
} session[SESSIONS];

int session_used(uint32_t i) { return i < SESSIONS && session[i].used; }
void session_forget(uint32_t i) { wipe(&session[i], sizeof session[i]); }

static void new_nonce(uint32_t i) {
  uint32_t r[8];
  random_words(r);
  to_bytes(r, session[i].nonce);
}

uint32_t session_start(cursor_t *c, uint32_t *end) {
  uint8_t nonce[32], none;
  uint32_t i = 0, length;
  uint32_t key = get(c, 4), bind = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (key != RH_NULL) return kHandle | HANDLE1;
  if (bind != RH_NULL) return kHandle | 2 * HANDLE1;
  if (!get_sized(c, nonce, 32, &length)) return kSize | PARAMETER(1);
  if (c->missing) return kInsufficient | PARAMETER(1);
  if (length < 16) return kSize | PARAMETER(1);
  if (!get_sized(c, &none, 0, 0)) return kValue | PARAMETER(2);  // a salt needs a key
  if (c->missing) return kInsufficient | PARAMETER(2);
  if (get(c, 1) != 0) return kValue | PARAMETER(3);  // HMAC, not policy
  if (c->missing) return kInsufficient | PARAMETER(3);
  uint32_t algorithm = get(c, 2);
  if (c->missing) return kInsufficient | PARAMETER(4);
  if (algorithm != kAlgNull) return kSymmetric | PARAMETER(4);  // encrypts no parameters
  algorithm = get(c, 2);
  if (c->missing) return kInsufficient | PARAMETER(5);
  if (algorithm != kAlgSha256) return kHash | PARAMETER(5);
  if (c->at != c->end) return kSize;

  while (i < SESSIONS && session[i].used) i++;
  if (i == SESSIONS) return kSessionMemory;
  session[i].used = 1;
  session[i].nonce_size = length;
  new_nonce(i);
  c->at = 10;
  put(c, 4, FIRST_SESSION + i);
  put(c, 2, length);
  put_bytes(c, session[i].nonce, length);
  *end = c->at;
  return kOk;
}

uint32_t auth_get(cursor_t *c, auth_t *a) {
  uint32_t length = get(c, 4), size;
  if (c->missing || length > c->end - c->at) return kAuthSize;
  cursor_t in = {c->b, c->at, c->at + length, 0};
  c->at += length;
  uint32_t handle = get(&in, 4);
  if (in.missing) return kAuthSize;
  a->session = SESSIONS;
  if (handle != RS_PASSWORD) {
    if (handle >> 24 != FIRST_SESSION >> 24) return kHandle | SESSION1;
    a->session = handle - FIRST_SESSION;
    if (!session_used(a->session)) return kSessionNotLoaded;
  }
  if (!get_sized(&in, a->nonce, a->session == SESSIONS ? 0 : 32, &a->nonce_size)) return kNonce | SESSION1;
  a->attributes = get(&in, 1);
  if (a->attributes & ~1u) return kAttributes | SESSION1;  // only continueSession
  if (!get_sized(&in, a->secret, 32, &size)) return kSize | SESSION1;
  if (in.missing || in.at != in.end) return kAuthSize;  // a second session, too
  return a->session != SESSIONS && size != 32 ? kBadAuth | SESSION1 : kOk;
}

// HMAC over the hash of the parameters, both nonces and the attributes. The session
// itself has no key: it has no salt.
static void session_hmac(const auth_t *a, const uint8_t parameters[32], int answer,
                         const uint8_t password[32], uint8_t out[32]) {
  uint8_t text[32 + 32 + 32 + 1], key[64] = {0};
  cursor_t t = {text, 0, sizeof text, 0};
  put_bytes(&t, parameters, 32);
  if (answer) put_bytes(&t, session[a->session].nonce, session[a->session].nonce_size);
  put_bytes(&t, a->nonce, a->nonce_size);
  if (!answer) put_bytes(&t, session[a->session].nonce, session[a->session].nonce_size);
  put(&t, 1, a->attributes);
  for (uint32_t i = 0; i < 32; i++) key[i] = password[i];
  hmac(key, text, t.at, out);
  wipe(key, sizeof key);
}

uint32_t auth_check(const auth_t *a, cursor_t *c, uint32_t code, const uint8_t *name, uint32_t name_size,
                    const uint8_t password[32]) {
  uint8_t digest[32];
  if (a->session == SESSIONS) return same(a->secret, password) ? kOk : kBadAuth | SESSION1;
  // An area with an HMAC is longer than the longest Name, so there is room
  cursor_t p = {c->b, c->at - name_size - 4, c->at, 0};
  uint32_t from = p.at;
  put(&p, 4, code);
  put_bytes(&p, name, name_size);
  hash(&c->b[from], c->end - from, digest);
  session_hmac(a, digest, 0, password, digest);
  return same(a->secret, digest) ? kOk : kBadAuth | SESSION1;
}

void auth_put(const auth_t *a, cursor_t *c, uint32_t at, uint32_t code, const uint8_t password[32]) {
  uint8_t digest[32], kept[4];
  cursor_t head = {c->b, at - 4, at + 4, 0};
  uint32_t length = c->at - at - 4;
  if (a->session == SESSIONS) {
    head.at = at;
    put(&head, 4, length);
    put(c, 2, 0);  // no nonce
    put(c, 1, 1);  // continueSession
    put(c, 2, 0);
    return;
  }
  for (uint32_t i = 0; i < 4; i++) kept[i] = c->b[at - 4 + i];
  put(&head, 4, kOk);
  put(&head, 4, code);
  hash(&c->b[at - 4], length + 8, digest);
  head.at = at - 4;
  put_bytes(&head, kept, 4);
  put(&head, 4, length);
  new_nonce(a->session);  // a command that was recorded cannot be sent again
  session_hmac(a, digest, 1, password, digest);
  put(c, 2, session[a->session].nonce_size);
  put_bytes(c, session[a->session].nonce, session[a->session].nonce_size);
  put(c, 1, a->attributes);
  put(c, 2, 32);
  put_bytes(c, digest, 32);
  if (!(a->attributes & 1)) session_forget(a->session);
}
