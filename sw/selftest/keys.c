// TPM 2.0 primary keys for signing: ECDSA on P-256 with SHA-256, in the owner
// hierarchy. A key is computed from the stored secret and its template, as the TPM
// standard wants for primary keys: the same template gives the same key again, and
// nothing about it is stored. Private keys never leave this file and p256.c.
#include "keys.h"
#include "p256.h"
#include "sequence.h"
#include "session.h"

// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign. Nothing else is
// offered; noDA must be set because nothing here counts wrong passwords.
#define ATTRIBUTES 0x00040472u

static struct {
  uint32_t used;
  uint32_t scheme;  // ECDSA, or null: the caller of Sign names it
  uint8_t password[32];
  p256_key_t key;
  uint8_t x[32], y[32];
  uint8_t name[34];
  uint8_t template[TEMPLATE_MAX];  // what the key was made from
  uint32_t template_size;
} slot[SLOTS];

// Protect saved contexts. Random, and new after every lock.
static struct {
  uint32_t used;
  uint32_t seal[16], tag[16];  // HMAC keys, padded with zeros
  uint32_t sequence[2];        // counts the contexts; high word first
} context;

// ---- structures

// TPMT_PUBLIC
static void put_public(cursor_t *c, uint32_t i) {
  put(c, 2, kAlgEcc);
  put(c, 2, kAlgSha256);
  put(c, 4, ATTRIBUTES);
  put(c, 2, 0);  // no policy
  put(c, 2, kAlgNull);
  put(c, 2, slot[i].scheme);
  if (slot[i].scheme != kAlgNull) put(c, 2, kAlgSha256);
  put(c, 2, kCurveP256);
  put(c, 2, kAlgNull);
  put(c, 2, 32);
  put_bytes(c, slot[i].x, 32);
  put(c, 2, 32);
  put_bytes(c, slot[i].y, 32);
}

// With its length in front. Also gives the key's Name, a hash of it.
static void put_sized_public(cursor_t *c, uint32_t i) {
  uint32_t at = c->at;
  c->at += 2;
  put_public(c, i);
  uint32_t length = c->at - at - 2;
  c->b[at] = 0;
  c->b[at + 1] = (uint8_t)length;
  slot[i].name[0] = 0;
  slot[i].name[1] = kAlgSha256;
  hash(&c->b[at + 2], length, slot[i].name + 2);
}

static uint32_t get_template(cursor_t *c, uint32_t *scheme) {
  uint8_t unique[32];
  if (get(c, 2) != kAlgEcc) return kType;
  if (get(c, 2) != kAlgSha256) return kHash;
  if (get(c, 4) != ATTRIBUTES) return kAttributes;
  if (get(c, 2) != 0) return kSize;
  if (get(c, 2) != kAlgNull) return kSymmetric;
  *scheme = get(c, 2);
  if (*scheme != kAlgNull && (*scheme != kAlgEcdsa || get(c, 2) != kAlgSha256)) return kScheme;
  if (get(c, 2) != kCurveP256) return kCurve;
  if (get(c, 2) != kAlgNull) return kKdf;
  if (!get_sized(c, unique, 32, 0) || !get_sized(c, unique, 32, 0)) return kSize;
  return c->missing || c->at != c->end ? kSize : kOk;
}

// ---- commands

static int find(uint32_t handle, uint32_t *i) {
  *i = handle - FIRST_HANDLE;
  return *i < SLOTS && slot[*i].used;
}

int keys_used(uint32_t i) { return i < SLOTS && (slot[i].used || sequence_used(i)); }
static uint32_t first_free(void) {
  uint32_t i = 0;
  while (i < SLOTS && keys_used(i)) i++;
  return i;
}
static void forget(uint32_t i) { wipe(&slot[i], sizeof slot[i]); }

void keys_forget(void) {
  for (uint32_t i = 0; i < SLOTS; i++) {
    if (slot[i].used) forget(i);
    if (sequence_used(i)) sequence_forget(i);
  }
  for (uint32_t i = 0; i < SESSIONS; i++) if (session_used(i)) session_forget(i);
  if (context.used) wipe(&context, sizeof context);
}

// SP 800-108 in counter mode with HMAC-SHA-256: 320 bits for the private key
static uint32_t derive_seed(const uint8_t *template, uint32_t length, uint32_t seed[10]) {
  uint8_t text[128], out[64];
  uint32_t key[16] = {0}, digest[8];
  uint32_t result = storage_derive("tpm-v owner seed", key);
  if (result) return result;
  cursor_t c = {text, 0, sizeof text, 0};
  put(&c, 4, 0);  // counter
  put_bytes(&c, (const uint8_t *)"ECC", 4);  // with the zero that ends the label
  put_bytes(&c, template, length);
  put(&c, 4, 320);
  for (uint32_t i = 0; i < 2; i++) {
    text[3] = (uint8_t)(i + 1);
    hmac_sha256((const uint8_t *)key, text, c.at, digest);
    to_bytes(digest, out + 32 * i);
  }
  // The first 40 bytes as one number, most significant first
  for (uint32_t i = 0; i < 10; i++) {
    const uint8_t *p = out + 4 * (9 - i);
    seed[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
  }
  wipe(key, sizeof key);
  wipe(digest, sizeof digest);
  wipe(out, sizeof out);
  return kOk;
}

// Lets the card recognise what it made itself: creation data and digests
static uint32_t ticket(uint32_t tag, const uint8_t *a, uint32_t size, const uint8_t b[32], uint8_t out[32]) {
  uint8_t text[2 + 34 + 32];
  uint32_t key[16] = {0};
  uint32_t result = storage_derive("tpm-v owner proof", key);
  if (result) return result;
  cursor_t c = {text, 0, sizeof text, 0};
  put(&c, 2, tag);
  put_bytes(&c, a, size);
  put_bytes(&c, b, 32);
  hmac(key, text, c.at, out);
  wipe(key, sizeof key);
  return kOk;
}

uint32_t hash_ticket(const uint8_t digest[32], uint8_t out[32]) {
  return ticket(kTicketHashcheck, 0, 0, digest, out);
}

uint32_t put_hashed(cursor_t *c, const uint8_t digest[32], uint32_t hierarchy, uint32_t first) {
  uint8_t proof[32];
  // The card's own structures start like this. No ticket, so that nobody can have a
  // forged one signed.
  if (first == 0xff544347) hierarchy = RH_NULL;
  if (hierarchy == RH_OWNER) {
    uint32_t result = hash_ticket(digest, proof);
    if (result) return result;
  }
  put(c, 2, 32);
  put_bytes(c, digest, 32);
  put(c, 2, kTicketHashcheck);
  put(c, 4, hierarchy);
  put(c, 2, hierarchy == RH_OWNER ? 32 : 0);
  if (hierarchy == RH_OWNER) put_bytes(c, proof, 32);
  return kOk;
}

// Compute the key of a valid template into a free slot
static uint32_t make(const uint8_t *template, uint32_t length, uint32_t scheme, const uint8_t password[32],
                     uint32_t *made) {
  uint32_t seed[10], i = first_free();
  if (i == SLOTS) return kObjectMemory;
  uint32_t result = derive_seed(template, length, seed);
  if (result) return result;
  p256_make(seed, &slot[i].key, slot[i].x, slot[i].y);
  wipe(seed, sizeof seed);
  slot[i].scheme = scheme;
  for (uint32_t n = 0; n < 32; n++) slot[i].password[n] = password[n];
  for (uint32_t n = 0; n < length; n++) slot[i].template[n] = template[n];
  slot[i].template_size = length;
  slot[i].used = 1;
  *made = i;
  return kOk;
}

static uint32_t create_primary(cursor_t *c, uint32_t *end) {
  uint8_t password[32], zero[32] = {0}, outside[64], digest[32], template[TEMPLATE_MAX];
  uint32_t scheme, outside_length, i;
  static const uint8_t owner[4] = {RH_OWNER >> 24, 0, 0, RH_OWNER & 0xff};
  auth_t auth;
  uint32_t hierarchy = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (hierarchy != RH_OWNER) return kHierarchy | HANDLE1;
  uint32_t result = auth_get(c, &auth);
  // The owner has no password yet
  if (!result) result = auth_check(&auth, c, kCreatePrimary, owner, sizeof owner, zero);
  if (result) return result;

  // 1: password of the new key; a signing key takes no other secret data
  uint32_t length = get(c, 2);
  if (length > c->end - c->at) return kInsufficient | PARAMETER(1);
  cursor_t sensitive = {c->b, c->at, c->at + length, 0};
  c->at += length;
  if (!get_sized(&sensitive, password, 32, 0) || get(&sensitive, 2) != 0 || sensitive.missing ||
      sensitive.at != sensitive.end) return kSize | PARAMETER(1);
  // 2: template
  length = get(c, 2);
  if (c->missing || length > c->end - c->at) return kInsufficient | PARAMETER(2);
  if (length > TEMPLATE_MAX) return kSize | PARAMETER(2);
  for (uint32_t n = 0; n < length; n++) template[n] = c->b[c->at + n];
  cursor_t public = {c->b, c->at, c->at + length, 0};
  c->at += length;
  result = get_template(&public, &scheme);
  if (result) return result | PARAMETER(2);
  // 3: any data of the caller, for the creation data
  if (!get_sized(c, outside, sizeof outside, &outside_length)) return kSize | PARAMETER(3);
  if (c->missing) return kInsufficient | PARAMETER(3);
  // 4: PCRs, which do not exist here
  if (get(c, 4) != 0) return kValue | PARAMETER(4);
  if (c->missing) return kInsufficient | PARAMETER(4);
  if (c->at != c->end) return kSize;

  result = make(template, length, scheme, password, &i);
  wipe(password, sizeof password);
  if (result) return result;

  c->at = 10;
  put(c, 4, FIRST_HANDLE + i);
  uint32_t start = c->at;
  c->at += 4;
  put_sized_public(c, i);
  uint32_t creation = c->at;
  c->at += 2;
  put(c, 4, 0);  // no PCRs
  put(c, 2, 32);
  hash(zero, 0, digest);
  put_bytes(c, digest, 32);
  put(c, 1, 1);  // locality 0
  put(c, 2, kAlgNull);
  for (uint32_t n = 0; n < 2; n++) {  // Name and qualified Name of the parent
    put(c, 2, 4);
    put(c, 4, RH_OWNER);
  }
  put(c, 2, outside_length);
  put_bytes(c, outside, outside_length);
  length = c->at - creation - 2;
  c->b[creation] = 0;
  c->b[creation + 1] = (uint8_t)length;
  hash(&c->b[creation + 2], length, digest);
  put(c, 2, 32);
  put_bytes(c, digest, 32);
  put(c, 2, kTicketCreation);
  put(c, 4, RH_OWNER);
  put(c, 2, 32);
  // Cannot fail: the storage is unlocked, or we were not here
  (void)ticket(kTicketCreation, slot[i].name, 34, digest, digest);
  put_bytes(c, digest, 32);
  put(c, 2, 34);
  put_bytes(c, slot[i].name, 34);
  auth_put(&auth, c, start, kCreatePrimary, zero);
  *end = c->at;
  return kOk;
}

static uint32_t sign(cursor_t *c, uint32_t *end) {
  uint8_t digest[32], proof[32], r[32], s[32];
  auth_t auth;
  uint32_t i, length;
  uint32_t handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (!find(handle, &i)) return sequence_used(i) ? kKey | HANDLE1 : kNotLoaded;
  uint32_t result = auth_get(c, &auth);
  if (!result) result = auth_check(&auth, c, kSign, slot[i].name, 34, slot[i].password);
  wipe(auth.secret, sizeof auth.secret);
  if (result) return result;
  if (!get_sized(c, digest, 32, &length)) return kSize | PARAMETER(1);
  if (c->missing) return kInsufficient | PARAMETER(1);
  if (length != 32) return kSize | PARAMETER(1);
  uint32_t scheme = get(c, 2);
  if (scheme == kAlgNull) {
    scheme = slot[i].scheme;
  } else if (get(c, 2) != kAlgSha256 && !c->missing) {
    return kScheme | PARAMETER(2);
  }
  if (c->missing) return kInsufficient | PARAMETER(2);
  if (scheme != kAlgEcdsa) return kScheme | PARAMETER(2);
  // 3: a ticket proves that the card itself made the digest. No key here asks for it, but
  // one that is there must be right.
  uint32_t tag = get(c, 2);
  uint32_t hierarchy = get(c, 4);
  if (!get_sized(c, r, 32, &length)) return kTicket | PARAMETER(3);
  if (c->missing) return kInsufficient | PARAMETER(3);
  if (tag != kTicketHashcheck) return kTag | PARAMETER(3);
  if (length != 0) {
    if (length != 32 || hierarchy != RH_OWNER) return kTicket | PARAMETER(3);
    result = hash_ticket(digest, proof);
    if (result) return result;
    if (!same(r, proof)) return kTicket | PARAMETER(3);
  }
  if (c->at != c->end) return kSize;

  p256_sign(&slot[i].key, slot[i].x, slot[i].y, digest, r, s);  // checks it, too

  c->at = 14;
  put(c, 2, kAlgEcdsa);
  put(c, 2, kAlgSha256);
  put(c, 2, 32);
  put_bytes(c, r, 32);
  put(c, 2, 32);
  put_bytes(c, s, 32);
  auth_put(&auth, c, 10, kSign, slot[i].password);
  *end = c->at;
  return kOk;
}

static uint32_t read_public(cursor_t *c, uint32_t *end) {
  uint8_t text[4 + 34], digest[32];
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (!find(handle, &i)) return sequence_used(i) ? kSequence : kNotLoaded;
  if (c->at != c->end) return kSize;
  c->at = 10;
  put_sized_public(c, i);
  put(c, 2, 34);
  put_bytes(c, slot[i].name, 34);
  // Qualified Name: that of the parent, here its handle, and the Name
  cursor_t q = {text, 0, sizeof text, 0};
  put(&q, 4, RH_OWNER);
  put_bytes(&q, slot[i].name, 34);
  put(c, 2, 34);
  put(c, 2, kAlgSha256);
  hash(text, sizeof text, digest);
  put_bytes(c, digest, 32);
  *end = c->at;
  return kOk;
}

static uint32_t flush(cursor_t *c) {
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | PARAMETER(1);
  if (c->at != c->end) return kSize;
  if (find(handle, &i)) {
    forget(i);
  } else if (sequence_used(i)) {
    sequence_forget(i);
  } else if (session_used(handle - FIRST_SESSION)) {
    session_forget(handle - FIRST_SESSION);
  } else {
    return kHandle | PARAMETER(1);
  }
  return kOk;
}

// The password is hidden with an HMAC of the context's number, which is used only once
static void seal(const uint8_t sequence[8], uint8_t password[32]) {
  uint8_t pad[32];
  hmac(context.seal, sequence, 8, pad);
  for (uint32_t i = 0; i < 32; i++) password[i] ^= pad[i];
  wipe(pad, sizeof pad);
}

// Programs save a key here so that the next one can load it. The private key does not
// leave the card for that, not even encrypted: what goes out is the template, from which
// the card computes the key again, and the encrypted password.
static uint32_t context_save(cursor_t *c, uint32_t *end) {
  uint8_t password[32], tag[32];
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (!find(handle, &i)) return sequence_used(i) ? kType | HANDLE1 : kNotLoaded;  // keys only
  if (c->at != c->end) return kSize;
  if (!context.used) {
    random_words(context.seal);
    random_words(context.tag);
    context.used = 1;
  }
  if (++context.sequence[1] == 0) context.sequence[0]++;
  c->at = 10;
  put(c, 4, context.sequence[0]);
  put(c, 4, context.sequence[1]);
  put(c, 4, FIRST_HANDLE);
  put(c, 4, RH_OWNER);
  put(c, 2, 32 + slot[i].template_size + 32);
  for (uint32_t n = 0; n < 32; n++) password[n] = slot[i].password[n];
  seal(&c->b[10], password);
  put_bytes(c, password, 32);
  put_bytes(c, slot[i].template, slot[i].template_size);
  hmac(context.tag, &c->b[10], c->at - 10, tag);
  put_bytes(c, tag, 32);
  *end = c->at;
  return kOk;
}

static uint32_t context_load(cursor_t *c, uint32_t *end) {
  uint8_t password[32], tag[32];
  uint32_t i, scheme;
  get(c, 4);
  get(c, 4);
  get(c, 4);
  get(c, 4);
  uint32_t length = get(c, 2);
  if (c->missing || length > c->end - c->at) return kInsufficient | PARAMETER(1);
  if (length < c->end - c->at) return kSize;
  if (length < 64 || length > 64 + TEMPLATE_MAX) return kSize | PARAMETER(1);
  // Also after a lock: the keys that made the context are gone
  if (!context.used) return kIntegrity | PARAMETER(1);
  hmac(context.tag, &c->b[10], c->end - 32 - 10, tag);
  if (!same(tag, &c->b[c->end - 32])) return kIntegrity | PARAMETER(1);

  for (uint32_t n = 0; n < 32; n++) password[n] = (uint8_t)get(c, 1);
  seal(&c->b[10], password);
  cursor_t template = {c->b, c->at, c->end - 32, 0};
  uint32_t result = get_template(&template, &scheme);
  if (!result) result = make(&c->b[c->at], length - 64, scheme, password, &i);
  wipe(password, sizeof password);
  if (result) return result;
  c->at = 10;
  put(c, 4, FIRST_HANDLE + i);
  *end = c->at;
  put_sized_public(c, i);  // only for the Name; not part of the answer
  wipe(&c->b[*end], c->at - *end);
  return kOk;
}

static uint32_t more(uint32_t code, cursor_t *c, uint32_t *end) {
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (find(handle, &i)) return kMode | HANDLE1;
  return sequence_used(i) ? sequence_more(code, c, i, end) : kNotLoaded;
}

uint32_t keys_command(uint32_t code, int sessions, uint8_t *b, uint32_t size, uint32_t *end) {
  cursor_t c = {b, 10, size, 0};
  int secured = code == kCreatePrimary || code == kSign || code == kSequenceUpdate || code == kSequenceComplete;
  if (secured && !sessions) return kAuthMissing;
  if (!secured && sessions) return kAuthContext;
  switch (code) {
    case kCreatePrimary: return create_primary(&c, end);
    case kSign: return sign(&c, end);
    case kContextSave: return context_save(&c, end);
    case kContextLoad: return context_load(&c, end);
    case kReadPublic: return read_public(&c, end);
    case kHashSequenceStart: return sequence_start(&c, first_free(), end);
    case kSequenceUpdate: case kSequenceComplete: return more(code, &c, end);
    default: return flush(&c);
  }
}
