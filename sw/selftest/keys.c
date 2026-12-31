// TPM 2.0 primary keys for signing: ECDSA on P-256 with SHA-256, in the owner
// hierarchy. A key is computed from the stored secret and its template, as the TPM
// standard wants for primary keys: the same template gives the same key again, and
// nothing about it is stored. Private keys never leave this file and p256.c.
#include "keys.h"
#include "p256.h"
#include "storage.h"

enum {
  kAttributes = 0x082, kHash = 0x083, kValue = 0x084, kHierarchy = 0x085, kType = 0x08a,
  kHandle = 0x08b, kKdf = 0x08c, kNonce = 0x08f, kScheme = 0x092, kSize = 0x095,
  kSymmetric = 0x096, kTag = 0x097, kInsufficient = 0x09a, kTicket = 0x0a0, kBadAuth = 0x0a2,
  kCurve = 0x0a6, kAuthMissing = 0x125, kAuthSize = 0x144, kAuthContext = 0x145,
  kObjectMemory = 0x902, kNotLoaded = 0x910,
};
#define PARAMETER(n) (0x40u | (n) << 8)
#define HANDLE1 0x100u
#define SESSION1 0x900u

enum {
  kAlgSha256 = 0x000b, kAlgNull = 0x0010, kAlgEcdsa = 0x0018, kAlgEcc = 0x0023, kCurveP256 = 0x0003,
  kTicketCreation = 0x8021, kTicketHashcheck = 0x8024,
};
#define RH_OWNER 0x40000001u
#define RS_PASSWORD 0x40000009u
// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign. Nothing else is
// offered; noDA must be set because nothing here counts wrong passwords.
#define ATTRIBUTES 0x00040472u

#define SLOTS 3u  // the least a TPM may have
#define FIRST_HANDLE 0x80000000u
static struct {
  uint32_t used;
  uint32_t scheme;  // ECDSA, or null: the caller of Sign names it
  uint8_t password[32];
  p256_key_t key;
  uint8_t x[32], y[32];
} slot[SLOTS];

// ---- reading and writing big-endian fields

typedef struct {
  uint8_t *b;
  uint32_t at, end;
  int missing;  // something was read beyond the end
} cursor_t;

static uint32_t get(cursor_t *c, uint32_t n) {
  uint32_t v = 0;
  if (c->end - c->at < n) {
    c->missing = 1;
    c->at = c->end;
    return 0;
  }
  while (n--) v = v << 8 | c->b[c->at++];
  return v;
}

static void put(cursor_t *c, uint32_t n, uint32_t v) {
  while (n--) c->b[c->at++] = (uint8_t)(v >> 8 * n);
}

static void put_bytes(cursor_t *c, const uint8_t *from, uint32_t n) {
  while (n--) c->b[c->at++] = *from++;
}

// Read a length and that many bytes, padded with zeros. 0 if longer than `room`.
static int get_sized(cursor_t *c, uint8_t *to, uint32_t room, uint32_t *length) {
  uint32_t n = get(c, 2);
  if (n > room) return 0;
  for (uint32_t i = 0; i < room; i++) to[i] = i < n ? (uint8_t)get(c, 1) : 0;
  if (length) *length = n;
  return 1;
}

static void to_bytes(const uint32_t digest[8], uint8_t b[32]) {
  for (uint32_t i = 0; i < 32; i++) b[i] = (uint8_t)(digest[i / 4] >> 8 * (3 - i % 4));
}

static void hash(const uint8_t *data, uint32_t length, uint8_t out[32]) {
  uint32_t digest[8];
  sha256(data, length, digest);
  to_bytes(digest, out);
}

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
static void put_sized_public(cursor_t *c, uint32_t i, uint8_t name[34]) {
  uint32_t at = c->at;
  c->at += 2;
  put_public(c, i);
  uint32_t length = c->at - at - 2;
  c->b[at] = 0;
  c->b[at + 1] = (uint8_t)length;
  name[0] = 0;
  name[1] = kAlgSha256;
  hash(&c->b[at + 2], length, name + 2);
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

// The authorization area: one password, nothing else yet
static uint32_t get_password(cursor_t *c, uint8_t password[32]) {
  uint32_t length = get(c, 4);
  if (c->missing || length > c->end - c->at) return kAuthSize;
  cursor_t a = {c->b, c->at, c->at + length, 0};
  c->at += length;
  uint32_t handle = get(&a, 4);
  if (a.missing) return kAuthSize;
  if (handle != RS_PASSWORD) return kHandle | SESSION1;
  if (get(&a, 2) != 0) return kNonce | SESSION1;
  if (get(&a, 1) & ~1u) return kAttributes | SESSION1;  // only continueSession
  if (!get_sized(&a, password, 32, 0)) return kSize | SESSION1;
  return a.missing || a.at != a.end ? kAuthSize : kOk;
}

// Takes the same time wherever the two differ. Trailing zeros do not count.
static uint32_t check_password(const uint8_t given[32], const uint8_t want[32]) {
  uint32_t d = 0;
  for (uint32_t i = 0; i < 32; i++) d |= given[i] ^ want[i];
  return d ? kBadAuth | SESSION1 : kOk;
}

// Close an answer that carries an authorization area. Its parameters start after the
// length field at `at`.
static void put_session(cursor_t *c, uint32_t at) {
  cursor_t length = {c->b, at, 0, 0};
  put(&length, 4, c->at - at - 4);
  put(c, 2, 0);  // no nonce
  put(c, 1, 1);  // continueSession
  put(c, 2, 0);
}

// ---- commands

static int find(uint32_t handle, uint32_t *i) {
  *i = handle - FIRST_HANDLE;
  return *i < SLOTS && slot[*i].used;
}

static void forget(uint32_t i) { wipe(&slot[i], sizeof slot[i]); }

void keys_forget(void) {
  for (uint32_t i = 0; i < SLOTS; i++) if (slot[i].used) forget(i);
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

// Lets the card recognise its own creation data later on
static uint32_t creation_ticket(const uint8_t name[34], const uint8_t creation[32], uint8_t out[32]) {
  uint8_t text[2 + 34 + 32];
  uint32_t key[16] = {0}, digest[8];
  uint32_t result = storage_derive("tpm-v owner proof", key);
  if (result) return result;
  cursor_t c = {text, 0, sizeof text, 0};
  put(&c, 2, kTicketCreation);
  put_bytes(&c, name, 34);
  put_bytes(&c, creation, 32);
  hmac_sha256((const uint8_t *)key, text, sizeof text, digest);
  to_bytes(digest, out);
  wipe(key, sizeof key);
  return kOk;
}

#define TEMPLATE_MAX 92u  // both unique fields full

static uint32_t create_primary(cursor_t *c, uint32_t *end) {
  uint8_t password[32], zero[32] = {0}, outside[64], name[34], digest[32], template[TEMPLATE_MAX];
  uint32_t scheme, outside_length, seed[10], i = 0;
  uint32_t hierarchy = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (hierarchy != RH_OWNER) return kHierarchy | HANDLE1;
  uint32_t result = get_password(c, password);
  if (!result) result = check_password(password, zero);  // the owner has no password yet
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

  while (i < SLOTS && slot[i].used) i++;
  if (i == SLOTS) return kObjectMemory;
  result = derive_seed(template, length, seed);
  if (result) return result;
  p256_make(seed, &slot[i].key, slot[i].x, slot[i].y);
  wipe(seed, sizeof seed);
  slot[i].scheme = scheme;
  for (uint32_t n = 0; n < 32; n++) slot[i].password[n] = password[n];
  wipe(password, sizeof password);
  slot[i].used = 1;

  c->at = 10;
  put(c, 4, FIRST_HANDLE + i);
  uint32_t start = c->at;
  c->at += 4;
  put_sized_public(c, i, name);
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
  (void)creation_ticket(name, digest, digest);  // the storage is unlocked, or we were not here
  put_bytes(c, digest, 32);
  put(c, 2, 34);
  put_bytes(c, name, 34);
  put_session(c, start);
  *end = c->at;
  return kOk;
}

static uint32_t sign(cursor_t *c, uint32_t *end) {
  uint8_t password[32], digest[32], r[32], s[32];
  uint32_t i, length;
  uint32_t handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (!find(handle, &i)) return kNotLoaded;
  uint32_t result = get_password(c, password);
  if (!result) result = check_password(password, slot[i].password);
  wipe(password, sizeof password);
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
  // 3: a ticket proves that the card itself made the digest. No key here asks for it.
  uint32_t tag = get(c, 2);
  get(c, 4);
  length = get(c, 2);
  if (c->missing) return kInsufficient | PARAMETER(3);
  if (tag != kTicketHashcheck) return kTag | PARAMETER(3);
  if (length != 0) return kTicket | PARAMETER(3);
  if (c->at != c->end) return kSize;

  p256_sign(&slot[i].key, slot[i].x, slot[i].y, digest, r, s);  // checks it, too

  c->at = 14;
  put(c, 2, kAlgEcdsa);
  put(c, 2, kAlgSha256);
  put(c, 2, 32);
  put_bytes(c, r, 32);
  put(c, 2, 32);
  put_bytes(c, s, 32);
  put_session(c, 10);
  *end = c->at;
  return kOk;
}

static uint32_t read_public(cursor_t *c, uint32_t *end) {
  uint8_t name[34], text[4 + 34];
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | HANDLE1;
  if (!find(handle, &i)) return kNotLoaded;
  if (c->at != c->end) return kSize;
  c->at = 10;
  put_sized_public(c, i, name);
  put(c, 2, 34);
  put_bytes(c, name, 34);
  // Qualified Name: that of the parent, here its handle, and the Name
  cursor_t q = {text, 0, sizeof text, 0};
  put(&q, 4, RH_OWNER);
  put_bytes(&q, name, 34);
  put(c, 2, 34);
  put(c, 2, kAlgSha256);
  hash(text, sizeof text, name);
  put_bytes(c, name, 32);
  *end = c->at;
  return kOk;
}

static uint32_t flush(cursor_t *c) {
  uint32_t i, handle = get(c, 4);
  if (c->missing) return kInsufficient | PARAMETER(1);
  if (c->at != c->end) return kSize;
  if (!find(handle, &i)) return kHandle | PARAMETER(1);
  forget(i);
  return kOk;
}

uint32_t keys_command(uint32_t code, int sessions, uint8_t *b, uint32_t size, uint32_t *end) {
  cursor_t c = {b, 10, size, 0};
  int secured = code == kCreatePrimary || code == kSign;
  if (secured && !sessions) return kAuthMissing;
  if (!secured && sessions) return kAuthContext;
  return code == kCreatePrimary ? create_primary(&c, end)
         : code == kSign        ? sign(&c, end)
         : code == kReadPublic  ? read_public(&c, end)
                                : flush(&c);
}
