// TPM2_GetCapability: tells programs what this TPM has. See docs/commands.md.
#include "capability.h"
#include "keys.h"
#include "session.h"

enum { kCapAlgorithms, kCapHandles, kCapCommands, kCapPresence, kCapAudit, kCapPcrs, kCapProperties,
       kCapPcrProperties, kCapCurves, kCapPolicies };

typedef struct { uint32_t id, value; } entry_t;

static const entry_t algorithms[] = {
    {kAlgSha256, 1 << 2},                // hash
    {kAlgEcdsa, 1 << 0 | 1 << 8},        // asymmetric, signing
    {kAlgKdf, 1 << 2 | 1 << 10},         // SP 800-108: hash, method
    {kAlgEcc, 1 << 0 | 1 << 3},          // asymmetric, object
};

// Bits 25 up: how many handles go in; 28: one comes out; 29: vendor's; 22: writes flash
static const uint32_t commands[] = {
    0x12000131,  // CreatePrimary
    0x0300013e,  // SequenceComplete
    0x00000143,  // SelfTest
    0x00000144,  // Startup
    0x00000145,  // Shutdown
    0x0200015c,  // SequenceUpdate
    0x0200015d,  // Sign
    0x10000161,  // ContextLoad
    0x02000162,  // ContextSave
    0x00000165,  // FlushContext
    0x02000173,  // ReadPublic
    0x14000176,  // StartAuthSession
    0x0000017a,  // GetCapability
    0x0000017b,  // GetRandom
    0x0000017c,  // GetTestResult
    0x0000017d,  // Hash
    0x10000186,  // HashSequenceStart
    0x20000001, 0x20400002, 0x20000003, 0x20400004, 0x20000005, 0x20400006, 0x20000007,  // storage
};
#define COMMANDS (sizeof commands / sizeof *commands)
#define VENDOR_COMMANDS 7u

#define FIXED 0x100u
#define VARIABLE 0x200u
#define TEXT(a, b, c, d) ((uint32_t)(a) << 24 | (b) << 16 | (c) << 8 | (d))
static const entry_t properties[] = {
    {FIXED + 0, TEXT('2', '.', '0', 0)},
    {FIXED + 1, 0},                       // level
    {FIXED + 2, 159},                     // the commands follow revision 1.59
    {FIXED + 3, 312},                     // of 8 November
    {FIXED + 4, 2019},
    {FIXED + 5, TEXT('T', 'P', 'M', 'V')},  // manufacturer; not registered with the TCG
    {FIXED + 6, TEXT('t', 'p', 'm', '-')},
    {FIXED + 7, TEXT('v', 0, 0, 0)},
    {FIXED + 8, 0},
    {FIXED + 9, 0},
    {FIXED + 10, 0},                      // type
    {FIXED + 11, 1},                      // firmware version
    {FIXED + 12, 0},
    {FIXED + 13, MAX_DATA},
    {FIXED + 14, SLOTS},                  // keys
    {FIXED + 15, 0},                      // persistent keys
    {FIXED + 16, SESSIONS},               // loaded
    {FIXED + 17, SESSIONS},               // active
    {FIXED + 18, 0},                      // PCRs
    {FIXED + 19, 0},
    {FIXED + 23, 0},                      // NV index size
    {FIXED + 26, kAlgSha256},             // protection of saved contexts
    {FIXED + 27, kAlgNull},               // the encryption is no TPM cipher (keys.c)
    {FIXED + 28, 0},
    {FIXED + 30, BUFFER_SIZE},            // command
    {FIXED + 31, BUFFER_SIZE},            // answer
    {FIXED + 32, 32},                     // digest
    {FIXED + 33, CONTEXT_MAX},
    {FIXED + 34, 0},                      // sessions cannot be saved
    {FIXED + 41, COMMANDS},
    {FIXED + 42, COMMANDS - VENDOR_COMMANDS},
    {FIXED + 43, VENDOR_COMMANDS},
    {FIXED + 44, 0},                      // NV buffer
    {FIXED + 45, 0},                      // not certified
    {FIXED + 46, MAX_DATA},               // capability buffer
    {VARIABLE + 0, 0},                    // no password set, no limit on wrong ones
    {VARIABLE + 1, 1 << 1},               // only the owner hierarchy
    {VARIABLE + 2, 0},                    // NV indices
    {VARIABLE + 3, 0},                    // sessions loaded: filled in below
    {VARIABLE + 4, 0},                    // and free
    {VARIABLE + 5, 0},                    // sessions active
    {VARIABLE + 6, 0},                    // and free
    {VARIABLE + 7, 0},                    // free key slots
    {VARIABLE + 8, 0},                    // persistent keys
    {VARIABLE + 9, 0},
    {VARIABLE + 13, 1},                   // curves
};

typedef struct {
  cursor_t *c;
  uint32_t from, left, count, more;
} list_t;

// Add an entry of `n` bytes, and its value of `m`, if asked for and there is room
static void add(list_t *l, uint32_t id, uint32_t n, uint32_t value, uint32_t m) {
  if (id < l->from) return;
  if (l->left == 0) {
    l->more = 1;
    return;
  }
  l->left--;
  l->count++;
  put(l->c, n, id);
  put(l->c, m, value);
}

static uint32_t property(uint32_t id, uint32_t value) {
  uint32_t keys = 0, sessions = 0;
  for (uint32_t i = 0; i < SLOTS; i++) keys += (uint32_t)keys_used(i);
  for (uint32_t i = 0; i < SESSIONS; i++) sessions += (uint32_t)session_used(i);
  switch (id) {
    case VARIABLE + 3: case VARIABLE + 5: return sessions;
    case VARIABLE + 4: case VARIABLE + 6: return SESSIONS - sessions;
    case VARIABLE + 7: return SLOTS - keys;
    default: return value;
  }
}

uint32_t capability(cursor_t *c, uint32_t *end) {
  uint32_t what = get(c, 4);
  if (c->missing) return kInsufficient | PARAMETER(1);
  uint32_t from = get(c, 4);
  if (c->missing) return kInsufficient | PARAMETER(2);
  uint32_t left = get(c, 4);
  if (c->missing) return kInsufficient | PARAMETER(3);
  if (c->at != c->end) return kSize;

  list_t l = {c, from, left, 0, 0};
  c->at = 10 + 1 + 4 + 4;
  switch (what) {
    case kCapAlgorithms:
      for (uint32_t i = 0; i < sizeof algorithms / sizeof *algorithms; i++)
        add(&l, algorithms[i].id, 2, algorithms[i].value, 4);
      break;
    case kCapHandles:
      switch (from >> 24) {
        case 0x80:
          for (uint32_t i = 0; i < SLOTS; i++) if (keys_used(i)) add(&l, FIRST_HANDLE + i, 4, 0, 0);
          break;
        case 0x02:
          for (uint32_t i = 0; i < SESSIONS; i++) if (session_used(i)) add(&l, FIRST_SESSION + i, 4, 0, 0);
          break;
        case 0x40:
          add(&l, RH_OWNER, 4, 0, 0);
          add(&l, RH_NULL, 4, 0, 0);
          add(&l, RS_PASSWORD, 4, 0, 0);
          break;
        case 0x00: case 0x01: case 0x03: case 0x81:  // PCRs, NV, saved sessions, stored keys
          break;
        default:
          return kHandle | PARAMETER(2);
      }
      break;
    case kCapCommands:
      for (uint32_t i = 0; i < COMMANDS; i++)
        if ((commands[i] & 0x2000ffff) >= from) {
          l.from = 0;  // the list shows the attributes too, so do not compare those
          add(&l, commands[i], 4, 0, 0);
        }
      break;
    case kCapProperties: {
      if (from < FIXED) l.from = from = FIXED;
      for (uint32_t i = 0; i < sizeof properties / sizeof *properties; i++) {
        uint32_t id = properties[i].id;
        if (id >> 8 == from >> 8) add(&l, id, 4, property(id, properties[i].value), 4);  // one group
      }
      break;
    }
    case kCapCurves:
      add(&l, kCurveP256, 2, 0, 0);
      break;
    case kCapPcrs:
      if (from != 0) return kValue | PARAMETER(2);
      break;
    case kCapPolicies:
      if (from >> 24 != 0x40) return kValue | PARAMETER(2);
      break;
    case kCapPresence: case kCapAudit: case kCapPcrProperties:
      break;  // none of these
    default:
      return kValue | PARAMETER(1);
  }
  *end = c->at;
  c->at = 10;
  put(c, 1, l.more);
  put(c, 4, what);
  put(c, 4, l.count);
  return kOk;
}
