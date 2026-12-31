// Self test of the shared core, run from the boot ROM: checks every block
// against known answers and shows the verdict on the GPIO outputs.
// After that it answers commands from the host (host.c).
//
// GPIO out: bit 0 passed, bit 1 failed, bit 2 running (blinks), bits 15:8 test
// number, bits 31:16 failure detail.
#include <stdint.h>

#include "aes_regs.h"
#include "csrng_regs.h"
#include "edn_regs.h"
#include "entropy_src_regs.h"
#include "gpio_regs.h"
#include "hmac_regs.h"
#include "otbn_regs.h"
#include "uart_regs.h"
#include "otbn_add.h"
#include "host.h"
#include "hw.h"
#include "p256.h"
#include "storage.h"

#define UART 0x40000000u
#define GPIO 0x40040000u
#define AES 0x41100000u
#define HMAC 0x41110000u
#define OTBN 0x41130000u
#define CSRNG 0x41150000u
#define ENTROPY_SRC 0x41160000u
#define EDN 0x41170000u

#define CLK_HZ 24000000u
#define BAUD 115200u
#define TRUE4 0x6u  // OpenTitan's multi-bit booleans
#define FALSE4 0x9u

static uint32_t test;

static void show(uint32_t bits) { REG(GPIO, GPIO_DIRECT_OUT) = bits | test << 8; }

__attribute__((noreturn)) void fail(uint32_t detail) {
  show(detail << 16 | 2);
  host_fatal();
  for (;;) asm volatile("wfi");
}

static void begin(uint32_t number) {
  test = number;
  show(4);
}

void check(int ok, uint32_t detail) {
  if (!ok) fail(detail);
}

// Wait until (register & mask) == value; fail after about a second.
void wait_for(uint32_t addr, uint32_t mask, uint32_t value, uint32_t detail) {
  for (uint32_t i = 0; i < CLK_HZ / 10; i++) {
    if ((WORD(addr) & mask) == value) return;
  }
  fail(detail);
}

// ---- 1: RAM, including byte writes and code running from RAM

static uint32_t ram_test[64];

__attribute__((section(".ramcode"), noinline)) static uint32_t run_from_ram(uint32_t x) {
  return x * 3 + 1;
}

static void test_ram(void) {
  begin(1);
  for (uint32_t i = 0; i < 64; i++) ((volatile uint32_t *)ram_test)[i] = i * 0x01000193u;
  for (uint32_t i = 0; i < 64; i++) check(((volatile uint32_t *)ram_test)[i] == i * 0x01000193u, 1);
  ((volatile uint32_t *)ram_test)[0] = 0x11223344;
  ((volatile uint8_t *)ram_test)[2] = 0xAA;
  check(((volatile uint32_t *)ram_test)[0] == 0x11AA3344, 2);
  uint32_t (*volatile f)(uint32_t) = run_from_ram;
  check(f(5) == 16, 3);
}

// ---- 2: SHA-256 of "abc" (FIPS 180-4)

void sha256(const uint8_t *data, uint32_t length, uint32_t digest[8]) {
  // Message bytes arrive in order; digest words are read most significant first.
  REG(HMAC, HMAC_CFG) = BIT(HMAC_CFG_SHA_EN) |
                        HMAC_CFG_DIGEST_SIZE_VALUE_SHA2_256 << HMAC_CFG_DIGEST_SIZE_OFFSET |
                        HMAC_CFG_KEY_LENGTH_VALUE_KEY_256 << HMAC_CFG_KEY_LENGTH_OFFSET;
  REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_START);
  while (length--) *(volatile uint8_t *)(HMAC + HMAC_MSG_FIFO_REG_OFFSET) = *data++;
  REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_PROCESS);
  WAIT(HMAC, HMAC_INTR_STATE, 1, 1, 1);
  for (uint32_t i = 0; i < 8; i++) digest[i] = (&REG(HMAC, HMAC_DIGEST_0))[i];
  REG(HMAC, HMAC_INTR_STATE) = 1;
}

void sha256_part(uint32_t state[8], uint64_t blocks, const uint8_t *data, uint32_t length, int last) {
  const uint32_t cfg = HMAC_CFG_DIGEST_SIZE_VALUE_SHA2_256 << HMAC_CFG_DIGEST_SIZE_OFFSET |
                       HMAC_CFG_KEY_LENGTH_VALUE_KEY_256 << HMAC_CFG_KEY_LENGTH_OFFSET;
  const uint32_t before = test;
  test = 2;
  WAIT(HMAC, HMAC_STATUS, BIT(HMAC_STATUS_HMAC_IDLE), BIT(HMAC_STATUS_HMAC_IDLE), 18);
  REG(HMAC, HMAC_CFG) = cfg;  // the state can only be written while SHA is off
  if (blocks) {
    for (uint32_t i = 0; i < 8; i++) (&REG(HMAC, HMAC_DIGEST_0))[i] = state[i];
    REG(HMAC, HMAC_MSG_LENGTH_LOWER) = (uint32_t)(blocks << 9);
    REG(HMAC, HMAC_MSG_LENGTH_UPPER) = (uint32_t)(blocks >> 23);
  }
  REG(HMAC, HMAC_CFG) = cfg | BIT(HMAC_CFG_SHA_EN);
  REG(HMAC, HMAC_CMD) = blocks ? BIT(HMAC_CMD_HASH_CONTINUE) : BIT(HMAC_CMD_HASH_START);
  for (uint32_t i = 0; i < length; i++) *(volatile uint8_t *)(HMAC + HMAC_MSG_FIFO_REG_OFFSET) = data[i];
  if (!last) {
    // The command for this, hash_stop, can hang the block (OpenTitan issue 24767). Do as
    // OpenTitan's own driver: wait until the last block must be done, more than 80 clocks,
    // and take the state. What follows only brings the block to rest.
    WAIT(HMAC, HMAC_STATUS, BIT(HMAC_STATUS_FIFO_EMPTY), BIT(HMAC_STATUS_FIFO_EMPTY), 19);
    for (volatile uint32_t i = 0; i < 100; i++) {}
    for (uint32_t i = 0; i < 8; i++) state[i] = (&REG(HMAC, HMAC_DIGEST_0))[i];
    check(REG(HMAC, HMAC_MSG_LENGTH_LOWER) == (uint32_t)((blocks << 9) + 8 * length), 20);
  }
  REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_PROCESS);
  WAIT(HMAC, HMAC_INTR_STATE, 1, 1, 21);
  if (last) for (uint32_t i = 0; i < 8; i++) state[i] = (&REG(HMAC, HMAC_DIGEST_0))[i];
  REG(HMAC, HMAC_INTR_STATE) = 1;
  test = before;
}

// HMAC with a 64-byte key; shorter keys are padded with zeros, as the standard says.
// The block takes key, message and digest words most significant byte first.
static void hmac_key(const uint8_t key[64]) {
  REG(HMAC, HMAC_CFG) = BIT(HMAC_CFG_SHA_EN) | BIT(HMAC_CFG_HMAC_EN) | BIT(HMAC_CFG_ENDIAN_SWAP) |
                        HMAC_CFG_DIGEST_SIZE_VALUE_SHA2_256 << HMAC_CFG_DIGEST_SIZE_OFFSET |
                        HMAC_CFG_KEY_LENGTH_VALUE_KEY_512 << HMAC_CFG_KEY_LENGTH_OFFSET;
  for (uint32_t i = 0; i < 16; i++, key += 4) {
    (&REG(HMAC, HMAC_KEY_0))[i] =
        (uint32_t)key[0] << 24 | (uint32_t)key[1] << 16 | (uint32_t)key[2] << 8 | key[3];
  }
}

static void hmac_finish(uint32_t digest[8]) {
  REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_PROCESS);
  WAIT(HMAC, HMAC_INTR_STATE, 1, 1, 1);
  for (uint32_t i = 0; i < 8; i++) digest[i] = (&REG(HMAC, HMAC_DIGEST_0))[i];
  REG(HMAC, HMAC_INTR_STATE) = 1;
}

static void hmac_wipe(void) { REG(HMAC, HMAC_WIPE_SECRET) = 0; }

void hmac_sha256(const uint8_t key[64], const uint8_t *data, uint32_t length, uint32_t digest[8]) {
  hmac_key(key);
  REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_START);
  while (length--) *(volatile uint8_t *)(HMAC + HMAC_MSG_FIFO_REG_OFFSET) = *data++;
  hmac_finish(digest);
  hmac_wipe();
}

// PBKDF2 (RFC 8018) with HMAC-SHA-256 and one block of output. Its many rounds are
// there to slow down guessing.
void stretch(const uint8_t passphrase[64], const uint32_t salt[8], uint32_t out[8]) {
  uint32_t u[8];
  hmac_key(passphrase);
  for (uint32_t n = 0; n < STRETCH_ROUNDS; n++) {
    REG(HMAC, HMAC_CMD) = BIT(HMAC_CMD_HASH_START);
    for (uint32_t i = 0; i < 8; i++) REG(HMAC, HMAC_MSG_FIFO) = n ? u[i] : salt[i];
    if (n == 0) REG(HMAC, HMAC_MSG_FIFO) = 1;  // block number
    hmac_finish(u);
    for (uint32_t i = 0; i < 8; i++) out[i] = n ? out[i] ^ u[i] : u[i];
  }
  hmac_wipe();
  wipe(u, sizeof u);
}

static void test_hmac(void) {
  static const uint32_t want[8] = {0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223,
                                   0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad};
  begin(2);
  uint32_t digest[8];
  sha256((const uint8_t *)"abc", 3, digest);
  for (uint32_t i = 0; i < 8; i++) check(digest[i] == want[i], 2 + i);
  // HMAC-SHA-256, RFC 4231 test case 2
  static const uint32_t mac[8] = {0x5bdcc146, 0xbf60754e, 0x6a042426, 0x089575c7,
                                  0x5a003f08, 0x9d273983, 0x9dec58b9, 0x64ec3843};
  static const uint8_t key[64] = "Jefe";
  hmac_sha256(key, (const uint8_t *)"what do ya want for nothing?", 28, digest);
  for (uint32_t i = 0; i < 8; i++) check(digest[i] == mac[i], 10 + i);
  // A hash in parts, with another one in between, and one that ends with a whole block
  uint8_t data[196];  // whole words: RAM that was never written is unknown in simulation
  uint32_t state[8];
  for (uint32_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7);
  for (uint32_t size = 192; size <= 195; size += 3) {
    sha256_part(state, 0, data, 64, 0);
    sha256(data, 5, digest);
    sha256_part(state, 1, data + 64, 128, 0);
    sha256_part(state, 3, data + 192, size - 192, 1);
    sha256(data, size, digest);
    for (uint32_t i = 0; i < 8; i++) check(digest[i] == state[i], 22 + i);
  }
}

// ---- 3: random numbers, from the noise source to firmware

enum { kInstantiate = 1, kReseed = 2, kGenerate = 3 };
static uint32_t cmd(uint32_t id, uint32_t blocks) { return id | FALSE4 << 8 | blocks << 12; }

// Health tests of the raw noise, for windows of 512 samples of 4 lines. The
// source is taken to give at least 0.5 bit of entropy per bit; it measures far
// better (docs/noise.md). Then a good source fails a test once in about 2^40
// tries (SP 800-90B, section 4.4). The upper half is for a mode not used here.
static void set_health_tests(void) {
  static const struct { uint16_t reg, value, unused; } limit[] = {
      {ENTROPY_SRC_REPCNT_THRESHOLDS_REG_OFFSET, 81, 0xffff},      // same bit in a row, per line
      {ENTROPY_SRC_REPCNTS_THRESHOLDS_REG_OFFSET, 21, 0xffff},     // same 4 bits in a row
      {ENTROPY_SRC_ADAPTP_HI_THRESHOLDS_REG_OFFSET, 432, 0xffff},  // ones per line
      {ENTROPY_SRC_ADAPTP_LO_THRESHOLDS_REG_OFFSET, 512 - 432, 0},
      {ENTROPY_SRC_BUCKET_THRESHOLDS_REG_OFFSET, 201, 0xffff},     // most frequent 4 bits
      {ENTROPY_SRC_MARKOV_HI_THRESHOLDS_REG_OFFSET, 229, 0xffff},  // changes in 256 pairs
      {ENTROPY_SRC_MARKOV_LO_THRESHOLDS_REG_OFFSET, 256 - 229, 0},
  };
  for (uint32_t i = 0; i < sizeof limit / sizeof *limit; i++) {
    uint32_t value = limit[i].value | (uint32_t)limit[i].unused << 16;
    WORD(ENTROPY_SRC + limit[i].reg) = value;
    check(WORD(ENTROPY_SRC + limit[i].reg) == value, 16 + i);
  }
}

// One command to firmware's own random stream
static void csrng(uint32_t command, uint32_t detail) {
  const uint32_t ready = BIT(CSRNG_SW_CMD_STS_CMD_RDY);
  const uint32_t done = BIT(CSRNG_SW_CMD_STS_CMD_ACK) | 7u << CSRNG_SW_CMD_STS_CMD_STS_OFFSET;
  WAIT(CSRNG, CSRNG_SW_CMD_STS, ready, ready, 1);
  REG(CSRNG, CSRNG_CMD_REQ) = command;
  WAIT(CSRNG, CSRNG_SW_CMD_STS, done, BIT(CSRNG_SW_CMD_STS_CMD_ACK), detail);
}

static void generate(uint32_t r[8]) {
  WAIT(CSRNG, CSRNG_SW_CMD_STS, BIT(CSRNG_SW_CMD_STS_CMD_RDY), BIT(CSRNG_SW_CMD_STS_CMD_RDY), 1);
  REG(CSRNG, CSRNG_CMD_REQ) = cmd(kGenerate, 2);
  for (uint32_t i = 0; i < 8; i++) {
    if (i % 4 == 0) WAIT(CSRNG, CSRNG_GENBITS_VLD, 1, 1, 3);
    r[i] = REG(CSRNG, CSRNG_GENBITS);
  }
}

// For the host. Fresh noise goes into every request; if the noise has failed,
// this fails the device.
void random_words(uint32_t r[8]) {
  const uint32_t before = test;
  test = 3;
  csrng(cmd(kReseed, 0), 7);
  generate(r);
  test = before;
}

static void test_random(void) {
  begin(3);
  REG(ENTROPY_SRC, ENTROPY_SRC_CONF) =
      TRUE4 << ENTROPY_SRC_CONF_FIPS_ENABLE_OFFSET | TRUE4 << ENTROPY_SRC_CONF_FIPS_FLAG_OFFSET |
      TRUE4 << ENTROPY_SRC_CONF_RNG_FIPS_OFFSET | FALSE4 << ENTROPY_SRC_CONF_RNG_BIT_ENABLE_OFFSET |
      FALSE4 << ENTROPY_SRC_CONF_THRESHOLD_SCOPE_OFFSET |
      FALSE4 << ENTROPY_SRC_CONF_ENTROPY_DATA_REG_ENABLE_OFFSET;
  set_health_tests();
  REG(ENTROPY_SRC, ENTROPY_SRC_MODULE_ENABLE) = TRUE4;
  REG(CSRNG, CSRNG_CTRL) = TRUE4 << CSRNG_CTRL_ENABLE_OFFSET |
                           TRUE4 << CSRNG_CTRL_SW_APP_ENABLE_OFFSET |
                           FALSE4 << CSRNG_CTRL_READ_INT_STATE_OFFSET |
                           FALSE4 << CSRNG_CTRL_FIPS_FORCE_ENABLE_OFFSET;

  // Firmware's own stream: two blocks must differ
  csrng(cmd(kInstantiate, 0), 2);
  uint32_t r[8];
  generate(r);
  uint32_t same = 0;
  for (uint32_t i = 0; i < 8; i++) {
    for (uint32_t j = 0; j < i; j++) same += r[i] == r[j];
  }
  check(same == 0, 4);

  // Automatic stream for AES and OTBN
  const uint32_t off = FALSE4 << EDN_CTRL_BOOT_REQ_MODE_OFFSET | FALSE4 << EDN_CTRL_CMD_FIFO_RST_OFFSET;
  REG(EDN, EDN_RESEED_CMD) = cmd(kReseed, 0);
  REG(EDN, EDN_GENERATE_CMD) = cmd(kGenerate, 8);
  REG(EDN, EDN_MAX_NUM_REQS_BETWEEN_RESEEDS) = 32;
  REG(EDN, EDN_CTRL) = off | TRUE4 << EDN_CTRL_EDN_ENABLE_OFFSET | TRUE4 << EDN_CTRL_AUTO_REQ_MODE_OFFSET;
  WAIT(EDN, EDN_SW_CMD_STS, BIT(EDN_SW_CMD_STS_CMD_RDY), BIT(EDN_SW_CMD_STS_CMD_RDY), 5);
  REG(EDN, EDN_SW_CMD_REQ) = cmd(kInstantiate, 0);
  WAIT(EDN, EDN_SW_CMD_STS, 7u << EDN_SW_CMD_STS_CMD_STS_OFFSET | BIT(EDN_SW_CMD_STS_CMD_ACK),
       BIT(EDN_SW_CMD_STS_CMD_ACK), 6);
}

// ---- 4: AES-128 encryption (FIPS 197, appendix C.1), then back

static void aes_block(uint32_t operation, const uint32_t in[4], uint32_t out[4]) {
  const uint32_t idle = BIT(AES_STATUS_IDLE);
  WAIT(AES, AES_STATUS, idle, idle, 1);
  uint32_t ctrl = operation << AES_CTRL_SHADOWED_OPERATION_OFFSET |
                  AES_CTRL_SHADOWED_MODE_VALUE_AES_ECB << AES_CTRL_SHADOWED_MODE_OFFSET |
                  AES_CTRL_SHADOWED_KEY_LEN_VALUE_AES_128 << AES_CTRL_SHADOWED_KEY_LEN_OFFSET |
                  AES_CTRL_SHADOWED_PRNG_RESEED_RATE_VALUE_PER_1
                      << AES_CTRL_SHADOWED_PRNG_RESEED_RATE_OFFSET;
  REG(AES, AES_CTRL_SHADOWED) = ctrl;  // shadowed: takes effect on the second write
  REG(AES, AES_CTRL_SHADOWED) = ctrl;
  WAIT(AES, AES_STATUS, idle, idle, 2);
  // The key goes in as two shares whose XOR is the key 00 01 02 ... 0f
  static const uint32_t key[4] = {0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c};
  const uint32_t mask = 0x5a3cc3a5;
  for (uint32_t i = 0; i < 8; i++) {
    (&REG(AES, AES_KEY_SHARE0_0))[i] = (i < 4 ? key[i] : 0) ^ mask;
  }
  for (uint32_t i = 0; i < 8; i++) (&REG(AES, AES_KEY_SHARE1_0))[i] = mask;
  WAIT(AES, AES_STATUS, idle, idle, 3);
  for (uint32_t i = 0; i < 4; i++) (&REG(AES, AES_DATA_IN_0))[i] = in[i];
  WAIT(AES, AES_STATUS, BIT(AES_STATUS_OUTPUT_VALID), BIT(AES_STATUS_OUTPUT_VALID), 4);
  for (uint32_t i = 0; i < 4; i++) out[i] = (&REG(AES, AES_DATA_OUT_0))[i];
}

static void test_aes(void) {
  static const uint32_t plain[4] = {0x33221100, 0x77665544, 0xbbaa9988, 0xffeeddcc};
  static const uint32_t cipher[4] = {0xd8e0c469, 0x30047b6a, 0x80b7cdd8, 0x5ac5b470};
  uint32_t out[4];
  begin(4);
  aes_block(AES_CTRL_SHADOWED_OPERATION_VALUE_AES_ENC, plain, out);
  for (uint32_t i = 0; i < 4; i++) check(out[i] == cipher[i], 10 + i);
  aes_block(AES_CTRL_SHADOWED_OPERATION_VALUE_AES_DEC, cipher, out);
  for (uint32_t i = 0; i < 4; i++) check(out[i] == plain[i], 20 + i);
}

// ---- 5: OTBN runs a 256-bit addition and fetches a random number

static void test_otbn(void) {
  volatile uint32_t *imem = (volatile uint32_t *)(OTBN + OTBN_IMEM_REG_OFFSET);
  volatile uint32_t *dmem = (volatile uint32_t *)(OTBN + OTBN_DMEM_REG_OFFSET);
  begin(5);
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 1);
  for (uint32_t i = 0; i < sizeof otbn_add / 4; i++) imem[i] = otbn_add[i];
  // (2^256 - 2^32) + 2^32 + 5 needs a carry through every word
  for (uint32_t i = 0; i < 8; i++) {
    dmem[i] = i == 0 ? 0 : 0xffffffff;
    dmem[8 + i] = i == 0 ? 5 : i == 1 ? 1 : 0;
    dmem[16 + i] = 0xdeadbeef;
    dmem[24 + i] = 0;
  }
  REG(OTBN, OTBN_CMD) = 0xd8;  // execute
  WAIT(OTBN, OTBN_INTR_STATE, 1, 1, 2);
  WAIT(OTBN, OTBN_STATUS, 0xff, 0, 3);
  check(REG(OTBN, OTBN_ERR_BITS) == 0, 4);
  uint32_t random = 0;
  for (uint32_t i = 0; i < 8; i++) {
    check(dmem[16 + i] == (i == 0 ? 5 : 0), 10 + i);
    random |= dmem[24 + i];
  }
  check(random != 0, 5);
}

// ---- 6: a P-256 signature on OTBN (p256.c). The simulation leaves it out unless told
// otherwise, because it takes 600,000 cycles.

static void test_p256(void) {
  begin(6);
  p256_load();
  if (P256_TEST) p256_test();
}

// ---- 7: UART

static void send(const char *s) {
  REG(UART, UART_CTRL) = (uint32_t)(((uint64_t)BAUD << 20) / CLK_HZ) << UART_CTRL_NCO_OFFSET |
                         BIT(UART_CTRL_TX);
  for (; *s; s++) {
    WAIT(UART, UART_STATUS, BIT(UART_STATUS_TXFULL), 0, 1);
    REG(UART, UART_WDATA) = (uint8_t)*s;
  }
  const uint32_t idle = BIT(UART_STATUS_TXIDLE) | BIT(UART_STATUS_TXEMPTY);
  WAIT(UART, UART_STATUS, idle, idle, 2);
}

int main(void) {
  REG(GPIO, GPIO_DIRECT_OE) = 0xffffffff;
  test_ram();
  test_hmac();
  test_random();
  test_aes();
  test_otbn();
  test_p256();
  begin(7);
  send("PASS\r\n");
  begin(8);
  check(!(REG(GPIO, GPIO_DATA_IN) >> 31), 1);  // no block raised an alert

  storage_start();

  // Serve the host. GPIO input 0 asks for a test alert; only the testbench drives it.
  for (uint32_t n = 0;; n++) {
    if (n % (1 << 18) == 0) show(1 | (n >> 16 & 4));
    host_poll();
    if (REG(GPIO, GPIO_DATA_IN) & 1) REG(HMAC, HMAC_ALERT_TEST) = 1;
  }
}
