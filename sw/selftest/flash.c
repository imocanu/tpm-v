// Runs operations on the key area of the flash (tpmv_core.sv, "key storage").
#include "storage.h"

#define FLASH 0x42010000u
#define CMD (*(volatile uint32_t *)(FLASH + 0x0))
#define ADDRESS (*(volatile uint32_t *)(FLASH + 0x4))
#define DATA (*(volatile uint32_t *)(FLASH + 0x8))
#define CHANGE_KEY 0x54500000u

int flash_present(void) { return CMD >> 1 & 1; }

static int ready(void) {
  // At least 8 seconds: an erase takes about one, and at most four
  for (uint32_t i = 0; i < 24000000u; i++) {
    if (!(CMD & 1)) return 1;
  }
  return 0;
}

int flash_run(uint32_t op, uint32_t address, uint32_t data, uint32_t *result) {
  if (!ready()) return 0;
  ADDRESS = address;
  DATA = data;
  CMD = op | (op == kFlashProgram || op == kFlashErase ? CHANGE_KEY : 0);
  if (!ready()) return 0;
  *result = DATA;
  return 1;
}
