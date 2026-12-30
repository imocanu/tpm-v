#pragma once
#include <stdint.h>

void host_poll(void);   // answer a waiting command, if there is one
void host_fatal(void);  // tell the host that the device has failed

void random_words(uint32_t r[8]);
void sha256(const uint8_t *data, uint32_t length, uint32_t digest[8]);
