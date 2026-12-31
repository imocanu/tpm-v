#pragma once
#include "fields.h"

enum { kGetCapability = 0x17a };
uint32_t capability(cursor_t *c, uint32_t *end);
