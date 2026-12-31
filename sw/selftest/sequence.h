#pragma once
#include "fields.h"

// Hash sequences: SHA-256 of data that comes in several commands. See docs/commands.md.

enum { kSequenceComplete = 0x13e, kSequenceUpdate = 0x15c, kHashSequenceStart = 0x186 };

// They share the places and handles of the keys (keys.c); `i` is the number of a place
int sequence_used(uint32_t i);
void sequence_forget(uint32_t i);
// `free` is the first free place, or more than there are
uint32_t sequence_start(cursor_t *c, uint32_t free, uint32_t *end);
// Update or Complete, from the authorization on
uint32_t sequence_more(uint32_t code, cursor_t *c, uint32_t i, uint32_t *end);
