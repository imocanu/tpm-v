// The compiler calls these for larger copies and initial values.
#include <stddef.h>
#include <stdint.h>

void *memset(void *to, int value, size_t n) {
  for (uint8_t *p = to; n--;) *p++ = (uint8_t)value;
  return to;
}

void *memcpy(void *to, const void *from, size_t n) {
  const uint8_t *f = from;
  for (uint8_t *p = to; n--;) *p++ = *f++;
  return to;
}
