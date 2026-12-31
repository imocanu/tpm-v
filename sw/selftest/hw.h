#pragma once
#include <stdint.h>

// Access to the OpenTitan blocks, and what to do when one misbehaves (selftest.c)

#define REG(base, name) (*(volatile uint32_t *)((base) + name##_REG_OFFSET))
#define WORD(addr) (*(volatile uint32_t *)(addr))
#define BIT(name) (1u << name##_BIT)

// Both end in fail(): the device stops and shows the test number and `detail`
void check(int ok, uint32_t detail);
void wait_for(uint32_t addr, uint32_t mask, uint32_t value, uint32_t detail);
#define WAIT(base, name, mask, value, detail) \
  wait_for((base) + name##_REG_OFFSET, mask, value, detail)
