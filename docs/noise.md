# The noise source

Every key depends on numbers that nobody can predict. `rtl/tpmv_noise.sv` makes
them from the thermal noise in the FPGA: small timing changes of ring
oscillators. It has been measured on one K7-480T card.

## How it works

1. 64 ring oscillators, each a loop of 3 to 5 LUTs, run freely.
2. Every 10 µs (240 cycles at 24 MHz) all rings are sampled. The 16 rings of a
   noise line are XORed, which gives 4 bits.
3. OpenTitan's `entropy_src` tests these bits and condenses 2,048 of them into a
   384-bit seed. CSRNG turns seeds into random numbers.

A new seed takes about 5 ms.

## When the noise fails

| Check | Finds |
|---|---|
| `tpmv_noise`, every 128 samples | More than 4 rings of a line that stand still. XOR would hide them from the other tests |
| `entropy_src`, every 512 samples | Lines that are stuck, biased or follow a simple pattern |

Either one stops the random numbers. The firmware then reports a failed device
instead of answering. In simulation, both faults were caught before any seed came
out.

The limits in `entropy_src` assume 0.5 bit of entropy per raw bit, with a false
alarm in about 2^40 tests.

## Measurements

Sampled rings can pass every statistical test while following a pattern that
could be predicted. So the main measurement restarts all rings from the same state
65,536 times and looks at what differs between restarts.

Soon after a restart, most of that difference is common to all rings, for example
from the supply voltage. An attacker might know or cause it, so
`noise/jitter.c` estimates it and leaves it out. On made-up data with a known
answer, its result is within 10% from 0.2 bit up. Below that it can read too high,
by up to a third for most cases and twofold in the worst one.

| Time after restart | Own min-entropy per ring |
|---|---|
| 0.2 µs | 0.04 bit |
| 0.3 µs | 0.09 bit |
| 1 µs | 0.23 bit |
| 2 µs | 0.39 bit |
| 4 µs | 0.62 bit |

The design waits 10 µs. A cautious estimate for that: take the 0.2 µs value, halve
it because it may read twice too high, and let thermal noise grow only with the
square root of time. XORing 16 rings then gives 0.94 bit per raw bit. This assumes
that the rings' own noise is independent.

NIST's SP 800-90B tool, on 1,048,576 samples taken while the rings ran freely (16
runs of 65,536), next to the operating system's random numbers:

| Min-entropy | This source | Operating system |
|---|---|---|
| Per 4-bit sample | 3.59 | 3.49 |
| Per bit, single lines | 0.81 to 0.89 | 0.86 |

The tool gives even perfect numbers less than the full 4 and 1, so it cannot
tell the two apart.

The core with this source passes its self test on the card (2026-12-31), with the
limits above and no alert. The whole K7-480T design uses 95,865 LUTs (32%) and meets
timing with 0.5 ns to spare.

## Limits

- This is one card at about 37 °C and 0.95 V. Other cards, temperatures and
  voltages have not been measured.
- The rings were measured without the security core beside them. The core uses the
  same area of the FPGA for them (`boards/k7_480t/noise.xdc`), but not the same
  routing.
- Nothing protects against an attacker who disturbs the rings on purpose, for
  example through the supply. The health tests find only gross effects.
- NIST's own restart test and a certification have not been done.
- On the NiteFury II the source has not been placed or measured.

## Measure it yourself

This uses a separate design, because the core must never show its raw noise. It
is loaded over JTAG and never touches the flash. If the card is in a computer's
PCIe slot, detach it first (`echo 1` to its `remove` file in
`/sys/bus/pci/devices`): loading a design makes the card vanish.

```bash
vivado -mode batch -source noise/build.tcl
vivado -mode batch -source noise/capture.tcl -tclargs k7_480t captures load r24:restart:24:24 f1:free:239
gcc -O3 -ffast-math -march=native -fopenmp -o jitter noise/jitter.c -lm
./jitter captures/r24.hex                                 # restart runs
noise/analyse.py lines captures/f1.hex captures/f1.bin    # input for NIST's tool, 4 bits per sample
```
