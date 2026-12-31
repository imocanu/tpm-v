# The shared core

`rtl/tpmv_core.sv` is one security core used on both boards. It takes selected
[OpenTitan](https://opentitan.org/) blocks, unmodified, and joins them with a
small top level of our own. OpenTitan itself is not copied here:
`scripts/prepare.sh` fetches the pinned commit.

| Block | Use |
|---|---|
| Ibex | 32-bit RISC-V CPU, with memory protection |
| OTBN | Big-number unit; runs the P-256 [signatures](keys.md) |
| HMAC | SHA-256/384/512 and HMAC |
| AES | AES-128/192/256, masked against power analysis |
| entropy_src, CSRNG, EDN | Random numbers, from our own [noise source](noise.md) |
| UART, GPIO, timer | Console, status, time |
| Mailbox | The host's only way in, over [PCIe](pcie.md) on the K7-480T |
| Key storage | One [secret in flash](storage.md), locked with a passphrase; K7-480T only |
| Memory | 32 KB boot ROM, 128 KB RAM |

Not in the shared core: KMAC, key manager, SPI TPM interface, debug
module, OTP, OpenTitan's flash controller, life cycle controller and alert handler. The
addresses are the Earl Grey ones, so OpenTitan register headers and drivers fit.

## Security limits

This is a prototype. Do not put real secrets in it.

- The [noise source](noise.md) has been measured on one K7-480T card only, and
  is not certified. It has not been measured on a NiteFury II.
- OTBN's memory scrambling key is a constant until the self test replaces it with a
  random one. No secret is there before that.
- [Stored keys](storage.md) are only as safe as the passphrase, and an older copy
  of the flash can be put back unnoticed.
- Alerts only light an LED and set a GPIO bit; nothing is erased.
- Ibex runs without its second, checking CPU (`SecureIbex = 0`).
- The bitstream encryption of these FPGAs is broken (Starbleed), so a bitstream
  must not contain secrets.

## Self test

The boot ROM holds `sw/selftest`: RAM, SHA-256, random numbers, AES, OTBN, a P-256
signature, UART and alerts. After it passes, the program answers [commands from the
host](pcie.md). GPIO bit 0 means pass, bit 1 fail, bits 15:8 the test number.

| Meaning | K7-480T | NiteFury II |
|---|---|---|
| Running | yellow | A1 |
| Pass | green | A2 |
| Fail | red | A3 |
| Alert | red | A4 |

## Fit and timing

The core before the mailbox and the PCIe link were added ([with them](pcie.md#results)).
Vivado 2026.1, 24 MHz, masked AES, self test in the boot ROM:

| | K7-480T | NiteFury II |
|---|---|---|
| LUTs | 94,224 (32%) | 94,269 (70%) |
| Slices | 28,385 (38%) | 28,125 (84%) |
| Block RAM | 54.5 (6%) | 54.5 (15%) |
| Worst setup slack | 12.1 ns | 1.6 ns |
| Worst hold slack | 0.05 ns | 0.03 ns |

Both route completely and meet timing. The NiteFury II is close to its limit.

The self test passed on a K7-480T card on 2026-12-30, loaded over JTAG (36.9 C,
core at 0.95 V). It has not run on a NiteFury II.

## Simulate and build

You need Vivado, a RISC-V GCC, Python 3 and git.

```bash
export TPMV_WORK=~/tpm-v-work            # downloads and builds go here
export RISCV=riscv64-unknown-elf-        # compiler prefix
scripts/prepare.sh
scripts/simulate.sh                      # as built for the FPGA
scripts/test_keys.sh                     # command firmware, on the computer
scripts/simulate.sh --checks             # with OpenTitan's assertions
vivado -mode batch -source vivado/build_core.tcl -tclargs k7_480t
vivado -mode batch -source vivado/build_core.tcl -tclargs nitefury2
```

The bitstream is written to `$TPMV_WORK/<board>/core.bit`. To load it over JTAG
and read the self test result:

```bash
vivado -mode batch -source vivado/load_core.tcl -tclargs k7_480t
```

It ends with `RESULT PASS` or `RESULT FAIL`. This never writes the flash; a power
cycle undoes it. The result comes from a read-only status register
(`rtl/tpmv_jtag_status.sv`); JTAG has no other access to the core.

`simulate.sh` turns the simulator's optimiser off (`xelab -O0`). With it on,
Vivado 2026.1 computes AES MixColumns wrongly and the AES test fails.
