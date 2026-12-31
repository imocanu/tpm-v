# tpm-v

An open source hardware security device on FPGA cards, built around a RISC-V
core.

## Purpose

A TPM or an HSM keeps secret keys inside separate hardware and uses them on
behalf of a computer, so the keys never have to sit in the computer's own
memory. Most of these devices are closed: you cannot read how they work or
change them.

tpm-v aims to build one that you can read, build and modify, on FPGA cards you
can buy. The goals are to:

- generate, store and use keys inside the FPGA
- offer signing, encryption, hashing and random numbers to a host computer
- support TPM 2.0 commands
- prove which firmware is running (secure boot and attestation)

This is a learning and prototyping project. An FPGA prototype does not have the
physical protection of a real security chip, so **do not use it to protect real
secrets**.

## Status

Early development. The next steps are in [PLANNING.md](PLANNING.md).

| Step | State |
|---|---|
| K7-480T board files and LED bring-up design | Works on a card |
| OpenTitan Earl Grey on the K7-480T | Fit test routes and meets timing at 24 MHz |
| [Shared core](docs/core.md): CPU and crypto blocks | Self test passes on the K7-480T; fits both boards at 24 MHz |
| [PCIe link](docs/pcie.md) to the host | Works on the K7-480T; NiteFury II later |
| [Noise source](docs/noise.md) for random numbers | Measured on one K7-480T; not certified |
| [Key storage](docs/storage.md) in flash, locked with a passphrase | Works on one K7-480T; the secret survives a power-off |
| [Signing keys](docs/keys.md): ECDSA P-256, made from the stored secret | Works on one K7-480T; OpenSSL accepts the signatures |
| Boot ROM and firmware | Self test and command loop only; no secure boot |
| [TPM 2.0 commands](docs/commands.md) | The 17 that `tpm2-tools` needs to hash, make a key and sign, and a bridge for the tools |

## Design

- **Base:** one [shared core](docs/core.md) for both boards, made of selected
  [OpenTitan](https://opentitan.org/) blocks: a RISC-V CPU (Ibex) and crypto
  accelerators. Random numbers come
  from a [noise source](docs/noise.md) of ring oscillators.
- **Reference:** [Caliptra](https://github.com/chipsalliance/Caliptra), for
  attestation and post-quantum cryptography.
- **Host link:** PCIe. OpenTitan has no PCIe block, so this project adds [its
  own](docs/pcie.md). The host reaches only a command mailbox.

## Boards

| Board | FPGA | Role |
|---|---|---|
| [K7-480T card](boards/k7_480t/README.md) | XC7K480T | Development and the full HSM |
| [NiteFury II](https://github.com/RHSResearchLLC/NiteFury-and-LiteFury) | XC7A200T | Compact TPM; sets the size limit of the shared core |

## Build

You need Vivado with a licence that covers the XC7K480T. From the repository
root:

```bash
vivado -mode batch -source vivado/build.tcl
```

This writes the LED bring-up design to `build/k7_480t/bringup.bit`. Read the
[board notes](boards/k7_480t/README.md) before you power or program the card.

To build the shared core for either board, follow [docs/core.md](docs/core.md).

## Repository layout

| Path | Contents |
|---|---|
| `boards/` | Pins, constraints and notes for each board |
| `bringup/` | First design to load on a new card |
| `host/` | Program that sends commands to the card, and the bridge for `tpm2-tools` |
| `flash/` | Backs up the K7-480T's flash |
| `docs/` | How each part works, its limits and results |
| `noise/` | Measures the noise source |
| `rtl/` | The shared core |
| `scripts/` | Fetch OpenTitan, build the self test, simulate |
| `sim/` | Testbenches and tests |
| `sw/` | Self test and command firmware |
| `vivado/` | Build scripts |

## Further reading

- [TPM 2.0 Library specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [TPM and HSM: the differences](https://goteleport.com/blog/tpm-vs-hsm-difference/)
- [Adapting OpenTitan for FPGA prototyping](https://antmicro.com/blog/2023/03/adapting-opentitan-for-fpga-prototyping-and-tooling-development/) (Antmicro)
- [Caliptra: integrating trust into every chip](https://www.opencompute.org/blog/cloud-security-integrating-trust-into-every-chip) (Open Compute Project)
- [OpenPRoT](https://github.com/OpenPRoT): open source root of trust firmware in Rust
- [PCILeech](https://github.com/ufrisk): DMA over PCIe with FPGA cards

## License

[GPL-3.0](LICENSE)
