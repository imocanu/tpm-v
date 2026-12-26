# tpm-v

An open source hardware security device on a Kintex-7 FPGA, built around a
RISC-V core.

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

Early development. Nothing has run on a real card yet.

| Step | State |
|---|---|
| K7-480T board files and LED bring-up design | Builds; not tested on a card |
| OpenTitan Earl Grey on the K7-480T | Fit test routes and meets timing at 24 MHz |
| PCIe link to the host | Not started |
| Boot ROM and firmware | Not started |
| TPM 2.0 commands | Not started |

## Design

- **Base:** [OpenTitan](https://opentitan.org/) Earl Grey, an open source root
  of trust with a RISC-V core (Ibex) and crypto accelerators.
- **Reference:** [Caliptra](https://github.com/chipsalliance/Caliptra), for
  attestation and post-quantum cryptography.
- **Host link:** PCIe. OpenTitan has no PCIe block, so this project has to add
  one.

## Boards

| Board | FPGA | Role |
|---|---|---|
| [K7-480T card](boards/k7_480t/README.md) | XC7K480T | First target: the full design, over PCIe |
| [NiteFury II](https://github.com/RHSResearchLLC/NiteFury-and-LiteFury) | XC7A200T | Later: a smaller TPM |

## Build

You need Vivado with a licence that covers the XC7K480T. From the repository
root:

```bash
vivado -mode batch -source vivado/build.tcl
```

This writes the LED bring-up design to `build/k7_480t/bringup.bit`. Read the
[board notes](boards/k7_480t/README.md) before you power or program the card.

## Repository layout

| Path | Contents |
|---|---|
| `boards/` | Pins, constraints and notes for each board |
| `bringup/` | First design to load on a new card |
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
