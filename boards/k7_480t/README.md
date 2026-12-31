# K7-480T card

A surplus datacenter card, sold as "XC7K480T K7-480 development board" or
"YZCA". Printed board names: YPCB-00338-1P1 (Inspur) and YZCA-00338-104
(Celestica).

The clock, LEDs, JTAG, PCIe lane 0 and reading the flash have been tested on a real card; nothing
else has. There is no vendor schematic: the facts and pins below come from the projects listed
under Sources. Check the
board name and the FPGA marking on your card before you load anything.

| | |
|---|---|
| FPGA | XC7K480T, FFG1156 package, speed grade 2: 298,600 LUTs, 955 block RAMs |
| Memory | 2 x 72-bit DDR3 with ECC, 4 GB in total |
| Host link | PCIe Gen2 x8 |
| Flash | Micron MT28GU512, 64 MB parallel (BPI x16) |
| Clocks | 50 MHz on AA28; 2 x 200 MHz differential |
| User I/O | 3 LEDs, 1 button, LM73 temperature sensor |
| JTAG | J1, 14-pin Xilinx order |

No free I/O connector is documented, so this card cannot offer a TPM over SPI.
The host has to reach the design over PCIe.

## Before you power it

- **AC24 must never be low.** It resets the whole card. Vivado pulls unused pins
  down by default, so `board.xdc` pulls them up and every top module drives
  `board_rst_no` high.
- **Add a fan.** The card has only a passive heatsink.
- **Read back and keep the factory flash** before you write to it. See
  [how](../../docs/storage.md#back-up-the-flash).
- **Never program the eFUSEs.** That is permanent.

## First power-up

From the repository root:

```bash
vivado -mode batch -source vivado/build.tcl
```

Load `build/k7_480t/bringup.bit` over JTAG. This does not touch the flash. The
LEDs should blink: red 0.75 times a second, green 1.5, yellow 3.

If Vivado reports `End of startup status: LOW`, look at AC24 first.

## OpenTitan Earl Grey on this card

The full chip fits, routes and meets timing (branch `earlgrey_1.0.0`, CW310
top, Vivado 2026.1, 24 MHz main clock from the 50 MHz oscillator):

| | Used | Available |
|---|---|---|
| LUTs | 223,202 | 298,600 (75%) |
| Slices | 63,673 | 74,650 (85%) |
| Block RAM | 437 | 955 (46%) |

Worst setup slack is 2.3 ns (48 MHz USB clock); the main clock has 7.6 ns.

It only routes with `earlgrey_clock_regions.xdc`, which keeps the AES, HMAC and
OTBN clocks in separate regions. Load it for that build.

This was a fit test: placeholder ROM and OTP contents, no pin assignments and no
PCIe. The clock generator was changed for the 50 MHz input; that change and the
build script are not in this repository yet. It is not a design you can load on
the card.

## Sources

- https://github.com/TiferKing/ypcb_00338_1p1_hack
- https://github.com/sirmick/ypcb-00338-1p1
- https://github.com/litex-hub/litex-boards (`ypcb_00338_1p1`)
- https://github.com/dengjingjing/YPCB-00338
