# K7-480T card

A surplus datacenter card, sold as "XC7K480T K7-480 development board" or
"YZCA". Printed board names: YPCB-00338-1P1 (Inspur) and YZCA-00338-104
(Celestica).

Nothing here has been tested on a real card yet. There is no vendor schematic:
the facts and pins below come from the projects listed under Sources. Check the
board name and the FPGA marking on your card before you load anything.

| | |
|---|---|
| FPGA | XC7K480T, FFG1156 package, speed grade 2: 298,600 LUTs, 955 block RAMs |
| Memory | 2 x 72-bit DDR3 with ECC, 4 GB in total |
| Host link | PCIe Gen2 x8 |
| Flash | 64 MB parallel (BPI x16) |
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
- **Read back and keep the factory flash** before you write to it.
- **Never program the eFUSEs.** That is permanent.

## First power-up

From the repository root:

```bash
vivado -mode batch -source vivado/build.tcl
```

Load `build/k7_480t/bringup.bit` over JTAG. This does not touch the flash. The
LEDs should blink: red 0.75 times a second, green 1.5, yellow 3.

If Vivado reports `End of startup status: LOW`, look at AC24 first.

## Sources

- https://github.com/TiferKing/ypcb_00338_1p1_hack
- https://github.com/sirmick/ypcb-00338-1p1
- https://github.com/litex-hub/litex-boards (`ypcb_00338_1p1`)
- https://github.com/dengjingjing/YPCB-00338
