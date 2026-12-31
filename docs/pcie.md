# The PCIe link

The K7-480T card is a PCIe device with one 4 KB memory window. A host writes a
TPM 2.0 command into it, starts it and reads the answer. The NiteFury II has no
link yet.

## What the host can reach

Only the mailbox (`rtl/tpmv_mailbox.sv`):

- There is no path from PCIe to the core's bus, memory or registers.
- The card never starts a transfer, so it cannot touch the host's memory. There
  is no DMA and no interrupt.
- While a command runs, the hardware hides the buffer from the host and ignores
  its writes, so a command cannot change after the firmware has checked it.
- When the host resets, a running command is cancelled and its answer dropped.

Any program with root on the host can use the card. Only [signing
keys](keys.md) can have a password so far.

## Link

Gen2 x1, from the FPGA's own PCIe block. The card has eight lanes; one is enough
for commands, uses less logic and suits the NiteFury II later. Device ID
`10ee:7021`, subsystem `10ee:7470`: Xilinx's test IDs, not registered for this
project.

## Registers

The layout is locality 0 of the TPM command response buffer (CRB) interface:

| Offset | Register | Use |
|---|---|---|
| 0x08 | LOC_CTRL | 1: ask for access, 2: give it up |
| 0x0C | LOC_STS | bit 0: access granted |
| 0x30 | INTF_ID | 0x00025811 |
| 0x40 | CTRL_REQ | 1: ready for a command, 2: idle |
| 0x44 | CTRL_STS | bit 0: device failed, bit 1: idle |
| 0x4C | CTRL_START | write 1 to start; reads 0 when finished |
| 0x80 to 0xFFF | Buffer | command, then answer |

## Commands

| Command | Limits |
|---|---|
| TPM2_Startup | CLEAR only |
| TPM2_SelfTest | reports the test run at power-on |
| TPM2_GetRandom | up to 32 bytes, with fresh noise in every request |
| TPM2_Hash | SHA-256, up to 1,024 bytes, null hierarchy |
| TPM2_CreatePrimary, ReadPublic, Sign, FlushContext | [signing keys](keys.md) |

Commands of this project's own serve the [key storage](storage.md#commands).

Linux's TPM driver does not know this device; `host/tpmv_host.py` talks to it
from user space.

## Try it on the card

The computer looks for PCIe cards when it starts, so the design must be loaded
before that:

1. Shut the computer down and put the card in a PCIe slot. Connect the JTAG
   cable, and give the FPGA a fan.
2. Start it and load the design:

   ```bash
   vivado -mode batch -source vivado/load_core.tcl -tclargs k7_480t
   ```

3. Restart the computer. Do not switch it off: that clears the FPGA.
4. Run the test:

   ```bash
   sudo host/tpmv_host.py
   ```

If the card is not found, run `vivado/load_core.tcl` with `status` in place of the
bitstream. It loads nothing and prints whether the link is up.

## Results

On a K7-480T card, 2026-12-30, in a Minisforum MS-A2 with Linux 6.12:

- Link: Gen2 x1. The card is found after a restart, as above.
- `host/tpmv_host.py` passes: self test, SHA-256 of 13 lengths and of 500 random
  messages, compared with Python's results. A short Hash command takes 0.14 ms.
- With the [noise source](noise.md) added, the test passes again on 2026-12-31,
  now with 9,600 bytes from `TPM2_GetRandom`.
- FPGA use with the core, before the noise source: 95,536 LUTs (32%), 63.5 block RAMs (7%). Timing is met,
  with 0.6 ns to spare on the slowest path.

## Simulate

```bash
scripts/simulate.sh --host     # host packets against the core and its firmware
scripts/simulate_pcie.sh       # the link itself, with Xilinx's simulated host
```
