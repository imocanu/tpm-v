# Key storage

The card can keep one random secret through a power-off. The secret is made
inside the card, stored encrypted in the card's flash, and unlocked with a
passphrase. Keys for each purpose are derived from it: TPM 2.0 [signing
keys](keys.md), and an HMAC key for the host.

Only the K7-480T has this. On a NiteFury II the storage reports that no flash is
there.

## Use

Back up the flash before you store anything (below). Then, with the card on the
PCIe bus:

```bash
sudo host/tpmv_host.py setup       # make the secret; shows a new passphrase
sudo host/tpmv_host.py storage     # state, good copies, flash ID
sudo host/tpmv_host.py unlock
sudo host/tpmv_host.py mac FILE
sudo host/tpmv_host.py change      # new passphrase, same secret
sudo host/tpmv_host.py erase       # destroy the secret
```

The storage locks itself when the card loses power, when its design is loaded
again and when the computer restarts. A power-off also removes the design from
the FPGA: load it and restart the computer, as in
[the PCIe notes](pcie.md#try-it-on-the-card), then unlock. **There is no way to
recover a lost passphrase.**

## What it protects, and what it does not

| Someone who | gets |
|---|---|
| copies the flash | the encrypted record, and can try passphrases on it as fast as their computers allow |
| has the card, but not the passphrase | the same |
| puts an older copy of the flash back | the old record, with its old passphrase; the card cannot tell |
| has root on the computer while it is unlocked | the use of the keys, not the secret |
| has root when you type the passphrase | the passphrase |
| can erase or damage the flash, or has root | the power to destroy the secret |

So everything rests on the passphrase. The one that `setup` makes has 100 random
bits, which cannot be guessed. A short one of your own can.

An FPGA has no good place for a secret of its own: this one's bitstream
encryption is broken, and the design is public. That is why the card asks for a
passphrase.

## In the flash

The card's flash also holds the design that the FPGA loads at power-on. The
storage uses two erase blocks of 256 KB, at 48 MB, far from it.

`rtl/tpmv_flash_bpi.sv` enforces this in hardware. The upper address bits are
fixed, and the firmware can only ask for five operations: read, program a word,
erase, blank check and read the chip ID. It cannot send its own commands, such as
those that burn the flash's one-time bits. The firmware also checks the chip ID
first, and never overwrites data that it does not recognise.

Both blocks hold the same record of 136 bytes. A change writes one block, checks
it, and then writes the other. If the power goes in between, one good record is
left, and the next unlock repairs the other block. After a change no record with
the old passphrase is left.

| Bytes | Content |
|---|---|
| 0 | marker and layout version |
| 4 | record number |
| 8 | salt, new for every record |
| 40 | secret, encrypted |
| 72 | tag: wrong passphrase or changed record |
| 104 | SHA-256 of the above, to tell a complete record |

- `K` = PBKDF2-HMAC-SHA-256 of the passphrase and salt, 100,000 rounds: about
  2.2 seconds on the card. A graphics card does the same far faster.
- The secret is encrypted by XOR with HMAC(`K`, "tpm-v storage encrypt"). The salt
  is new every time, so this value is used only once.
- The tag is an HMAC with the key HMAC(`K`, "tpm-v storage tag").

## Commands

Vendor commands in TPM 2.0 format, without sessions. A passphrase has 8 to 64
bytes, after a 2-byte length.

| Code | Command | Parameters | Answer |
|---|---|---|---|
| 20000001 | status | | state (1 byte), good copies (1), record number (4), flash ID (4), last flash status (2) |
| 20000002 | setup | passphrase | |
| 20000003 | unlock | passphrase | |
| 20000004 | change | old, new | |
| 20000005 | lock | | |
| 20000006 | erase | 45524153 | |
| 20000007 | MAC | length (2), up to 1024 bytes | length (2), HMAC-SHA-256 |

States: 0 no flash, 1 empty, 2 locked, 3 unlocked, 4 damaged. Damaged means that no
good record was found but the blocks are not empty; only `erase` leaves this state.

## Back up the flash

`flash/` has a small design that can only read. Its write pin is tied off and its
data pins are inputs, and the build checks both.

```bash
vivado -mode batch -source flash/build.tcl
vivado -mode batch -source flash/read.tcl -tclargs k7_480t backup.bin 15000000
vivado -mode batch -source flash/read.tcl -tclargs k7_480t check.bin 30000000 loaded
cmp backup.bin check.bin
```

It takes about a minute. If the card is on the PCIe bus, detach it first
(`echo 1 > /sys/bus/pci/devices/<address>/remove` as root). Keep the file
outside this repository; the design in it belongs to the card's maker.

## Tests

```bash
scripts/test_storage.sh                    # the firmware, with power cuts
scripts/simulate.sh --host Storage=1       # everything, over PCIe packets
scripts/simulate.sh --host Storage=2       # restarts during an erase and a write
```

- `test_storage.sh` runs the real storage code against a made-up flash: 4,000
  rounds with power cuts at random moments, every single flipped bit, a block
  that stops working.
- The simulations use a model of the flash chip written from its datasheet. It
  rejects wrong commands, timing and addresses. Python's own cryptography opens
  the stored record and repeats the card's MAC (`sim/check_record.py`).

## Results

Built for the K7-480T on 2026-12-31 with Vivado 2026.1: 96,294 LUTs (32%), 63.5
block RAMs (7%), timing met with 0.7 ns to spare. In the finished design the
upper flash address bits are constants and the control pins come straight from
registers. The flash of one card was read twice, at 15 and 30 MHz, with equal
results.

On that card, the same day:

- `setup` and `change` each wrote and checked both copies.
- The FPGA was then cleared by loading the design again. The new passphrase
  unlocked the storage, and `mac` gave the same value for the same file as before
  the reload. So the secret came back from the flash.
- The computer was then shut down and unplugged. Afterwards the design was
  gone from the FPGA. With it loaded again and the computer restarted, the
  passphrase unlocked the storage and `mac` gave the same value once more.

Not tested on a card yet: `erase`, and losing power during a write, which has
only been simulated.
