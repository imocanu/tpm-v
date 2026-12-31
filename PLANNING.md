# Planning

What is left to do, in the order we expect to do it. What works today is in the
[README](README.md#status).

The K7-480T comes first; the NiteFury II follows with the same core.

## 1. Finish what exists

- [ ] Check on a card that the [signing key](docs/keys.md) is the same after a power-off.
- [ ] Try `erase` on a card. It destroys the stored secret, so do it before the secret
      is used for anything.
- [ ] Losing power during a flash write: only simulated so far. Decide whether to try it
      on a card.
- [ ] Measure the noise source with the finished core beside it, and at other
      temperatures.

## 2. A TPM that other programs can use

- [ ] A bridge, so that `tpm2-tools` can talk to the card. The card has the
      [commands](docs/commands.md) for it.
- [ ] Hash sequences, so that the tools can hash and sign files of more than 1,024 bytes
- [ ] Salted sessions and encrypted parameters, so that recorded traffic does not help to
      guess a password, and a new key's password does not cross the link in the clear
- [ ] Policy sessions, several sessions in one command, and saved sessions
- [ ] An owner password, and a limit on wrong guesses
- [ ] TPM2_Create and TPM2_Load: keys that the host stores, encrypted by the card
- [ ] PCRs and TPM2_Quote: signed reports about what the computer has started
- [ ] More kinds of keys: encryption, P-384, RSA
- [ ] Compare with the TPM 2.0 reference code, command by command

## 3. Trust in the card itself

- [ ] Load the design from the flash at power-on. Today it is loaded over JTAG, and a
      power-off removes it. The flash holds the card maker's design now; keep a backup.
- [ ] Secure boot: a small fixed boot ROM that checks the signature of the firmware
- [ ] Attestation: prove which design and firmware are running
- [ ] Notice when an older copy of the flash is put back. The FPGA has no memory of its own
      for this, so it may need another part.
- [ ] Decide on the firmware's base: stay with this small C program, or move to an operating
      system such as Tock, which OpenTitan uses
- [ ] React to alerts: today they light an LED and nothing is erased
- [ ] Ibex with its second, checking CPU (`SecureIbex`), if it fits

## 4. NiteFury II

- [ ] Build the present core for it. The last full build was before the mailbox, the noise
      source, the key storage and the signing keys, and used 70% of the LUTs.
- [ ] PCIe link
- [ ] Noise source: place it and measure it
- [ ] Key storage: its flash is of another kind and needs its own controller
- [ ] Run everything on a card

## 5. Before anyone relies on it

- [ ] A review of the design and firmware by someone else
- [ ] Tests against power analysis and faults
- [ ] The limits that no work on an FPGA like these removes: its bitstream encryption is
      broken (Starbleed), and it has no protected place for a secret. Real secrets need a
      real security chip.
