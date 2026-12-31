# Signing keys

The card can sign for the computer with a key that never leaves it: ECDSA on the
curve P-256 with SHA-256. The key is made with standard TPM 2.0 commands from the
[stored secret](storage.md), so it needs an unlocked storage.

Only the K7-480T has the flash for this. On a NiteFury II no key can be made.

## Use

```bash
sudo host/tpmv_host.py unlock
sudo host/tpmv_host.py pubkey > card.pem
sudo host/tpmv_host.py sign FILE FILE.sig
openssl dgst -sha256 -verify card.pem -signature FILE.sig FILE
```

The last command needs no card. It prints `Verified OK`.

`pubkey` gives the same key every time, also after a power-off or a new
passphrase. After `erase` the key is lost for good.

## Commands

| Command | Limits |
|---|---|
| TPM2_CreatePrimary | owner hierarchy, only the kind of key below, no PCRs |
| TPM2_ReadPublic | |
| TPM2_Sign | a SHA-256 digest; no hash ticket |
| TPM2_FlushContext | |

- **Key:** ECC, P-256, name algorithm SHA-256, scheme ECDSA with SHA-256 or null.
  The attributes must be fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth,
  noDA and sign, and no others.
- **Authorization:** one password session (`TPM_RS_PW`). The owner has no password. A
  key can get one of up to 32 bytes when it is made. HMAC and policy sessions do not
  exist yet. Nothing counts wrong passwords, which is why noDA must be set.
- **Room** for three keys. All of them are forgotten when the storage locks: by
  command, when the host restarts, or when the card loses its design.

Linux's TPM driver and tpm2-tools do not work with the card yet ([planning](../PLANNING.md)).

## How a key is made

A primary key in a TPM is computed, not stored: the same template gives the same
key again. Here:

- seed = HMAC(secret, "tpm-v owner seed"), like the other keys made from the secret
- 320 bits = SP 800-108 in counter mode with HMAC-SHA-256, over the label "ECC" and
  the whole template
- private key = those 320 bits modulo the order of the curve. The 64 extra bits make
  the difference from a uniform number too small to matter.

TPMs from other makers do this step in their own way, so another TPM would make another
key even from the same secret.

The P-256 arithmetic is [OpenTitan's program](https://github.com/lowRISC/opentitan/tree/earlgrey_1.0.0/sw/otbn/crypto),
unmodified, on the big-number unit OTBN. It works on a private key split into two random
shares and takes the random number of every signature from the card's
[noise source](noise.md).

After each use OTBN gets a new random key for scrambling its data memory. What the
program left there, the private key included, cannot be read any more. Before this
change that key was a constant, and such a wipe did nothing.

## Every signature is checked

A fault while the card signs, by accident or made on purpose, can give a wrong
signature that reveals the private key. So the card checks each signature with the
public key before it goes out, in memory wiped since the signing. If the check fails,
the card sends nothing and stops, and only loading its design again starts it. The
stored secret is not touched.

## Limits

- Any program with root on the host can sign while the storage is unlocked, unless the
  key has a password. `tpmv_host.py` does not set one.
- The CPU handles the seed, and the private key in two shares, in its own memory. This
  is not protected against someone who measures the card's power use or disturbs it.
- The check above is a single one. Someone who can time two faults exactly could also
  skip the check.

## Tests

```bash
scripts/test_keys.sh                      # the firmware and the host program, seconds
scripts/simulate.sh --host Storage=3      # one key and signature in the whole core
scripts/simulate.sh --host Storage=4      # the same with one bit of the private key flipped
scripts/simulate.sh --full                # self test with the P-256 example
```

- `test_keys.sh` compiles the real command firmware for the computer. It tries every
  rule above, every command cut short, and 6,000 damaged commands. Keys and signatures are
  checked by separate Python code, which also makes the private key again from the
  secret, and by OpenSSL.
- The simulations take minutes. Python checks their key and signature too.
- With the flipped bit the card must stop without an answer, and stay stopped after a
  restart of the host.
- At every start, the self test repeats an example signature from RFC 6979. It must
  accept it, and refuse it for another message.

## Results

Built for the K7-480T on 2026-12-31 with Vivado 2026.1: 96,845 LUTs (32%), 63.5 block
RAMs (7%), timing met with 0.9 ns to spare. The firmware takes 17.9 of the 32 KB of boot
ROM. In simulation at 24 MHz, making a key takes 26 ms, and a signature 44 ms with its
check. The self test takes 61 ms longer than without P-256.

On a K7-480T card, the same day (37.2 C, core at 0.95 V):

- The self test passes: the card makes the example signature, accepts it, and refuses it
  for another message.
- `host/tpmv_host.py` passes with the storage unlocked: the same key when made twice,
  36 ms for the first, and 20 signatures accepted by OpenSSL, 44 ms each with the card's
  own check.
- A file signed with `sign` is accepted by OpenSSL with the key from `pubkey`.
- `pubkey` gives the same key after the design was loaded again.

Not tried on the card: whether the key is the same after a power-off. The secret it is
made from [is](storage.md#results). A damaged key has only been simulated.
