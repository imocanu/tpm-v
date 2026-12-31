# TPM commands

What the card understands of TPM 2.0, and how the standard program collection
[tpm2-tools](https://github.com/tpm2-software/tpm2-tools) gets along with it.

The formats follow revision 1.59 of the TPM 2.0 library, and the card reports that
revision. It has only a small part of the standard and is not certified.

| Command | Limits |
|---|---|
| TPM2_Startup | CLEAR only; there is no saved state to resume |
| TPM2_Shutdown | does nothing: what must last is in the flash already |
| TPM2_SelfTest, GetTestResult | report the test run at power-on |
| TPM2_GetCapability | algorithms, handles, commands, properties and curves; empty lists for the rest |
| TPM2_GetRandom | up to 32 bytes, with fresh noise in every request |
| TPM2_Hash | SHA-256, up to 1,024 bytes; owner or null hierarchy |
| TPM2_StartAuthSession | HMAC sessions only, see below |
| TPM2_ContextSave, ContextLoad | keys only, see below |
| TPM2_CreatePrimary, ReadPublic, Sign, FlushContext | [signing keys](keys.md) |

This project's own commands serve the [key storage](storage.md#commands).

The manufacturer code is `TPMV`. It is not registered with the Trusted Computing Group.

## Sessions

A command that uses a key needs authorization, in one of two ways:

- **Password** (`TPM_RS_PW`): the password crosses the PCIe link as it is.
- **HMAC session:** the host proves with an HMAC that it knows the password, over the
  whole command and two random numbers. The password is not sent, a changed command is
  refused, and so is a recorded one that is sent again. The card's answer carries such a
  proof too.

There is room for three sessions, with SHA-256. They have no salt and are bound to no
object, so:

- someone who records the traffic can try passwords on it. Only a long one resists.
- nothing in the traffic is encrypted. The password of a new key crosses the link in the
  clear once, when the key is made.
- without a password on the key the HMAC proves nothing: anyone can compute it.

Policy sessions, several sessions in one command, and saved sessions do not exist yet.

## Saved keys

Each of the tools is a program of its own. The one that makes a key saves it to a file
with TPM2_ContextSave, and the next one loads that file.

The private key does not leave the card for that, not even encrypted. The file holds
what the key is made from (its template, which is public) and its password, encrypted.
When it is loaded, the card computes the key again. An HMAC protects the file against
changes.

The card makes the keys for this protection at random and forgets them when the storage
locks. So a saved key is good until the next lock or restart, as the TPM standard wants.
Making it again gives the same key.

## tpm2-tools

These work with the real command firmware running on a computer
(`scripts/test_tools.sh`):

`tpm2_startup`, `tpm2_shutdown`, `tpm2_selftest`, `tpm2_gettestresult`, `tpm2_getcap`,
`tpm2_getrandom`, `tpm2_hash`, `tpm2_createprimary`, `tpm2_readpublic`, `tpm2_sign`,
`tpm2_flushcontext`

They do not reach the card itself yet: that needs a bridge on the host
([planning](../PLANNING.md)).

Some things to know:

- The key must be of the [one kind](keys.md#commands) that the card has:

  ```bash
  tpm2_createprimary -C o -g sha256 -G ecc256:ecdsa-sha256:null \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign' -c key.ctx
  ```

- Each tool leaves its key loaded, and there is room for three. After "out of memory for
  object contexts", run `tpm2_flushcontext -t`.
- For a file of more than 1,024 bytes, `tpm2_sign` and `tpm2_hash` use commands that the
  card does not have. Make the digest with another program and sign it with
  `tpm2_sign -d -s ecdsa`.

## Tests

```bash
scripts/test_keys.sh                      # every command and rule, seconds
scripts/test_tools.sh                     # the same, then the real tpm2-tools
scripts/simulate.sh --host                # the short commands in the whole core
scripts/simulate.sh --host Storage=5      # a key saved and loaded again in the whole core
```

- `test_keys.sh` compiles the real firmware for the computer. Separate Python code makes
  and checks the HMACs. It flips every bit of an authorization, damages every byte of a
  saved key, and checks that the list of commands is true.
- `test_tools.sh` needs tpm2-tools. It touches neither a card nor a TPM of the computer.

## Results

Built for the K7-480T on 2026-12-31 with Vivado 2026.1: the same size as before, 96,845
LUTs (32%), since only the firmware changed. It takes 22.2 of the 32 KB of boot ROM. In
simulation at 24 MHz, loading a saved key takes about as long as making it, 26 ms.

The tests above pass, with tpm2-tools 5.7.

On a K7-480T card, the same day (36.7 C, core at 0.95 V), `host/tpmv_host.py` passes. It
reads the list of commands, saves a key, loads it again, and signs with an HMAC session.
OpenSSL accepts the signature, and the public key is the same as with the design before.

Not tried on the card: tpm2-tools itself, which needs the bridge.
