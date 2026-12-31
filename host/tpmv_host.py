#!/usr/bin/env python3
"""Talk to a tpm-v card over PCIe, from user space.

    sudo host/tpmv_host.py            find the card and test it
    sudo host/tpmv_host.py hash FILE  SHA-256 of a file
    sudo host/tpmv_host.py random N   N random bytes, in hex

Key storage (docs/storage.md). The first three below change the card's flash:

    sudo host/tpmv_host.py setup      make the card's secret, locked with a passphrase
    sudo host/tpmv_host.py change     change the passphrase
    sudo host/tpmv_host.py erase      destroy the secret
    sudo host/tpmv_host.py storage    show the state of the storage
    sudo host/tpmv_host.py unlock     use the secret until a restart or lock
    sudo host/tpmv_host.py lock
    sudo host/tpmv_host.py mac FILE   HMAC of a file of up to 1024 bytes, with a key
                                      that only this card has

Signing (docs/keys.md). The storage must be unlocked:

    sudo host/tpmv_host.py pubkey     the card's public signing key, as PEM
    sudo host/tpmv_host.py sign FILE SIGNATURE
                                      sign a file of any length; writes the new file
                                      SIGNATURE, for openssl dgst -sha256 -verify

Needs root: it maps the card's 4 KB window through /sys. It never enables bus
mastering, so the card cannot reach the computer's memory.
"""
import base64
import ctypes
import fcntl
import getpass
import hashlib
import hmac
import io
import mmap
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time

VENDOR, DEVICE, SUBSYSTEM = 0x10EE, 0x7021, 0x7470
LOC_CTRL, LOC_STS, INTF_ID = 0x08, 0x0C, 0x30
CTRL_REQ, CTRL_STS, CTRL_START, BUFFER = 0x40, 0x44, 0x4C, 0x80
BUFFER_SIZE = 3968
CRB_ID = 0x00025811

STARTUP, SELF_TEST, HASH, GET_RANDOM = 0x144, 0x143, 0x17D, 0x17B
CREATE_PRIMARY, SIGN, FLUSH_CONTEXT = 0x131, 0x15D, 0x165
START_SESSION, CONTEXT_SAVE, CONTEXT_LOAD, READ_PUBLIC = 0x176, 0x162, 0x161, 0x173
GET_CAPABILITY = 0x17A
HASH_START, HASH_UPDATE, HASH_COMPLETE = 0x186, 0x15C, 0x13E
MAX_DATA = 1024  # bytes in one command
RC_INITIALIZE, RC_COMMAND_CODE = 0x100, 0x143
RH_OWNER, RH_NULL = 0x40000001, 0x40000007
# Authorization with an empty password
NO_PASSWORD = struct.pack(">IIHBH", 9, 0x40000009, 0, 1, 0)
# A signing key: ECC, SHA-256, stays in the card, ECDSA with SHA-256 on P-256
KEY_TEMPLATE = bytes.fromhex("0023000b00040472000000100018000b0003001000000000")

# This project's own commands for the key storage
(STORAGE_STATUS, STORAGE_SETUP, STORAGE_UNLOCK, STORAGE_CHANGE, STORAGE_LOCK, STORAGE_ERASE,
 STORAGE_MAC) = range(0x20000001, 0x20000008)
NO_FLASH, EMPTY, LOCKED, UNLOCKED, DAMAGED = range(5)
STATES = {NO_FLASH: "not available: no flash, or not the expected one", EMPTY: "empty",
          LOCKED: "locked", UNLOCKED: "unlocked",
          DAMAGED: "damaged, or not from this project; erase it to start again"}
STORAGE_ERRORS = {0x08E: "wrong passphrase", 0x148: "the storage is locked; unlock it first",
                  0x14A: "nothing is stored, or it is damaged", 0x14C: "a secret is stored already",
                  0x923: "the flash is missing, or did not do as told",
                  RC_COMMAND_CODE: "this card's design has no key storage"}
KEY_ERRORS = {**STORAGE_ERRORS, 0x902: "the card holds as many keys as it can; run lock, then unlock",
              RC_COMMAND_CODE: "this card's design has no signing keys"}
SLOW = 60  # seconds; two erases and the passphrase rounds take a few


def find():
    base = "/sys/bus/pci/devices"

    def value(name, item):
        with open(f"{base}/{name}/{item}") as f:
            return int(f.read(), 16)

    return [f"{base}/{n}" for n in sorted(os.listdir(base))
            if value(n, "vendor") == VENDOR and value(n, "device") == DEVICE
            and value(n, "subsystem_device") == SUBSYSTEM]


class Card:
    def __init__(self, path):
        self.path = path
        if self.text("enable") == "0":
            with open(f"{path}/enable", "w") as f:  # switches the memory window on
                f.write("1")
        self.file = os.open(f"{path}/resource0", os.O_RDWR | os.O_SYNC)
        self.take()
        self.map = mmap.mmap(self.file, 4096)
        # 32-bit accesses only; Python's own slicing would use any size
        self.reg = (ctypes.c_uint32 * 1024).from_buffer(self.map)
        if self.read(INTF_ID) != CRB_ID:
            raise OSError(f"unexpected interface ID {self.read(INTF_ID):#010x}")
        self.write(LOC_CTRL, 1)
        if not self.read(LOC_STS) & 1:
            raise OSError("the card did not grant access")

    def take(self, seconds=10):
        """Two programs at once would mix up their commands. Held until close or exit."""
        end = time.monotonic() + seconds
        while True:
            try:
                return fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if time.monotonic() > end:
                    raise OSError("another program is using the card") from None
            time.sleep(0.02)

    def close(self):
        del self.reg
        self.map.close()
        os.close(self.file)

    def text(self, name):
        with open(f"{self.path}/{name}") as f:
            return f.read().strip()

    def read(self, offset):
        return self.reg[offset // 4]

    def write(self, offset, value):
        self.reg[offset // 4] = value

    def wait(self, offset, mask, value, what, seconds=2):
        end = time.monotonic() + seconds
        while self.read(offset) & mask != value:
            if self.read(CTRL_STS) in (1, 3):  # all ones: the card is gone
                raise OSError("the card found a fault in itself and has stopped; load its design again")
            if time.monotonic() > end:
                raise TimeoutError(what)

    def send(self, data, seconds=2):
        """Send a raw TPM command and return the raw answer."""
        if len(data) > BUFFER_SIZE:
            raise ValueError("command too long")
        self.write(CTRL_REQ, 1)  # cmdReady
        self.wait(CTRL_STS, 3, 0, "the card is not ready, or has failed")
        padded = data + bytes(-len(data) % 4)
        for i, (word,) in enumerate(struct.iter_unpack("<I", padded)):
            self.write(BUFFER + 4 * i, word)
        self.write(CTRL_START, 1)
        self.wait(CTRL_START, 1, 0, "the command did not finish", seconds)
        head = self.words(12)
        size = struct.unpack(">I", head[2:6])[0]
        if not 10 <= size <= BUFFER_SIZE:
            raise OSError(f"bad answer size {size}")
        return self.words(size)[:size]

    def words(self, size):
        return b"".join(struct.pack("<I", self.read(BUFFER + i)) for i in range(0, size, 4))

    def command(self, code, parameters=b"", seconds=2, tag=0x8001):
        answer = self.send(struct.pack(">HII", tag, 10 + len(parameters), code) + parameters,
                           seconds)
        return struct.unpack(">I", answer[6:10])[0], answer[10:]

    def start(self):
        rc, _ = self.command(STARTUP, b"\0\0")
        if rc not in (0, RC_INITIALIZE):  # already started is fine
            raise OSError(f"Startup failed: {rc:#x}")

    def random(self, length):
        rc, out = self.command(GET_RANDOM, struct.pack(">H", length))
        if rc:
            raise OSError(f"GetRandom failed: {rc:#x}")
        return out[2:]

    def storage(self, code, *texts, raw=b""):
        parameters = b"".join(struct.pack(">H", len(t)) + t for t in texts) + raw
        rc, out = self.command(code, parameters, SLOW)
        if rc:
            raise OSError(STORAGE_ERRORS.get(rc, f"key storage failed: {rc:#x}"))
        return out

    def storage_status(self):
        """State, good copies, records written, flash ID, last flash status"""
        return struct.unpack(">BBIIH", self.storage(STORAGE_STATUS))

    def key_command(self, code, handle, parameters):
        """A command with an empty password. Returns what follows the answer's header."""
        rc, out = self.command(code, struct.pack(">I", handle) + NO_PASSWORD + parameters, tag=0x8002)
        if rc:
            raise OSError(KEY_ERRORS.get(rc, f"key command {code:#x} failed: {rc:#x}"))
        return out

    def make_key(self):
        """Make the signing key; the same one every time. Returns handle and x, y."""
        out = self.key_command(CREATE_PRIMARY, RH_OWNER,
                               bytes.fromhex("000400000000") + struct.pack(">H", len(KEY_TEMPLATE)) +
                               KEY_TEMPLATE + bytes(2 + 4))
        # handle, length of the parameters, length of the public area, public area
        point = out[10 + len(KEY_TEMPLATE) - 4:][:68]
        if point[:2] != b"\0\x20" or point[34:36] != b"\0\x20":
            raise OSError("unexpected public key")
        return struct.unpack(">I", out[:4])[0], point[2:34] + point[36:]

    def sign(self, handle, digest):
        """ECDSA signature: r and s, 32 bytes each"""
        out = self.key_command(SIGN, handle, struct.pack(">H", len(digest)) + digest +
                               bytes.fromhex("0010" "8024400000070000"))
        return out[10:42], out[44:76]

    def flush(self, handle):
        self.command(FLUSH_CONTEXT, struct.pack(">I", handle))

    def sha256(self, data):
        rc, out = self.command(HASH, struct.pack(">H", len(data)) + data +
                               struct.pack(">HI", 0x000B, 0x40000007))
        if rc:
            raise OSError(f"Hash failed: {rc:#x}")
        return out[2:34]

    def sha256_stream(self, read):
        """SHA-256 of any length. `read` returns up to so many bytes, or none at the end."""
        rc, handle = self.command(HASH_START, struct.pack(">HH", 0, 0x000B))
        if rc == RC_COMMAND_CODE:
            raise OSError("this card's design can only hash 1024 bytes")
        if rc:
            raise OSError(f"HashSequenceStart failed: {rc:#x}")
        try:
            while data := read(MAX_DATA):
                rc, _ = self.command(HASH_UPDATE, handle + NO_PASSWORD + struct.pack(">H", len(data)) + data, tag=0x8002)
                if rc:
                    raise OSError(f"SequenceUpdate failed: {rc:#x}")
            rc, out = self.command(HASH_COMPLETE, handle + NO_PASSWORD + struct.pack(">HI", 0, RH_NULL), tag=0x8002)
            if rc:
                raise OSError(f"SequenceComplete failed: {rc:#x}")
        except BaseException:
            self.command(FLUSH_CONTEXT, handle)
            raise
        return out[6:38]


class Session:
    """An HMAC session: proves that we know a password without sending it"""

    def __init__(self, card):
        self.card, self.mine = card, os.urandom(32)
        rc, out = card.command(START_SESSION, struct.pack(">IIH", RH_NULL, RH_NULL, 32) + self.mine +
                               bytes.fromhex("0000" "00" "0010" "000b"))
        if rc:
            raise OSError(f"StartAuthSession failed: {rc:#x}")
        self.handle, self.card_nonce = struct.unpack(">I", out[:4])[0], out[6:]

    def area(self, code, name, parameters, password=b"", attributes=1):
        """Authorization area for a command on the object with this Name"""
        self.mine = os.urandom(32)
        digest = hashlib.sha256(struct.pack(">I", code) + name + parameters).digest()
        proof = hmac.digest(password, digest + self.mine + self.card_nonce + bytes([attributes]), "sha256")
        area = (struct.pack(">IH", self.handle, 32) + self.mine + bytes([attributes]) + b"\0\x20" + proof)
        return struct.pack(">I", len(area)) + area

    def opened(self, code, out, password=b"", attributes=1):
        """Check the card's own proof. Returns the parameters of the answer."""
        size = struct.unpack(">I", out[:4])[0]
        inner, rest = out[4:4 + size], out[4 + size:]
        nonce = rest[2:34]
        digest = hashlib.sha256(struct.pack(">II", 0, code) + inner).digest()
        proof = hmac.digest(password, digest + nonce + self.mine + bytes([attributes]), "sha256")
        if rest != b"\0\x20" + nonce + bytes([attributes]) + b"\0\x20" + proof or nonce == self.card_nonce:
            raise OSError("the card's answer was changed on its way")
        self.card_nonce = nonce
        return inner


def pem(point):
    head = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    text = base64.b64encode(head + point).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "\n".join(["-----BEGIN PUBLIC KEY-----", *lines, "-----END PUBLIC KEY-----", ""])


def der(r, s):
    def integer(b):
        b = b.lstrip(b"\0")
        b = b if b and b[0] < 0x80 else b"\0" + b
        return bytes([2, len(b)]) + b
    body = integer(r) + integer(s)
    return bytes([0x30, len(body)]) + body


def openssl_accepts(point, signature, data):
    """Let OpenSSL, which knows nothing of the card, check a signature"""
    with tempfile.TemporaryDirectory() as folder:
        for name, content in (("key", pem(point).encode()), ("signature", signature), ("data", data)):
            with open(f"{folder}/{name}", "wb") as f:
                f.write(content)
        return subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{folder}/key", "-signature",
                               f"{folder}/signature", f"{folder}/data"], capture_output=True).returncode == 0


def test_keys(card, check, count=20):
    if card.command(STORAGE_STATUS)[1][:1] != bytes([UNLOCKED]):
        print("  --   signing not tested: the storage is not unlocked")
        return
    if not shutil.which("openssl"):
        print("  --   signing not tested: it needs the openssl program")
        return
    start = time.monotonic()
    first, point = card.make_key()
    ms = (time.monotonic() - start) * 1000
    second, again = card.make_key()
    card.flush(second)
    check(point == again, f"signing key made twice, the same, {ms:.0f} ms")
    # As tpm2-tools do it: save the key, load it again, prove the password with an HMAC
    saved = card.command(CONTEXT_SAVE, struct.pack(">I", first))
    card.flush(first)
    rc, loaded = card.command(CONTEXT_LOAD, saved[1])
    ok = saved[0] == rc == 0
    if ok:
        first = struct.unpack(">I", loaded)[0]
        public = card.command(READ_PUBLIC, loaded)[1]
        data = os.urandom(100)
        parameters = b"\0\x20" + hashlib.sha256(data).digest() + bytes.fromhex("0010" "8024400000070000")
        name = public[2 + public[1] + 2:][:34]
        session = Session(card)
        rc, out = card.command(SIGN, struct.pack(">I", first) + session.area(SIGN, name, parameters, attributes=0) +
                               parameters, tag=0x8002)
        ok = rc == 0
        if ok:
            out = session.opened(SIGN, out, attributes=0)
            ok = openssl_accepts(point, der(out[6:38], out[40:72]), data)
    check(ok, "key saved and loaded again, signature with an HMAC session")
    if not ok:
        return
    ok, spent, seen = True, 0, set()
    for i in range(count):
        data = os.urandom(i * 50)
        start = time.monotonic()
        r, s = card.sign(first, hashlib.sha256(data).digest())
        spent += time.monotonic() - start
        seen.add(r)
        ok &= openssl_accepts(point, der(r, s), data) and not openssl_accepts(point, der(r, s), data + b"x")
    card.flush(first)
    check(ok and len(seen) == count, f"{count} signatures accepted by OpenSSL, {spent / count * 1000:.0f} ms each")


def test(card):
    print(f"card {os.path.basename(card.path)}, link {card.text('current_link_speed')} "
          f"x{card.text('current_link_width')}")
    card.start()
    failed = 0

    def check(ok, what):
        nonlocal failed
        failed += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {what}")

    check(card.command(SELF_TEST, b"\1")[0] == 0, "self test")
    lengths = [0, 1, 3, 55, 56, 63, 64, 65, 119, 128, 1000, 1023, 1024]
    check(all(card.sha256(d) == hashlib.sha256(d).digest()
              for d in map(os.urandom, lengths)), f"SHA-256 of {len(lengths)} lengths")
    count, start = 500, time.monotonic()
    ok = True
    for i in range(count):
        data = os.urandom(i % 200)
        ok &= card.sha256(data) == hashlib.sha256(data).digest()
    ms = (time.monotonic() - start) / count * 1000
    check(ok, f"{count} random messages, {ms:.2f} ms each")
    ok = True
    for length in (0, 1, 63, 64, 65, 128, 1024, 1025, 4096, 200000):
        data = os.urandom(length)
        for largest in (1024, 1000) if length > 1000 else (1024, 64, 7):  # in pieces of several sizes
            stream = io.BytesIO(data)
            ok &= card.sha256_stream(lambda n: stream.read(min(n, largest))) == hashlib.sha256(data).digest()
    start, data = time.monotonic(), os.urandom(1 << 20)
    stream = io.BytesIO(data)
    ok &= card.sha256_stream(stream.read) == hashlib.sha256(data).digest()
    check(ok, f"long hashes in pieces, {1 / (time.monotonic() - start):.2f} MB/s")
    check(card.command(0x17F, b"")[0] == RC_COMMAND_CODE, "unknown command refused")
    rc, out = card.command(GET_CAPABILITY, struct.pack(">III", 2, 0, 100))
    codes = [c & 0x2000FFFF for c in struct.unpack(f">{len(out[9:]) // 4}I", out[9:])]
    check(rc == 0 and out[8] == len(codes) and {STARTUP, SIGN, GET_CAPABILITY, STORAGE_MAC} <= set(codes),
          f"the card lists {len(codes)} commands")
    count, start = 300, time.monotonic()
    data = b"".join(card.random(32) for _ in range(count))
    ms = (time.monotonic() - start) / count * 1000
    # Only shows gross faults; docs/noise.md has the real measurements
    ones = sum(map(int.bit_count, data)) / len(data) / 8
    blocks = {data[i:i + 8] for i in range(0, len(data), 8)}
    check(len(blocks) == count * 4 and abs(ones - 0.5) < 0.01,
          f"{len(data)} random bytes, no repeats, {ones:.1%} ones, {ms:.2f} ms per 32")
    test_keys(card, check)
    print("RESULT FAIL" if failed else "RESULT PASS")
    return failed != 0


def ask(prompt):
    text = getpass.getpass(prompt).strip().encode()
    if not 8 <= len(text) <= 64:
        sys.exit("a passphrase has 8 to 64 bytes")
    return text


def new_passphrase():
    # 20 letters and digits out of 32: 100 bits, far beyond guessing
    letters = "abcdefghijkmnpqrstuvwxyz23456789"
    made = "-".join("".join(secrets.choice(letters) for _ in range(4)) for _ in range(5))
    print("Your new passphrase. Write it down: without it the secret is lost for good.\n")
    print(f"    {made}\n")
    print("Type it to confirm, or type one of your own. Someone with a copy of the flash can")
    print("try millions of short or common ones, so make your own long.")
    first = ask("New passphrase: ")
    if first != made.encode():
        if len(first) < 16:
            sys.exit("that is neither the one above nor at least 16 characters; nothing was changed")
        if ask("Your own, again: ") != first:
            sys.exit("the two differ; nothing was changed")
    return first


def show_storage(card):
    state, copies, count, chip, status = card.storage_status()
    print(f"key storage: {STATES.get(state, state)}")
    if state in (LOCKED, UNLOCKED):
        print(f"  {copies} of 2 copies good, record {count}")
    print(f"  flash {chip >> 16:04x}:{chip & 0xFFFF:04x}, status {status:04x}")
    return state


def change_storage(card, what):
    state = show_storage(card)
    if what == "setup":
        if state != EMPTY:
            sys.exit("setup needs an empty storage; nothing was changed")
        card.storage(STORAGE_SETUP, new_passphrase())
    elif what == "change":
        if state not in (LOCKED, UNLOCKED):
            sys.exit("nothing is stored")
        old = ask("Present passphrase: ")
        card.storage(STORAGE_UNLOCK, old)
        card.storage(STORAGE_CHANGE, old, new_passphrase())
    else:
        if input("This destroys the secret and every key made from it. Type erase: ") != "erase":
            sys.exit("nothing was changed")
        card.storage(STORAGE_ERASE, raw=b"ERAS")
    show_storage(card)
    if what != "erase" and card.storage_status()[1] != 2:
        sys.exit("WARNING: only one good copy was written; unlock to try the other again")


def short_file(name):
    with open(name, "rb") as f:
        data = f.read(1025)
    if len(data) > 1024:
        sys.exit("the file is longer than 1024 bytes")
    return data


def sign_file(card, name, output):
    with open(name, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").digest()
    if os.path.exists(output):
        sys.exit(f"{output} exists already")
    handle, _ = card.make_key()
    try:
        signature = der(*card.sign(handle, digest))
    finally:
        card.flush(handle)
    with open(output, "xb") as f:
        f.write(signature)
    print(f"signature written to {output}")


def main():
    cards = find()
    if not cards:
        sys.exit("no tpm-v card on the PCIe bus")
    card = Card(cards[0])
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        with open(sys.argv[2], "rb") as f:
            card.start()
            print(card.sha256_stream(f.read).hex())
    elif len(sys.argv) == 3 and sys.argv[1] == "random" and sys.argv[2].isdecimal():
        card.start()
        left = int(sys.argv[2])
        while left > 0:
            data = card.random(min(left, 32))
            print(data.hex())
            left -= len(data)
    elif len(sys.argv) == 3 and sys.argv[1] == "mac":
        data = short_file(sys.argv[2])
        card.start()
        print(card.storage(STORAGE_MAC, data)[2:].hex())
    elif sys.argv[1:] == ["pubkey"]:
        card.start()
        handle, point = card.make_key()
        card.flush(handle)
        print(pem(point), end="")
    elif len(sys.argv) == 4 and sys.argv[1] == "sign":
        card.start()
        sign_file(card, sys.argv[2], sys.argv[3])
    elif sys.argv[1:] in (["setup"], ["change"], ["erase"]):
        card.start()
        change_storage(card, sys.argv[1])
    elif sys.argv[1:] == ["storage"]:
        card.start()
        show_storage(card)
    elif sys.argv[1:] == ["unlock"]:
        card.start()
        card.storage(STORAGE_UNLOCK, ask("Passphrase: "))
        show_storage(card)
    elif sys.argv[1:] == ["lock"]:
        card.start()
        card.storage(STORAGE_LOCK)
    elif len(sys.argv) == 1:
        sys.exit(test(card))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        sys.exit(f"error: {error}")
