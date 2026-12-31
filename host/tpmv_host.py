#!/usr/bin/env python3
"""Talk to a tpm-v card over PCIe, from user space.

    sudo host/tpmv_host.py            find the card and test it
    sudo host/tpmv_host.py hash FILE  SHA-256 of a file of up to 1024 bytes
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

Needs root: it maps the card's 4 KB window through /sys. It never enables bus
mastering, so the card cannot reach the computer's memory.
"""
import ctypes
import getpass
import hashlib
import mmap
import os
import secrets
import struct
import sys
import time

VENDOR, DEVICE, SUBSYSTEM = 0x10EE, 0x7021, 0x7470
LOC_CTRL, LOC_STS, INTF_ID = 0x08, 0x0C, 0x30
CTRL_REQ, CTRL_STS, CTRL_START, BUFFER = 0x40, 0x44, 0x4C, 0x80
BUFFER_SIZE = 3968
CRB_ID = 0x00025811

STARTUP, SELF_TEST, HASH, GET_RANDOM = 0x144, 0x143, 0x17D, 0x17B
RC_INITIALIZE, RC_COMMAND_CODE = 0x100, 0x143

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
        fd = os.open(f"{path}/resource0", os.O_RDWR | os.O_SYNC)
        self.map = mmap.mmap(fd, 4096)
        os.close(fd)
        # 32-bit accesses only; Python's own slicing would use any size
        self.reg = (ctypes.c_uint32 * 1024).from_buffer(self.map)
        if self.read(INTF_ID) != CRB_ID:
            raise OSError(f"unexpected interface ID {self.read(INTF_ID):#010x}")
        self.write(LOC_CTRL, 1)
        if not self.read(LOC_STS) & 1:
            raise OSError("the card did not grant access")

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

    def command(self, code, parameters=b"", seconds=2):
        answer = self.send(struct.pack(">HII", 0x8001, 10 + len(parameters), code) + parameters,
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

    def sha256(self, data):
        rc, out = self.command(HASH, struct.pack(">H", len(data)) + data +
                               struct.pack(">HI", 0x000B, 0x40000007))
        if rc:
            raise OSError(f"Hash failed: {rc:#x}")
        return out[2:34]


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
    check(card.command(0x17F, b"")[0] == RC_COMMAND_CODE, "unknown command refused")
    count, start = 300, time.monotonic()
    data = b"".join(card.random(32) for _ in range(count))
    ms = (time.monotonic() - start) / count * 1000
    # Only shows gross faults; docs/noise.md has the real measurements
    ones = sum(map(int.bit_count, data)) / len(data) / 8
    blocks = {data[i:i + 8] for i in range(0, len(data), 8)}
    check(len(blocks) == count * 4 and abs(ones - 0.5) < 0.01,
          f"{len(data)} random bytes, no repeats, {ones:.1%} ones, {ms:.2f} ms per 32")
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


def main():
    cards = find()
    if not cards:
        sys.exit("no tpm-v card on the PCIe bus")
    card = Card(cards[0])
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        data = short_file(sys.argv[2])
        card.start()
        print(card.sha256(data).hex())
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
