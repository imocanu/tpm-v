#!/usr/bin/env python3
"""Talk to a tpm-v card over PCIe, from user space.

    sudo host/tpmv_host.py            find the card and test it
    sudo host/tpmv_host.py hash FILE  SHA-256 of a file of up to 1024 bytes
    sudo host/tpmv_host.py random N   N random bytes, in hex

Needs root: it maps the card's 4 KB window through /sys. It never enables bus
mastering, so the card cannot reach the computer's memory.
"""
import ctypes
import hashlib
import mmap
import os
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

    def wait(self, offset, mask, value, what):
        end = time.monotonic() + 2
        while self.read(offset) & mask != value:
            if time.monotonic() > end:
                raise TimeoutError(what)

    def send(self, data):
        """Send a raw TPM command and return the raw answer."""
        if len(data) > BUFFER_SIZE:
            raise ValueError("command too long")
        self.write(CTRL_REQ, 1)  # cmdReady
        self.wait(CTRL_STS, 3, 0, "the card is not ready, or has failed")
        padded = data + bytes(-len(data) % 4)
        for i, (word,) in enumerate(struct.iter_unpack("<I", padded)):
            self.write(BUFFER + 4 * i, word)
        self.write(CTRL_START, 1)
        self.wait(CTRL_START, 1, 0, "the command did not finish")
        head = self.words(12)
        size = struct.unpack(">I", head[2:6])[0]
        if not 10 <= size <= BUFFER_SIZE:
            raise OSError(f"bad answer size {size}")
        return self.words(size)[:size]

    def words(self, size):
        return b"".join(struct.pack("<I", self.read(BUFFER + i)) for i in range(0, size, 4))

    def command(self, code, parameters=b""):
        answer = self.send(struct.pack(">HII", 0x8001, 10 + len(parameters), code) + parameters)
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


def main():
    cards = find()
    if not cards:
        sys.exit("no tpm-v card on the PCIe bus")
    card = Card(cards[0])
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        with open(sys.argv[2], "rb") as f:
            data = f.read(1025)
        if len(data) > 1024:
            sys.exit("the file is longer than 1024 bytes")
        card.start()
        print(card.sha256(data).hex())
    elif len(sys.argv) == 3 and sys.argv[1] == "random" and sys.argv[2].isdecimal():
        card.start()
        left = int(sys.argv[2])
        while left > 0:
            data = card.random(min(left, 32))
            print(data.hex())
            left -= len(data)
    elif len(sys.argv) == 1:
        sys.exit(test(card))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
