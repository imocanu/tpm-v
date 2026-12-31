"""Tests the key commands against the firmware running on the computer (fake_card.c),
then runs the host program against it. scripts/test_keys.sh starts it."""
import contextlib
import hashlib
import io
import os
import random
import struct
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [here, here + "/../host"]
import tpm_check as check
import tpmv_host as host

random.seed(1)
OWNER, NO_SESSION, SESSION = 0x40000001, 0x8001, 0x8002
PASSPHRASE = b"correct horse"
NULL_TICKET = bytes.fromhex("8024400000070000")
ECDSA, NULL = bytes.fromhex("0018000b"), bytes.fromhex("0010")


class FakeCard(host.Card):
    def __init__(self):
        self.path = "fake"
        self.process = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def text(self, name):
        return "fake"

    def line(self, text):
        self.process.stdin.write(text.encode() + b"\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline()
        assert answer.endswith(b"\n"), "the firmware crashed"
        return bytes.fromhex(answer.decode())

    def send(self, data, seconds=2):
        answer = self.line(data.hex())
        tag, size, code = struct.unpack(">HII", answer[:10])
        assert size == len(answer)
        # An error has no parameters and no session
        assert code == 0 and tag == struct.unpack(">H", data[:2])[0] or tag == NO_SESSION and size == 10 \
            or code == 0x1E
        return answer


class StoppedCard(host.Card):
    def __init__(self):
        pass

    def read(self, offset):
        return 1

    def write(self, offset, value):
        pass


try:
    StoppedCard().start()
    raise AssertionError("a stopped card was not noticed")
except OSError as error:
    assert "has stopped" in str(error)

card = FakeCard()


def sized(b):
    return struct.pack(">H", len(b)) + b


def password(p=b"", session=0x40000009, nonce=b"", attributes=1):
    area = struct.pack(">I", session) + sized(nonce) + bytes([attributes]) + sized(p)
    return struct.pack(">I", len(area)) + area


def template(scheme=ECDSA, attributes=0x00040472, x=b"", y=b"", kind=0x23, name=0xB, policy=b"",
             symmetric=0x10, curve=3, kdf=0x10):
    return (struct.pack(">HHI", kind, name, attributes) + sized(policy) + struct.pack(">H", symmetric) +
            scheme + struct.pack(">HH", curve, kdf) + sized(x) + sized(y))


def create(public=None, auth=b"", data=b"", outside=b"", pcrs=0, hierarchy=OWNER, session=None, tail=b""):
    public = template() if public is None else public
    return card.command(0x131, struct.pack(">I", hierarchy) + (password() if session is None else session) +
                        sized(sized(auth) + sized(data)) + sized(public) + sized(outside) +
                        struct.pack(">I", pcrs) + tail, tag=SESSION)


def sign(handle, digest, scheme=NULL, auth=b"", ticket=NULL_TICKET, session=None, tail=b""):
    return card.command(0x15D, struct.pack(">I", handle) + (password(auth) if session is None else session) +
                        sized(digest) + scheme + ticket + tail, tag=SESSION)


def refused(result, code, what=""):
    assert result == (code, b""), f"{what}: {result[0]:#x}, not {code:#x}"


def flush(handle):
    return card.command(0x165, struct.pack(">I", handle))


def public(handle):
    return card.command(0x173, struct.pack(">I", handle))


digest = hashlib.sha256(b"abc").digest()

# ---- without the secret there are no keys
refused(create(), 0x100, "before Startup")
card.start()
refused(create(), 0x14A, "nothing stored")
card.storage(host.STORAGE_SETUP, PASSPHRASE)
# The fake card turns a passphrase into a key with one HMAC
secret = check.open_record(card.line("flash"), lambda salt: check.prf(PASSPHRASE, check.memory(salt)))

# ---- a key and its signatures
points = {}
for public_area in (template(), template(NULL), template(x=b"\1"), template(y=b"\1"),
                    template(x=bytes(32), y=bytes(32)), template(x=b"\xff" * 32, y=b"\xee" * 32)):
    outside = os.urandom(random.randrange(65))
    rc, out = create(public_area, outside=outside)
    assert rc == 0, hex(rc)
    handle, point, _ = check.check_created(out, public_area, outside, secret)
    assert handle == 0x80000000
    rc, out = public(handle)
    assert rc == 0
    check.check_public(out, public_area, point)
    for _ in range(4):
        d = os.urandom(32)
        rc, out = sign(handle, d, ECDSA)
        r, s = check.signature(out)
        assert rc == 0 and check.verify(point, d, r, s) and not check.verify(point, digest, r, s)
    assert sign(handle, d, NULL)[0] == (0x2D2 if public_area == template(NULL) else 0)
    assert flush(handle) == (0, b"")
    refused(flush(handle), 0x1CB, "flushed twice")
    refused(public(handle), 0x910, "gone")
    refused(sign(handle, d), 0x910, "gone")
    points[public_area] = point
assert len(set(points.values())) == len(points), "each template gives its own key"


def same_keys():
    for public_area, point in points.items():
        rc, out = create(public_area)
        assert rc == 0 and check.check_created(out, public_area)[1] == point, "another key"
        flush(0x80000000)


same_keys()

# ---- the keys belong to the unlocked secret
for lock in (lambda: card.storage(host.STORAGE_LOCK), lambda: card.line("reset")):
    assert create()[0] == 0
    lock()
    refused(public(0x80000000), 0x910, "key after a lock")
    refused(sign(0x80000000, digest), 0x910, "key after a lock")
    refused(create(), 0x148, "locked")
    card.storage(host.STORAGE_UNLOCK, PASSPHRASE)
same_keys()
card.storage(host.STORAGE_CHANGE, PASSPHRASE, b"another passphrase")
card.storage(host.STORAGE_LOCK)
card.storage(host.STORAGE_UNLOCK, b"another passphrase")
same_keys()

# ---- passwords
handles = [struct.unpack(">I", create(auth=a)[1][:4])[0] for a in (b"", b"secret", b"p" * 32)]
assert handles == [0x80000000, 0x80000001, 0x80000002]
refused(create(), 0x902, "no room")
assert sign(handles[1], digest, auth=b"secret")[0] == sign(handles[2], digest, auth=b"p" * 32)[0] == 0
assert sign(handles[1], digest, auth=b"secret\0")[0] == 0  # zeros at the end do not count
for wrong in (b"", b"secreT", b"secre", b"secrets", b"\0secret", b"p" * 32):
    refused(sign(handles[1], digest, auth=wrong), 0x9A2, "wrong password")
refused(sign(handles[0], digest, auth=b"x"), 0x9A2, "wrong password")
flush(handles[1])
assert create()[1][:4] == b"\x80\0\0\1", "slot used again"
refused(sign(handles[1], digest, auth=b"secret"), 0x9A2, "password of the former key")
for h in handles:
    flush(h)

# ---- everything that is not offered
P1, P2, P3, P4 = 0x1C0, 0x2C0, 0x3C0, 0x4C0
for hierarchy in (0x4000000B, 0x4000000C, 0x40000007, 0x80000000, 0):
    refused(create(hierarchy=hierarchy), 0x185, "hierarchy")
refused(create(session=password(b"x")), 0x9A2, "owner password")
for session, code in ((password(session=0x02000000), 0x98B), (password(nonce=b"n"), 0x98F),
                      (password(attributes=0x21), 0x982), (password(b"p" * 33), 0x995),
                      (struct.pack(">I", 8) + password()[4:], 0x144),
                      (struct.pack(">I", 0xFFFFFFFF) + password()[4:], 0x144),
                      (struct.pack(">I", 0), 0x144), (struct.pack(">I", 10) + password()[4:] + b"\0", 0x144)):
    refused(create(session=session), code, "session")
refused(create(auth=b"a" * 33), P1 | 0x15, "long password")
refused(create(data=b"d"), P1 | 0x15, "sensitive data")
for area, code in ((template(kind=1), 0x0A), (template(name=0xC), 0x03), (template(policy=b"p" * 32), 0x15),
                   (template(symmetric=6), 0x16), (template(bytes.fromhex("001a000b")), 0x12),
                   (template(bytes.fromhex("0018000c")), 0x12), (template(curve=4), 0x26), (template(kdf=0x20), 0x0C),
                   (template(x=bytes(33)), 0x15), (template() + b"\0", 0x15), (template()[:-1], 0x15),
                   (b"", 0x0A), (bytes(93), 0x15)):
    refused(create(area), P2 | code, "template")
for bit in range(32):
    refused(create(template(attributes=0x00040472 ^ 1 << bit)), P2 | 0x02, "attributes")
refused(create(outside=bytes(65)), P3 | 0x15, "outside data")
refused(create(pcrs=1), P4 | 0x04, "PCRs")
refused(create(tail=b"\0"), 0x95, "too long")

assert create()[0] == 0
refused(sign(0x80000000, digest[:31]), P1 | 0x15, "short digest")
refused(sign(0x80000000, digest + b"\0"), P1 | 0x15, "long digest")
refused(sign(0x80000000, digest, bytes.fromhex("0018000c")), P2 | 0x12, "SHA-384")
refused(sign(0x80000000, digest, bytes.fromhex("001a000b")), P2 | 0x12, "other scheme")
refused(sign(0x80000000, digest, ticket=bytes.fromhex("8021400000070000")), P3 | 0x17, "wrong ticket")
refused(sign(0x80000000, digest, ticket=bytes.fromhex("8024400000010020") + bytes(32)), P3 | 0x20, "ticket")
refused(sign(0x80000000, digest, tail=b"\0"), 0x95, "too long")
for handle in (0x7FFFFFFF, 0x80000001, 0x80000003, 0, 0xFFFFFFFF, OWNER):
    refused(sign(handle, digest), 0x910, "handle")
    refused(public(handle), 0x910, "handle")
    refused(flush(handle), 0x1CB, "handle")
for code in (0x131, 0x15D):
    refused(card.command(code, bytes(40)), 0x125, "no authorization")
for code in (0x165, 0x173, 0x143, 0x17B, 0x20000001):
    refused(card.command(code, struct.pack(">I", 0x80000000), tag=SESSION), 0x145, "authorization")

# ---- commands cut short, and with damaged bytes: never a crash, never a wrong key
good_create = struct.pack(">I", OWNER) + password() + sized(sized(b"pw") + sized(b"")) + \
    sized(template()) + sized(b"out") + bytes(4)
good_sign = struct.pack(">I", 0x80000000) + password() + sized(digest) + NULL + NULL_TICKET
for code, good in ((0x131, good_create), (0x15D, good_sign)):
    for n in range(len(good)):
        rc, out = card.command(code, good[:n], tag=SESSION)
        assert rc and not out, "cut command accepted"
accepted = 0
for n in range(6000):
    code, good = random.choice(((0x131, good_create), (0x15D, good_sign)))
    bad = bytearray(good)
    for _ in range(random.choice((1, 1, 2, 5))):
        bad[random.randrange(len(bad))] = random.choice((0, 1, 0x7F, 0x80, 0xFF, random.randrange(256)))
    rc, out = card.command(code, bytes(bad), tag=SESSION)
    if rc == 0:
        accepted += 1
        if code == 0x131:
            r = check.Reader(bytes(bad)[17:])
            r.sized()
            check.check_created(out, r.sized(), r.sized())
            flush(int.from_bytes(out[:4], "big"))
        else:
            check.signature(out)
assert public(0x80000000)[0] == 0
flush(0x80000000)
print(f"key commands: everything as expected; {accepted} of 6000 damaged commands were still valid ones")


# ---- the host program
def run(*arguments):
    out = io.StringIO()
    host.find, host.Card = lambda: ["fake"], lambda path: card
    sys.argv = ["tpmv_host.py", *arguments]
    with contextlib.redirect_stdout(out):
        try:
            host.main()
        except SystemExit as stop:
            return stop.code, out.getvalue()
    return 0, out.getvalue()


with tempfile.TemporaryDirectory() as folder:
    names = [f"{folder}/{n}" for n in ("file", "signature", "key")]
    with open(names[0], "wb") as f:
        f.write(os.urandom(100000))
    assert run("sign", *names[:2]) == (0, f"signature written to {names[1]}\n")
    assert "exists already" in run("sign", *names[:2])[0]
    code, text = run("pubkey")
    with open(names[2], "w") as f:
        f.write(text)
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", names[2], "-signature", names[1], names[0]],
                   check=True, stdout=subprocess.DEVNULL)
for first in (1, 0x7F, 0x80, 0xFF):  # short and negative-looking numbers, special in DER
    for length in (1, 2, 31, 32):
        r, s = (bytes([first, *random.randbytes(n - 1)]).rjust(32, b"\0") for n in (length, 33 - length))
        parsed = subprocess.run(["openssl", "asn1parse", "-inform", "DER"], input=host.der(r, s),
                                capture_output=True, check=True).stdout.decode()
        assert [int(line.split(":")[-1], 16) for line in parsed.splitlines()[1:]] == \
            [int.from_bytes(r, "big"), int.from_bytes(s, "big")]
code, text = run()
assert code is False and "RESULT PASS" in text and "20 signatures accepted" in text, text
card.storage(host.STORAGE_LOCK)
code, text = run()
assert code is False and "signing not tested" in text
try:
    run("pubkey")
    raise AssertionError("key while locked")
except OSError as error:
    assert "locked" in str(error)
print("RESULT PASS")
