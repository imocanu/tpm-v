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


def entries_of(first):  # handles in use
    out = card.command(0x17A, struct.pack(">III", 1, first, 99))[1]
    return [h for h, in struct.iter_unpack(">I", out[9:])]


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
for session, code in ((password(session=0x02000000), 0x918), (password(session=0x03000000), 0x98B), (password(nonce=b"n"), 0x98F),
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
refused(sign(0x80000000, digest, ticket=bytes.fromhex("8024400000010021") + bytes(33)), P3 | 0x20, "ticket")
refused(sign(0x80000000, digest, tail=b"\0"), 0x95, "too long")
for handle in (0x7FFFFFFF, 0x80000001, 0x80000003, 0, 0xFFFFFFFF, OWNER):
    refused(sign(handle, digest), 0x910, "handle")
    refused(public(handle), 0x910, "handle")
    refused(flush(handle), 0x1CB, "handle")
for code in (0x131, 0x15D):
    refused(card.command(code, bytes(40)), 0x125, "no authorization")
for code in (0x165, 0x173, 0x143, 0x17B, 0x20000001):
    refused(card.command(code, struct.pack(">I", 0x80000000), tag=SESSION), 0x145, "authorization")

# ---- hash tickets: the card knows its own digests again
flush(0x80000000)
assert create()[0] == 0


def hashed(data, hierarchy=OWNER):
    return card.command(0x17D, sized(data) + struct.pack(">HI", 0xB, hierarchy))


rc, out = hashed(b"abc")
proof = check.swap(check.prf(secret, b"tpm-v owner proof"))
ticket = out[34:]
assert rc == 0 and out[:34] == sized(digest) and ticket == b"\x80\x24" + check.OWNER + \
    sized(check.prf(proof, b"\x80\x24" + digest)), "hash ticket"
assert sign(0x80000000, digest, ticket=ticket)[0] == 0
refused(sign(0x80000000, bytes(32), ticket=ticket), P3 | 0x20, "ticket of another digest")
for bit in (0, 7, 100, 255):
    bad = bytearray(ticket)
    bad[8 + bit // 8] ^= 1 << bit % 8
    refused(sign(0x80000000, digest, ticket=bytes(bad)), P3 | 0x20, "damaged ticket")
refused(sign(0x80000000, digest, ticket=ticket[:2] + struct.pack(">I", 0x40000007) + ticket[6:]), P3 | 0x20, "ticket")
for data in (b"\xffTCG", b"\xffTCGxyz"):  # looks like a structure of the card's own
    assert hashed(data) == (0, sized(hashlib.sha256(data).digest()) + NULL_TICKET)
for data in (b"\xffTC", b"xffTCG"):
    assert len(hashed(data)[1]) == 34 + 8 + 32
assert hashed(b"abc", 0x40000007) == (0, sized(digest) + NULL_TICKET)
refused(hashed(b"abc", 0x4000000B), P3 | 0x04, "hierarchy")

# ---- small commands
assert card.command(0x145, b"\0\0") == card.command(0x145, b"\0\1") == (0, b"")
refused(card.command(0x145, b"\0\2"), P1 | 0x04, "Shutdown")
refused(card.command(0x145, b"\0"), P1 | 0x1A, "Shutdown")
refused(card.command(0x145, bytes(3)), 0x95, "Shutdown")
assert card.command(0x17C) == (0, bytes(6))
refused(card.command(0x17C, b"\0"), 0x95, "GetTestResult")

# ---- saved keys
for auth in (b"", b"secret"):
    for area in points:
        flush(0x80000000)
        made = create(area, auth=auth)[1]
        rc, saved = card.command(0x162, made[:4])
        assert rc == 0 and saved[8:16] == bytes.fromhex("8000000040000001")
        assert struct.unpack(">H", saved[16:18])[0] == len(saved) - 18 <= 64 + 92
        # Nothing secret in the clear
        key = check.private_key(secret, area).to_bytes(32, "big")
        assert key[:8] not in saved and key[::-1][:8] not in saved and bytes(26) not in saved[18:50]
        assert not auth or auth not in saved
        rc, loaded = card.command(0x161, saved)
        assert (rc, loaded) == (0, b"\x80\0\0\1"), "loaded beside the first"
        assert public(0x80000000) == public(0x80000001)
        rc, out = sign(0x80000001, digest, ECDSA, auth=auth)
        assert rc == 0 and check.verify(points[area], digest, *check.signature(out))
        refused(sign(0x80000001, digest, ECDSA, auth=b"wrong"), 0x9A2, "password of a loaded key")
        assert card.command(0x162, made[:4])[1][18:50] != saved[18:50], "same encryption twice"
        flush(0x80000001)
other = card.command(0x162, made[:4])[1]
refused(card.command(0x161, other[:8] + saved[8:]), P1 | 0x1F, "mixed contexts")
refused(card.command(0x161, saved[:8] + other[8:]), P1 | 0x1F, "mixed contexts")
for n in range(len(saved)):
    assert card.command(0x161, saved[:n])[0] == P1 | 0x1A, "cut context"
    bad = bytearray(saved)
    bad[n] ^= 1 << random.randrange(8)
    rc, out = card.command(0x161, bytes(bad))
    assert rc in ((P1 | 0x15, P1 | 0x1A, 0x95) if n in (16, 17) else (P1 | 0x1F,)) and not out, "damaged context"
refused(card.command(0x161, saved + b"\0"), 0x95, "too long")
for size in (0, 63, 64 + 93):
    refused(card.command(0x161, saved[:16] + sized(bytes(size))), P1 | 0x15, "size of a context")
for handle in (0x80000001, 0x80000003, 0x02000000, OWNER):
    refused(card.command(0x162, struct.pack(">I", handle)), 0x910, "context of nothing")
assert card.command(0x161, saved)[0] == card.command(0x161, saved)[0] == 0
refused(card.command(0x161, saved), 0x902, "no room")
for lock in (lambda: card.storage(host.STORAGE_LOCK), lambda: card.line("reset")):
    saved = card.command(0x162, struct.pack(">I", 0x80000000))[1]
    lock()
    refused(card.command(0x161, saved), P1 | 0x1F, "context while locked")
    refused(hashed(b"abc"), 0x148, "ticket while locked")
    card.storage(host.STORAGE_UNLOCK, b"another passphrase")
    refused(card.command(0x161, saved), P1 | 0x1F, "context from before a lock")
    assert create()[0] == 0
    refused(card.command(0x161, saved), P1 | 0x1F, "context from before a lock")
    card.command(0x162, struct.pack(">I", 0x80000000))
    refused(card.command(0x161, saved), P1 | 0x1F, "context from before a lock, others made since")

    # Forged with the keys that a careless card would use when it has none
    flush(0x80000000)
    card.storage(host.STORAGE_LOCK)
    card.storage(host.STORAGE_UNLOCK, b"another passphrase")
    body = saved[:16] + sized(bytes(32) + template() + bytes(32))
    refused(card.command(0x161, body[:-32] + check.prf(bytes(64), body[:-32])), P1 | 0x1F, "forged context")
    assert create()[0] == 0

# ---- hash sequences
def start_hash(auth=b"", algorithm=0xB, tail=b""):
    return card.command(0x186, sized(auth) + struct.pack(">H", algorithm) + tail)


def update(handle, data, auth=b"", tail=b"", session=None):
    return card.command(0x15C, struct.pack(">I", handle) + (session or password(auth)) + sized(data) + tail, tag=SESSION)


def complete(handle, data=b"", hierarchy=OWNER, auth=b"", tail=b""):
    return card.command(0x13E, struct.pack(">I", handle) + password(auth) + sized(data) +
                        struct.pack(">I", hierarchy) + tail, tag=SESSION)


def begin(auth=b""):
    rc, out = start_hash(auth)
    assert rc == 0
    return struct.unpack(">I", out)[0]


EMPTY = struct.pack(">I", 0) + bytes.fromhex("0000010000")  # answer without parameters


def hashed_answer(out, data, with_ticket=True):
    p = check.parameters(out)
    d = hashlib.sha256(data).digest()
    assert p.sized() == d, f"digest of {len(data)} bytes"
    rest = p.take(len(p.data) - p.at)
    assert rest == (b"\x80\x24" + check.OWNER + sized(check.prf(proof, b"\x80\x24" + d)) if with_ticket else NULL_TICKET)
    return d, rest


# (a key is loaded in the first place)
for n in range(400):
    data = random.randbytes(random.choice((0, 1, 3, 4, 63, 64, 65, 127, 128, 192, random.randrange(5000))))
    at, h = 0, begin()
    assert h == 0x80000001
    while at < len(data) and random.random() < 0.95:
        size = random.choice((0, 1, 63, 64, 65, 128, 1024, random.randrange(1025)))
        assert update(h, data[at:at + size]) == (0, EMPTY)
        at += size
        if random.random() < 0.2:
            assert hashed(b"abc")[1][:34] == sized(digest), "another hash in between"
    rest = data[at:at + 1024]
    hierarchy = random.choice((OWNER, 0x40000007))
    rc, out = complete(h, rest, hierarchy)
    assert rc == 0
    d, given = hashed_answer(out, data[:at + 1024], hierarchy == OWNER)
    refused(update(h, b"x"), 0x910, "finished sequence")
    if n < 20 and hierarchy == OWNER:
        assert sign(0x80000000, d, ticket=given)[0] == 0
        refused(sign(0x80000000, digest, ticket=given), P3 | 0x20, "ticket of another digest")
# Two at once, and the marker of the card's own structures cut into pieces
a, b = begin(), begin()
refused(start_hash(), 0x902, "no room for a sequence")
refused(create(), 0x902, "no room for a key")
one, two = random.randbytes(3000), random.randbytes(3000)
for at in range(0, 3000, 100):
    assert update(a, one[at:at + 100])[0] == update(b, two[at:at + 100])[0] == 0
hashed_answer(complete(b)[1], two)
hashed_answer(complete(a)[1], one)
for pieces in ((b"\xffTCG",), (b"\xff", b"TCG"), (b"", b"\xffTC", b"Gabc"), (b"\xff", b"T", b"C", b"G", b""),
               (b"\xffTCG" + bytes(1000), bytes(1000))):
    h = begin()
    for piece in pieces[:-1]:
        update(h, piece)
    hashed_answer(complete(h, pieces[-1])[1], b"".join(pieces), False)
for data in (b"\xffTC", b"x\xffTCG", b"\xffTCH", b"TCG"):
    h = begin()
    update(h, data)
    hashed_answer(complete(h)[1], data)
# Rules
refused(start_hash(b"p" * 33), P1 | 0x15, "long password")
for algorithm in (4, 0xC, 0x10):
    refused(start_hash(algorithm=algorithm), P2 | 0x03, "algorithm")
refused(start_hash(tail=b"\0"), 0x95, "too long")
for n in range(4):
    assert card.command(0x186, bytes(4)[:n])[0] == (P1 if n < 2 else P2) | 0x1A
h = begin(b"secret")
for wrong in (b"", b"x", b"secret2"):
    refused(update(h, b"a", wrong), 0x9A2, "wrong password")
    refused(complete(h, b"a", auth=wrong), 0x9A2, "wrong password")
refused(update(h, bytes(1025), b"secret"), P1 | 0x15, "too much")
refused(update(h, b"a", b"secret", tail=b"\0"), 0x95, "too long")
refused(complete(h, b"a", auth=b"secret", tail=b"\0"), 0x95, "too long")
refused(complete(h, b"a", 0x4000000B, b"secret"), P2 | 0x04, "hierarchy")
refused(public(h), 0x103, "ReadPublic of a sequence")
refused(sign(h, digest, auth=b"secret"), 0x19C, "signature with a sequence")
refused(card.command(0x162, struct.pack(">I", h)), 0x18A, "context of a sequence")
refused(update(0x80000000, b"a"), 0x189, "update of a key")
refused(complete(0x80000000, b"a"), 0x189, "end of a key")
for other in (0x80000002, 0x80000003, 0x02000000, OWNER):
    refused(update(other, b"a"), 0x910, "handle")
for code, good in ((0x15C, struct.pack(">I", h) + password(b"secret") + sized(b"abc")),
                   (0x13E, struct.pack(">I", h) + password(b"secret") + sized(b"abc") + struct.pack(">I", OWNER))):
    refused(card.command(code, good), 0x125, "no authorization")
    for n in range(len(good)):
        rc, out = card.command(code, good[:n], tag=SESSION)
        assert rc and not out, "cut command accepted"
    for length in (4 if code == 0x15C else 8, 100, 1024):  # says there is more than there is
        cut = good[:23] + struct.pack(">H", length) + good[25:]
        refused(card.command(code, cut, tag=SESSION), P1 | 0x1A, "data missing")
# With HMAC sessions. Nothing of the above changed the sequence.
s = host.Session(card)
text = sized(b"ab")
rc, out = card.command(0x15C, struct.pack(">I", h) + s.area(0x15C, b"", text, b"secret") + text, tag=SESSION)
assert rc == 0 and s.opened(0x15C, out, b"secret") == b""
text = sized(b"c") + struct.pack(">I", OWNER)
rc, out = card.command(0x13E, struct.pack(">I", h) + s.area(0x13E, b"", text, b"secret", 0) + text, tag=SESSION)
assert rc == 0 and s.opened(0x13E, out, b"secret", 0) == sized(digest) + ticket
h = begin()
assert entries_of(0x80000000) == [0x80000000, h]
assert flush(h) == (0, b"") and entries_of(0x80000000) == [0x80000000]
# They go with a lock, but work without the secret
for lock in (lambda: card.storage(host.STORAGE_LOCK), lambda: card.line("reset")):
    h = begin()
    update(h, b"abc")
    lock()
    refused(complete(h), 0x910, "sequence after a lock")
    h = begin()
    assert h == 0x80000000 and update(h, b"ab")[0] == 0
    refused(complete(h, b"c"), 0x148, "ticket while locked")
    hashed_answer(complete(h, b"c", 0x40000007)[1], b"abc", False)
    card.storage(host.STORAGE_UNLOCK, b"another passphrase")
assert create()[0] == 0

# ---- HMAC sessions
key_name = check.name(create()[1][10:][:88])
flush(0x80000001)


def start_session(nonce=bytes(16), key=0x40000007, bind=0x40000007, salt=b"", kind=0, symmetric=0x10, name=0xB, tail=b""):
    return card.command(0x176, struct.pack(">II", key, bind) + sized(nonce) + sized(salt) +
                        struct.pack(">BHH", kind, symmetric, name) + tail)


for arguments, code in (({"nonce": bytes(15)}, P1 | 0x15), ({"nonce": bytes(33)}, P1 | 0x15), ({"key": 0x80000000}, 0x18B),
                        ({"bind": 0x80000000}, 0x28B), ({"salt": b"s"}, P2 | 0x04), ({"kind": 1}, P3 | 0x04),
                        ({"kind": 3}, P3 | 0x04), ({"symmetric": 6}, P4 | 0x16), ({"name": 4}, 0x5C3),
                        ({"tail": b"\0"}, 0x95)):
    refused(start_session(**arguments), code, f"session with {arguments}")
good = struct.pack(">IIH", 0x40000007, 0x40000007, 16) + bytes(16) + bytes.fromhex("000000" "0010" "000b")
for n in range(len(good)):
    assert card.command(0x176, good[:n])[0] in (0x19A, 0x1DA, 0x2DA, 0x3DA, 0x4DA, 0x5DA), "cut session"
for size in (16, 20, 32):
    rc, out = start_session(bytes(size))
    assert rc == 0 and out[:6] == struct.pack(">IH", 0x02000000, size) and len(out) == 6 + size and any(out[6:])
    assert flush(0x02000000) == (0, b"")
refused(flush(0x02000000), 0x1CB, "session flushed twice")

assert create(auth=b"secret")[1][:4] == b"\x80\0\0\1"
session = host.Session(card)
sign_parameters = sized(digest) + NULL + NULL_TICKET


def session_sign(handle=0x80000001, password=b"secret", parameters=sign_parameters, sent=None, name=key_name,
                 attributes=1, code=0x15D):
    area = session.area(code, name, parameters, password, attributes)
    return card.command(0x15D, struct.pack(">I", handle) + area + (parameters if sent is None else sent), tag=SESSION)


for attributes in (1, 1, 1):
    rc, out = session_sign()
    assert rc == 0
    p = check.Reader(session.opened(0x15D, out, b"secret"))
    assert p.take(4) == ECDSA and check.verify(points[template()], digest, *(int.from_bytes(p.sized(), "big") for _ in "rs"))
refused(session_sign(password=b"wrong"), 0x9A2, "wrong password")
refused(session_sign(password=b""), 0x9A2, "no password")
refused(session_sign(handle=0x80000000), 0x9A2, "password of another key")
refused(session_sign(name=OWNER.to_bytes(4, "big")), 0x9A2, "other Name")
refused(session_sign(code=0x131), 0x9A2, "other command")
refused(session_sign(sent=sized(bytes(32)) + NULL + NULL_TICKET), 0x9A2, "changed digest")
for attributes in (2, 4, 0x21, 0x41, 0x81):
    refused(session_sign(attributes=attributes), 0x982, "session attributes")
# None of those cost the session. The same command a second time does not work.
area = session.area(0x15D, key_name, sign_parameters, b"secret")
again = struct.pack(">I", 0x80000001) + area + sign_parameters
rc, out = card.command(0x15D, again, tag=SESSION)
session.opened(0x15D, out, b"secret")
refused(card.command(0x15D, again, tag=SESSION), 0x9A2, "command sent again")
for n in range(len(area) * 8):
    bad = bytearray(area)
    bad[n // 8] ^= 1 << n % 8
    rc, out = card.command(0x15D, struct.pack(">I", 0x80000001) + bytes(bad) + sign_parameters, tag=SESSION)
    assert rc and not out, "damaged authorization accepted"
for handle in (0x02000001, 0x02000003, 0x02000004, 0x02FFFFFF):
    for secret_part in (sized(bytes(32)), sized(b"secret")):  # nor may one of them pass as a password
        bad = struct.pack(">IHB", handle, 0, 1) + secret_part
        refused(sign(0x80000001, digest, session=struct.pack(">I", len(bad)) + bad), 0x918, "no such session")
    refused(flush(handle), 0x1CB, "no such session")
while True:  # an HMAC that ends with a zero, sent without it
    area = session.area(0x15D, key_name, sign_parameters, b"secret")
    if area[-1] == 0:
        break
bad = area[4:-34] + sized(area[-32:-1])
refused(sign(0x80000001, digest, session=struct.pack(">I", len(bad)) + bad), 0x9A2, "short HMAC")
# A loaded key has its Name at once
saved = card.command(0x162, struct.pack(">I", 0x80000001))[1]
flush(0x80000001)
assert card.command(0x161, saved) == (0, b"\x80\0\0\1")
rc, out = session_sign()
assert rc == 0
session.opened(0x15D, out, b"secret")
two = struct.pack(">I", 2 * (len(area) - 4)) + area[4:] * 2
refused(card.command(0x15D, struct.pack(">I", 0x80000001) + two + sign_parameters, tag=SESSION), 0x144, "two sessions")
# An owner command: a key made with a session, which then ends
outside, parameters = b"xyz", sized(sized(b"") * 2) + sized(template()) + sized(b"xyz") + bytes(4)
area = session.area(0x131, check.OWNER, parameters, attributes=0)
rc, out = card.command(0x131, check.OWNER + area + parameters, tag=SESSION)
assert rc == 0 and out[:4] == b"\x80\0\0\2"
inner = session.opened(0x131, out[4:], attributes=0)
check.check_created(out[:4] + struct.pack(">I", len(inner)) + inner + bytes.fromhex("0000010000"),
                    template(), outside, secret)
refused(session_sign(), 0x918, "session has ended")
flush(0x80000002)
sessions = [host.Session(card) for _ in range(3)]
assert [s.handle for s in sessions] == [0x02000000, 0x02000001, 0x02000002] and len({s.card_nonce for s in sessions}) == 3
refused(start_session(), 0x903, "no room for a session")

# ---- what the card says about itself


def capability(what, first=0, count=127):
    rc, out = card.command(0x17A, struct.pack(">III", what, first, count))
    assert rc == 0 and out[0] in (0, 1) and out[1:5] == struct.pack(">I", what), hex(rc)
    return out[0], struct.unpack(">I", out[5:9])[0], out[9:]


def entries(what, form, first=0, count=127):
    more, n, out = capability(what, first, count)
    found = list(struct.iter_unpack(form, out))
    assert len(found) == n <= count
    return more, found


assert entries(1, ">I", 0x02000000) == (0, [(0x02000000,), (0x02000001,), (0x02000002,)])
assert entries(1, ">I", 0x80000000) == (0, [(0x80000000,), (0x80000001,)])
assert entries(1, ">I", 0x80000001) == (0, [(0x80000001,)])
assert entries(1, ">I", 0x80000000, 1) == (1, [(0x80000000,)]) and entries(1, ">I", 0x80000000, 0) == (1, [])
assert entries(1, ">I", 0x40000000) == (0, [(0x40000001,), (0x40000007,), (0x40000009,)])
for first in (0, 0x01000000, 0x03000000, 0x81000000):
    assert entries(1, ">I", first) == (0, [])
refused(card.command(0x17A, struct.pack(">III", 1, 0x90000000, 1)), P2 | 0x0B, "kind of handle")
algorithms = [(0x0B, 4), (0x18, 0x101), (0x22, 0x404), (0x23, 9)]
assert entries(0, ">HI") == (0, algorithms) and entries(0, ">HI", 0x18, 2) == (1, algorithms[1:3])
assert entries(8, ">H") == (0, [(3,)]) and entries(8, ">H", 4) == (0, [])
for what in (3, 4, 5, 7, 9):
    assert capability(what, 0x40000000 if what == 9 else 0) == (0, 0, b"")
refused(card.command(0x17A, struct.pack(">III", 5, 1, 1)), P2 | 0x04, "PCRs")
refused(card.command(0x17A, struct.pack(">III", 9, 1, 1)), P2 | 0x04, "policies")
for what in (10, 0x100, 0xFFFFFFFF):
    refused(card.command(0x17A, struct.pack(">III", what, 0, 1)), P1 | 0x04, "capability")
for n in range(12):
    assert card.command(0x17A, bytes(n))[0] == 0x9A | 0x40 | (n // 4 + 1) << 8
refused(card.command(0x17A, bytes(13)), 0x95, "too long")
more, fixed = entries(6, ">II", 0)
assert more == 0 and fixed[0] == (0x100, 0x322E3000) and all(p >> 8 == 1 for p, _ in fixed)
assert fixed == sorted(set(fixed)) and entries(6, ">II", 0x100, 3) == (1, fixed[:3])
fixed = dict(fixed)
assert fixed[0x121] == 18 + 32 + 92 + 32 and fixed[0x11E] == host.BUFFER_SIZE
more, variable = entries(6, ">II", 0x200)
variable = dict(variable)
assert more == 0 and all(p >> 8 == 2 for p in variable) and entries(6, ">II", 0x300) == (0, [])
assert [variable[p] for p in (0x203, 0x204, 0x205, 0x206, 0x207)] == [3, 0, 3, 0, 1]
more, listed = entries(2, ">I")
listed = [c for c, in listed]
codes = [c & 0x2000FFFF for c in listed]
assert more == 0 and codes == sorted(codes) and len(codes) == fixed[0x129] == fixed[0x12A] + fixed[0x12B]
# The list is true: these commands exist, and no others
for code in (*range(0x11F, 0x1A0), *range(0x20000000, 0x20000010)):
    rc = 0x143
    for tag in (NO_SESSION, SESSION):
        if code != 0x20000005:  # Lock works without parameters
            result = card.command(code, tag=tag)[0]
            rc = result if result not in (0x143, 0x145) else rc
    assert (rc != 0x143) == (code in codes) or code == 0x20000005, hex(code)
for first, count in ((0, 5), (0x145, 3), (0x17D, 1), (0x17E, 10), (0x20000003, 99)):
    wanted = [c for c in codes if c >= first]
    more, found = entries(2, ">I", first, count)
    assert [c & 0x2000FFFF for c, in found] == wanted[:count] and more == (len(wanted) > count)
card.storage(host.STORAGE_LOCK)
assert entries(1, ">I", 0x02000000) == entries(1, ">I", 0x80000000) == (0, []), "left after a lock"
card.storage(host.STORAGE_UNLOCK, b"another passphrase")
same_keys()
create()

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
    with open(names[0], "rb") as f:
        assert run("hash", names[0]) == (0, hashlib.file_digest(f, "sha256").hexdigest() + "\n")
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
assert code is False and "RESULT PASS" in text and "20 signatures accepted" in text and "HMAC session" in text, text
card.storage(host.STORAGE_LOCK)
code, text = run()
assert code is False and "signing not tested" in text
try:
    run("pubkey")
    raise AssertionError("key while locked")
except OSError as error:
    assert "locked" in str(error)
print("RESULT PASS")
