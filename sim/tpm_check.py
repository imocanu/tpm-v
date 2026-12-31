"""P-256 and the card's key derivation in plain Python, to check the card's answers."""
import hashlib
import hmac
import struct

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
OWNER = bytes.fromhex("40000001")


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def verify(public, digest, r, s):
    x, y = public
    assert x < P and y < P and (y * y - x**3 + 3 * x - B) % P == 0, "point not on the curve"
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    point = add(multiply(int.from_bytes(digest, "big") * w % N, G), multiply(r * w % N, public))
    return point is not None and point[0] % N == r


def prf(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def swap(b):  # digests lie as words in the card's memory, and are used as keys like that
    return struct.pack("<8I", *struct.unpack(">8I", b))


def memory(w):  # words as they lie in the card's memory
    return struct.pack(f"<{len(w)}I", *w)


def open_record(record, stretch):
    """The secret in a stored record of 68 half words. `stretch` turns the salt into the
    key that belongs to the passphrase."""
    half = struct.unpack(">68H", record)
    words = [half[i] | half[i + 1] << 16 for i in range(0, 68, 2)]
    salt, sealed, tag, digest = (words[i:i + 8] for i in (2, 10, 18, 26))
    assert words[0] == 0x54504D31, "header"
    assert swap(hashlib.sha256(memory(words[:26])).digest()) == memory(digest), "digest"
    key = swap(stretch(salt))
    assert swap(prf(swap(prf(key, b"tpm-v storage tag")), memory(words[:18]))) == memory(tag), "tag"
    stream = swap(prf(key, b"tpm-v storage encrypt"))
    return bytes(a ^ b for a, b in zip(memory(sealed), stream))


def private_key(secret, template):
    """The key that the card must make from its stored secret"""
    seed = swap(prf(secret, b"tpm-v owner seed"))
    out = b"".join(prf(seed, struct.pack(">I", i) + b"ECC\0" + template + struct.pack(">I", 320))
                   for i in (1, 2))
    return int.from_bytes(out[:40], "big") % N


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        self.at += n
        assert self.at <= len(self.data), "answer too short"
        return self.data[self.at - n:self.at]

    def number(self, n):
        return int.from_bytes(self.take(n), "big")

    def sized(self):
        return self.take(self.number(2))

    def end(self):
        assert self.at == len(self.data), "answer too long"


def parameters(answer):
    """Parameters of an answer with a password session, checked"""
    r = Reader(answer)
    out = r.take(r.number(4))
    assert r.take(5) == bytes.fromhex("0000010000"), "session"
    r.end()
    return Reader(out)


def name(public):
    return b"\0\x0b" + hashlib.sha256(public).digest()


def public_point(public, template):
    """The point in a TPMT_PUBLIC, whose other fields must be those of the template"""
    r = Reader(public)
    head = Reader(template)
    fixed = 18 + (2 if template[12:14] != b"\0\x10" else 0)
    assert r.take(fixed) == head.take(fixed), "public area"
    x, y = r.sized(), r.sized()
    r.end()
    assert len(x) == len(y) == 32
    return int.from_bytes(x, "big"), int.from_bytes(y, "big")


def check_created(answer, template, outside=b"", secret=None):
    """Check all of CreatePrimary's answer (after its header). Returns handle, point, name."""
    handle = int.from_bytes(answer[:4], "big")
    p = parameters(answer[4:])
    public, creation, creation_hash = p.sized(), p.sized(), p.sized()
    assert p.take(6) == b"\x80\x21" + OWNER, "ticket"
    ticket, key_name = p.sized(), p.sized()
    p.end()
    point = public_point(public, template)
    assert key_name == name(public), "name"
    assert creation == (bytes(4) + b"\0\x20" + hashlib.sha256(b"").digest() + b"\1\0\x10" +
                        2 * (b"\0\4" + OWNER) + struct.pack(">H", len(outside)) + outside), "creation data"
    assert creation_hash == hashlib.sha256(creation).digest(), "creation hash"
    if secret:
        assert multiply(private_key(secret, template), G) == point, "key not made from the secret"
        proof = swap(prf(secret, b"tpm-v owner proof"))
        assert ticket == prf(proof, b"\x80\x21" + key_name + creation_hash), "ticket value"
    return handle, point, key_name


def check_public(answer, template, point):
    r = Reader(answer)
    public, key_name, qualified = r.sized(), r.sized(), r.sized()
    r.end()
    assert public_point(public, template) == point and key_name == name(public), "public area"
    assert qualified == b"\0\x0b" + hashlib.sha256(OWNER + key_name).digest(), "qualified name"


def signature(answer):
    p = parameters(answer)
    assert p.take(4) == bytes.fromhex("0018000b"), "signature algorithm"
    r, s = p.sized(), p.sized()
    p.end()
    assert len(r) == len(s) == 32
    return int.from_bytes(r, "big"), int.from_bytes(s, "big")
