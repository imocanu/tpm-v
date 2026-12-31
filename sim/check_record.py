"""Open a stored record with Python's own cryptography and repeat the card's MAC."""
import hashlib
import hmac
import struct
import sys

PASSPHRASE, ROUNDS = b"correct horse1", 3  # as in tb_host.sv and scripts/prepare.sh
log = dict(line.split() for line in open(sys.argv[1]) if line.startswith(("RECORD ", "MAC ")))
half = struct.unpack(">68H", bytes.fromhex(log["RECORD"]))
words = [half[i] | half[i + 1] << 16 for i in range(0, 68, 2)]


def prf(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def memory(w):  # as it lies in the card's memory
    return struct.pack(f"<{len(w)}I", *w)


def swap(b):  # digests are words there, first word first
    return memory(struct.unpack(">8I", b))


magic, sequence = words[:2]
salt, sealed, tag, digest = (words[i:i + 8] for i in (2, 10, 18, 26))
assert (magic, sequence) == (0x54504D31, 1), "header"
assert swap(hashlib.sha256(memory(words[:26])).digest()) == memory(digest), "digest"
key = swap(hashlib.pbkdf2_hmac("sha256", PASSPHRASE, struct.pack(">8I", *salt), ROUNDS))
assert swap(prf(swap(prf(key, b"tpm-v storage tag")), memory(words[:18]))) == memory(tag), "tag"
stream = swap(prf(key, b"tpm-v storage encrypt"))
secret = bytes(a ^ b for a, b in zip(memory(sealed), stream))
mac = prf(swap(prf(secret, b"tpm-v host mac")), b"abc")
assert mac.hex() == log["MAC"], "MAC"
print("record opened and MAC repeated by Python")
