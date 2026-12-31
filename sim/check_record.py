"""Open a stored record with Python's own cryptography and repeat what the card did."""
import hashlib
import struct
import sys

from tpm_check import check_created, check_public, open_record, prf, signature, swap, verify

PASSPHRASE, ROUNDS = b"correct horse1", 3  # as in tb_host.sv and scripts/prepare.sh
names = ("RECORD", "MAC", "CREATED", "SIGNED", "PUBLIC")
log = {w[0]: bytes.fromhex(w[1]) for w in map(str.split, open(sys.argv[1])) if len(w) == 2 and w[0] in names}


def stretch(salt):
    return hashlib.pbkdf2_hmac("sha256", PASSPHRASE, struct.pack(">8I", *salt), ROUNDS)


secret = open_record(log["RECORD"], stretch)
assert prf(swap(prf(secret, b"tpm-v host mac")), b"abc") == log["MAC"], "MAC"
print("record opened and MAC repeated by Python")
if "CREATED" in log:  # a signing key was made from the secret and used
    template = bytes.fromhex("0023000b00040472000000100018000b0003001000000000")
    _, point, _ = check_created(log["CREATED"][10:], template, secret=secret)
    print("key made again by Python")
if "SIGNED" in log:  # not when the test damages the key
    check_public(log["PUBLIC"][10:], template, point)
    assert verify(point, hashlib.sha256(b"abc").digest(), *signature(log["SIGNED"][10:])), "signature"
    print("signature verified by Python")
