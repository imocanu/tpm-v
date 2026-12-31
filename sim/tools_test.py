"""Runs the real tpm2-tools through the bridge (host/tpmv_bridge.py), against the firmware
on this computer (fake_card.c). scripts/test_tools.sh starts it. With --card in place of
the program it uses the card behind a running bridge, whose storage must be unlocked."""
import contextlib
import io
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [here + "/../host"]
import tpmv_bridge as bridge
import tpmv_host as host

REAL = sys.argv[1] == "--card"
seen = set()


class FakeCard(host.Card):
    opened = 0

    def __init__(self):
        self.process = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.broken = False

    def send(self, data, seconds=2):
        if self.broken:
            raise OSError("broken for a test")
        seen.add(int.from_bytes(data[6:10], "big"))
        self.process.stdin.write(data.hex().encode() + b"\n")
        self.process.stdin.flush()
        return bytes.fromhex(self.process.stdout.readline().decode())

    def open(self):
        self.opened += 1
        return self

    def close(self):  # the next program gets the same card
        self.opened -= 1


def serve(listener):
    while True:
        bridge.serve_one(listener.accept()[0], card.open)


with tempfile.TemporaryDirectory() as folder:
    path = bridge.SOCKET
    if not REAL:
        card, path = FakeCard(), f"{folder}/card"
        listener = bridge.listen(path)
        assert os.stat(path).st_mode & 0o777 == 0o600, "others can use the bridge"
        threading.Thread(target=serve, args=(listener,), daemon=True).start()
    os.environ["TPM2TOOLS_TCTI"] = f"cmd:{here}/../host/tpmv_bridge.py client {path}"
    os.chdir(folder)

    def tool(line, wrong=None):
        done = subprocess.run(line.split(), capture_output=True, timeout=30)
        errors = done.stderr.decode()
        if wrong:
            assert done.returncode != 0 and wrong in errors, f"{line}: {errors}"
        else:
            assert done.returncode == 0 and "ERROR" not in errors, f"{line}: {errors}"
        print(f"  ok   {line}" + (" (refused)" if wrong else ""))
        return done.stdout.decode()

    def file(name, content=None):
        with open(name, "rb" if content is None else "wb") as f:
            return f.read() if content is None else f.write(content)

    def openssl(key, signature, data):
        return subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature", signature, data],
                              capture_output=True).returncode == 0

    tool("tpm2_startup -c")
    tool("tpm2_selftest -f")
    assert "success" in tool("tpm2_gettestresult")
    listed = tool("tpm2_getcap commands")
    assert "TPM2_CC_Sign:" in listed and "TPM2_CC_StartAuthSession:" in listed
    fixed = tool("tpm2_getcap properties-fixed")
    assert '"TPMV"' in fixed and '"tpm-"' in fixed
    for what in ("properties-variable", "algorithms", "ecc-curves", "pcrs", "handles-permanent", "handles-pcr",
                 "handles-persistent", "handles-nv-index", "handles-saved-session"):
        tool(f"tpm2_getcap {what}")
    assert len(tool("tpm2_getrandom --hex 32").strip()) == 64

    file("message", b"hello from the host\n" * 20)
    KEY = ("tpm2_createprimary -Q -C o -g sha256 -G ecc256:ecdsa-sha256:null "
           "-a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign")
    if not REAL:
        tool(f"{KEY} -c key.ctx", "0x14A")  # nothing stored
        card.storage(host.STORAGE_SETUP, b"a passphrase")
    pems = []
    for password in ("", "secret"):
        p = f" -p {password}" if password else ""
        tool(f"{KEY}{p} -c key.ctx")
        tool("tpm2_readpublic -Q -c key.ctx -f pem -o key.pem")
        pems.append(file("key.pem"))
        tool(f"tpm2_sign -Q -c key.ctx{p} -g sha256 -f plain -o signature message")
        assert openssl("key.pem", "signature", "message") and not openssl("key.pem", "signature", "key.pem")
        digest = subprocess.run(["openssl", "dgst", "-sha256", "-binary", "message"], capture_output=True).stdout
        file("digest", digest)
        tool(f"tpm2_sign -Q -c key.ctx{p} -g sha256 -s ecdsa -d -f plain -o signature2 digest")
        assert openssl("key.pem", "signature2", "message")
    assert pems[0] == pems[1], "the password must not change the key"
    tool("tpm2_sign -Q -c key.ctx -p wrong -g sha256 -f plain -o no message", "0x9A2")
    assert tool("tpm2_getcap handles-transient") == "" == tool("tpm2_getcap handles-loaded-session")
    tool("tpm2_hash -Q -C o -g sha256 -o hash -t ticket message")
    assert file("hash") == digest
    file("large", os.urandom(300001))
    digest = subprocess.run(["openssl", "dgst", "-sha256", "-binary", "large"], capture_output=True).stdout
    tool("tpm2_hash -Q -C o -g sha256 -o hash -t ticket large")
    assert file("hash") == digest
    tool("tpm2_sign -Q -c key.ctx -p secret -g sha256 -f plain -o signature large")
    assert openssl("key.pem", "signature", "large")
    if not REAL:
        card.storage(host.STORAGE_LOCK)
        tool("tpm2_readpublic -Q -c key.ctx", "0x1DF")  # a context does not outlive a lock
        card.storage(host.STORAGE_UNLOCK, b"a passphrase")

    # ---- the bridge itself
    def connect():
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(5)
        s.connect(path)
        return s, s.makefile("rwb")

    def ask(stream, code, parameters=b"", tag=0x8001):
        stream.write(struct.pack(">HII", tag, 10 + len(parameters), code) + parameters)
        stream.flush()
        return bridge.message(stream)[6:]

    def make_key(stream):
        area = bytes.fromhex("40000001") + host.NO_PASSWORD + bytes.fromhex("000400000000") + \
            struct.pack(">H", len(host.KEY_TEMPLATE)) + host.KEY_TEMPLATE + bytes(6)
        return ask(stream, 0x131, area, 0x8002)[:4]

    s, stream = connect()
    # The word that would erase, if it got through. Never sent to a real card.
    word = b"none" if REAL else b"ERAS"
    for code in range(0x20000000, 0x20000009):
        assert ask(stream, code, word) == b"\0\0\1\x43", "one of the project's own commands got through"
    assert ask(stream, 0x17B, b"\0\x08")[:4] == bytes(4), "nothing works after a refused command"
    assert [make_key(stream) for _ in range(4)] == [bytes(4)] * 3 + [b"\0\0\x09\2"]
    assert ask(stream, 0x176, bytes.fromhex("4000000740000007" "0010") + bytes(16) + bytes.fromhex("0000000010000b"))[:4] == bytes(4)
    stream.close(), s.close()  # leaves three keys and a session
    s, stream = connect()
    for kind in (0x80000000, 0x02000000):
        assert ask(stream, 0x17A, struct.pack(">III", 1, kind, 9))[-4:] == bytes(4), "something left in the card"
    stream.close(), s.close()
    for junk in (b"\x80\1\0\0", b"\x80\1\0\0\0\x20\0\0\1\x7b"):  # ends in the middle of a command
        s, stream = connect()
        stream.write(junk)
        stream.close(), s.close()
    for size in (0, 9, 3969, 0xFFFFFFFF):
        s, stream = connect()
        stream.write(struct.pack(">HII", 0x8001, size, 0x17B))
        stream.flush()
        assert stream.read() == bridge.error(0x142), "size"
        stream.close(), s.close()
    # A long command and a program that does not wait for its answer
    s, stream = connect()
    assert ask(stream, 0x17D, b"\4\0" + bytes(1024) + bytes.fromhex("000b40000007"))[:4] == bytes(4)
    stream.write(struct.pack(">HIIH", 0x8001, 12, 0x17B, 32))
    stream.close(), s.close()
    tool("tpm2_getrandom --hex 8")
    if not REAL:
        try:
            bridge.listen(path)
            raise AssertionError("two bridges")
        except OSError as error:
            assert "running already" in str(error)
        card.broken = True
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            tool("tpm2_getrandom --hex 8", "0x101")
        assert "broken for a test" in errors.getvalue()
        card.broken = False
        # The card fails while a program is at work
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            s, stream = connect()
            assert ask(stream, 0x17B, b"\0\1")[:4] == bytes(4)
            card.broken = True
            assert ask(stream, 0x17B, b"\0\1") == b"\0\0\1\1"
            assert ask(stream, 0x17B, b"\0\1") == b"\0\0\1\1"
            stream.close(), s.close()
            s, stream = connect()  # served once the former is done
            card.broken = False
            ask(stream, 0x17B, b"\0\1")
            stream.close(), s.close()
        assert "broken for a test" in errors.getvalue()

        # Only one program at a time gets the card: files in place of its registers
        os.mkdir("sys")
        file("sys/enable", b"1")
        registers = bytearray(4096)
        struct.pack_into("<I", registers, host.INTF_ID, host.CRB_ID)
        struct.pack_into("<I", registers, host.LOC_STS, 1)
        file("sys/resource0", registers)
        first = host.Card("sys")
        host.Card.take.__defaults__ = (0.1,)
        try:
            host.Card("sys")
            raise AssertionError("two programs with one card")
        except OSError as error:
            assert "another program" in str(error)
        host.Card.take.__defaults__ = (5,)
        threading.Timer(0.2, first.close).start()
        host.Card("sys").close()
        host.Card("sys").close()

        os.environ["TPM2TOOLS_TCTI"] += "x"
        tool("tpm2_getrandom --hex 8", "no tpm-v bridge")
        os.environ["TPM2TOOLS_TCTI"] = os.environ["TPM2TOOLS_TCTI"][:-1]
    tool("tpm2_shutdown -c")
    tool("tpm2_shutdown")
    if not REAL:
        s, stream = connect()  # after the last one has been cleaned up
        ask(stream, 0x17B, b"\0\1")
        assert card.opened == 1
        listener.close()
        with bridge.listen(path):  # takes the place of one that was killed
            pass
        print("commands used:", " ".join(f"{c:#x}" for c in sorted(seen)))
        card.process.kill()
print("RESULT PASS")
sys.stdout.flush()
os._exit(0)
