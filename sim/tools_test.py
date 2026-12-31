"""Runs the real tpm2-tools against the firmware on this computer (fake_card.c).
scripts/test_tools.sh starts it. With --relay SOCKET it is the program that tpm2-tools
itself starts, and passes commands on."""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading


def message(read):
    head = read(10)
    if len(head) < 10:
        return b""
    return head + read(struct.unpack(">I", head[2:6])[0] - 10)


if sys.argv[1] == "--relay":
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(sys.argv[2])
        stream = s.makefile("rwb")
        while command := message(sys.stdin.buffer.read):
            stream.write(command)
            stream.flush()
            sys.stdout.buffer.write(message(stream.read))
            sys.stdout.buffer.flush()
    sys.exit()

card = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
seen = set()


def firmware(data):
    card.stdin.write(data.hex().encode() + b"\n")
    card.stdin.flush()
    seen.add(int.from_bytes(data[6:10], "big"))
    return bytes.fromhex(card.stdout.readline().decode())


def text(t):
    return struct.pack(">H", len(t)) + t


def own(code, parameters=b""):  # this project's commands, which the tools do not know
    answer = firmware(struct.pack(">HII", 0x8001, 10 + len(parameters), code) + parameters)
    assert answer[6:10] == bytes(4), answer.hex()


def serve(listener):
    while True:
        with listener.accept()[0] as s:
            stream = s.makefile("rwb")
            while command := message(stream.read):
                stream.write(firmware(command))
                stream.flush()


with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as listener:
    listener.bind(f"{folder}/card")
    listener.listen()
    threading.Thread(target=serve, args=(listener,), daemon=True).start()
    os.environ["TPM2TOOLS_TCTI"] = f"cmd:{sys.executable} -B {os.path.abspath(__file__)} --relay {folder}/card"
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
    tool(f"{KEY} -c key.ctx", "0x14A")  # nothing stored
    own(0x20000002, text(b"a passphrase"))
    pems = []
    for password in ("", "secret"):
        p = f" -p {password}" if password else ""
        tool(f"{KEY}{p} -c key.ctx")
        tool("tpm2_readpublic -Q -c key.ctx -f pem -o key.pem")
        pems.append(file("key.pem"))
        tool(f"tpm2_sign -Q -c key.ctx{p} -g sha256 -f plain -o signature message")
        tool("tpm2_flushcontext -t")  # the tools leave their keys in the card, which has room for three
        assert openssl("key.pem", "signature", "message") and not openssl("key.pem", "signature", "key.pem")
        digest = subprocess.run(["openssl", "dgst", "-sha256", "-binary", "message"], capture_output=True).stdout
        file("digest", digest)
        tool(f"tpm2_sign -Q -c key.ctx{p} -g sha256 -s ecdsa -d -f plain -o signature2 digest")
        assert openssl("key.pem", "signature2", "message")
        tool("tpm2_flushcontext -t")
    assert pems[0] == pems[1], "the password must not change the key"
    tool("tpm2_sign -Q -c key.ctx -p wrong -g sha256 -f plain -o no message", "0x9A2")
    tool("tpm2_flushcontext -t")
    assert tool("tpm2_getcap handles-transient") == "" == tool("tpm2_getcap handles-loaded-session")
    tool("tpm2_hash -Q -C o -g sha256 -o hash -t ticket message")
    assert file("hash") == digest
    own(0x20000005)
    tool("tpm2_readpublic -Q -c key.ctx", "0x1DF")  # a context does not outlive a lock
    tool("tpm2_shutdown -c")
    tool("tpm2_shutdown")
print("commands used by the tools:", " ".join(f"{c:#x}" for c in sorted(seen)))
print("RESULT PASS")
card.kill()
