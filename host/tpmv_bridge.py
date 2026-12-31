#!/usr/bin/env python3
"""Lets tpm2-tools, and other programs that use tpm2-tss, work with a tpm-v card.

    sudo host/tpmv_bridge.py          run the bridge until Ctrl+C
    host/tpmv_bridge.py client        what those programs start; needs no root

    export TPM2TOOLS_TCTI="cmd:/path/to/host/tpmv_bridge.py client"
    tpm2_getrandom --hex 16

Only the user who ran sudo, and root, can use the bridge. It passes on standard TPM
commands and refuses this project's own ones, such as erase: those stay with
sudo host/tpmv_host.py. One program is served at a time. When it ends, the keys and
sessions that it left in the card are removed. See docs/commands.md.
"""
import os
import socket
import struct
import sys

SOCKET = "/run/tpmv.sock"
LARGEST = 3968
VENDOR_BIT = 1 << 29  # set in the codes of commands that are not in the TPM standard
RC_FAILURE, RC_COMMAND_SIZE, RC_COMMAND_CODE = 0x101, 0x142, 0x143
CAP_HANDLES, FLUSH_CONTEXT, GET_CAPABILITY = 1, 0x165, 0x17A
LEFT_BEHIND = (0x80000000, 0x02000000)  # keys, sessions


def message(stream):
    """One whole command or answer, or nothing at the end of the stream"""
    head = stream.read(10)
    if len(head) < 10:
        return b""
    size = struct.unpack(">I", head[2:6])[0]
    if not 10 <= size <= LARGEST:
        raise ValueError("bad size")
    body = stream.read(size - 10)
    return head + body if len(body) == size - 10 else b""


def error(code):
    return struct.pack(">HII", 0x8001, 10, code)


def clean(card):
    for kind in LEFT_BEHIND:
        rc, out = card.command(GET_CAPABILITY, struct.pack(">III", CAP_HANDLES, kind, 100))
        if rc:
            raise OSError(f"GetCapability failed: {rc:#x}")
        for (handle,) in struct.iter_unpack(">I", out[9:]):
            card.command(FLUSH_CONTEXT, struct.pack(">I", handle))


def talk(stream, card):
    while True:
        try:
            command = message(stream)
        except ValueError:  # no telling where the next command starts
            stream.write(error(RC_COMMAND_SIZE))
            return
        if not command:
            return
        if struct.unpack(">I", command[6:10])[0] & VENDOR_BIT:
            answer = error(RC_COMMAND_CODE)
        else:
            try:
                answer = card.send(command)
            except OSError:  # the program waits for an answer, whatever happened
                stream.write(error(RC_FAILURE))
                stream.flush()
                raise
        stream.write(answer)
        stream.flush()


def serve_one(connection, open_card):
    """Serve one program until it ends. The card is only taken for that long."""
    try:
        with connection, connection.makefile("rwb") as stream:
            serve_stream(stream, open_card)
    except (BrokenPipeError, ConnectionResetError):
        pass  # the program ended without waiting for its answer; noticed when closing


def serve_stream(stream, open_card):
    card = None
    try:
        card = open_card()
        card.start()
        talk(stream, card)
    except (BrokenPipeError, ConnectionResetError):
        pass  # the program was stopped
    except OSError as problem:
        print(f"error: {problem}", file=sys.stderr, flush=True)
        try:
            if message(stream):  # tell the program when it asks for something
                stream.write(error(RC_FAILURE))
                stream.flush()
        except (OSError, ValueError):
            pass
    finally:
        if card:
            try:
                clean(card)
            except OSError as problem:
                print(f"error: {problem}", file=sys.stderr, flush=True)
            card.close()


def listen(path, owner=None):
    listener = socket.socket(socket.AF_UNIX)
    if os.path.exists(path):
        with socket.socket(socket.AF_UNIX) as other:
            try:
                other.connect(path)
            except ConnectionRefusedError:
                os.unlink(path)  # left by a bridge that was killed
            else:
                raise OSError("a bridge is running already")
    old = os.umask(0o177)  # nobody else, from the first moment
    try:
        listener.bind(path)
    finally:
        os.umask(old)
    if owner is not None:
        os.chown(path, owner, -1)
    listener.listen()
    return listener


def bridge():
    sys.dont_write_bytecode = True  # no files of root's in this folder
    import tpmv_host

    def open_card():
        cards = tpmv_host.find()
        if not cards:
            raise OSError("no tpm-v card on the PCIe bus")
        return tpmv_host.Card(cards[0])

    open_card().close()  # say now if there is a problem
    user = os.environ.get("SUDO_UID")
    with listen(SOCKET, int(user) if user else None) as listener:
        print("The bridge is running. Ctrl+C ends it. In another terminal:\n\n"
              f'    export TPM2TOOLS_TCTI="cmd:{os.path.abspath(__file__)} client"\n', flush=True)
        try:
            while True:
                serve_one(listener.accept()[0], open_card)
        except KeyboardInterrupt:
            print()
        finally:
            os.unlink(SOCKET)


def client(path=SOCKET):
    with socket.socket(socket.AF_UNIX) as s:
        try:
            s.connect(path)
        except OSError as problem:
            sys.exit(f"error: no tpm-v bridge at {path} ({problem.strerror}); start it with sudo tpmv_bridge.py")
        with s.makefile("rwb") as stream:
            while command := message(sys.stdin.buffer):
                stream.write(command)
                stream.flush()
                answer = message(stream)
                if not answer:
                    sys.exit("error: the tpm-v bridge has stopped")
                sys.stdout.buffer.write(answer)
                sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        if len(sys.argv) == 1:
            bridge()
        elif sys.argv[1] == "client" and len(sys.argv) in (2, 3):
            client(*sys.argv[2:])  # another socket, for tests
        else:
            sys.exit(__doc__)
    except (OSError, ValueError) as problem:
        sys.exit(f"error: {problem}")
