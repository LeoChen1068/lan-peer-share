"""Run one index and two peers with an isolated sample and working directory."""

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack

BIN = Path(__file__).resolve().parents[1] / "build"
GROUP = "239.255.46.2"


def start(stack, command, cwd, name, ready):
    log = cwd / (name + ".log")
    output = stack.enter_context(log.open("w"))
    proc = stack.enter_context(subprocess.Popen(
        ["stdbuf", "-oL", *command], cwd=cwd, stdin=subprocess.PIPE,
        stdout=output, stderr=subprocess.STDOUT,
    ))
    stack.callback(proc.kill)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and proc.poll() is None:
        if ready in log.read_text():
            return
        time.sleep(0.05)
    raise RuntimeError(f"{name} failed to start:\n{log.read_text()}")


def main():
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as services:
        work = Path(tmp)
        sender = work / "sender"
        receiver = work / "receiver"
        sender.mkdir()
        receiver.mkdir()
        sample = sender / "sample.bin"
        sample.write_bytes(os.urandom(600 * 1024))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("", 0))
            port = str(sock.getsockname()[1])

        start(services, [BIN / "index-server", GROUP, port], work,
              "index", "Listening on multicast group")
        start(services, [BIN / "peer", sender, GROUP, port], work,
              "sender", "Peer server listening")
        result = subprocess.run(
            [BIN / "peer", receiver, GROUP, port], cwd=receiver,
            input="1\n2\n1\n3\n", text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20,
        )
        received = receiver / "DOWNLOADS" / sample.name
        if result.returncode or not received.is_file():
            raise RuntimeError(f"Transfer failed:\n{result.stdout}")
        expected = hashlib.sha256(sample.read_bytes()).hexdigest()
        actual = hashlib.sha256(received.read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(f"SHA-256 mismatch: {expected} != {actual}")
        print(f"Transferred {received.stat().st_size} bytes in two chunks.")
        print(f"Source SHA-256:   {expected}\nReceived SHA-256: {actual}")


if __name__ == "__main__":
    main()
