#!/usr/bin/env python3
"""Exercise the demo in a PTY, including terminal restoration after SIGTERM."""
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
from pathlib import Path
import time


def run(binary, stop):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 43, 137, 0, 0))
    before = termios.tcgetattr(slave)
    root = Path(__file__).resolve().parents[2]
    env = dict(os.environ, TERM="xterm-256color", AVALONOS_TEST_HOOKS="1",
               AVALONOS_PALETTE_ENV=str(root / "overlay/usr/share/AvalonOS/palette.env"))
    proc = subprocess.Popen([binary, "--demo"], stdin=slave, stdout=slave, stderr=slave,
                            env=env, start_new_session=True)
    output = bytearray()
    try:
        deadline = time.monotonic() + 8
        ready_tokens = (b"AvalonOS Software Center", b"kernel-core", b"openssl-libs", b"5 updates", b"loaded.")
        while time.monotonic() < deadline and not all(text in output for text in ready_tokens):
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    output.extend(os.read(master, 65536))
                except OSError:
                    break
            if proc.poll() is not None:
                break
        if not all(text in output for text in ready_tokens):
            raise AssertionError("demo did not display the expected update list")
        # The backend emits rows just before the load-finished notification.
        time.sleep(0.5)
        os.write(master, b" ")
        time.sleep(0.2)
        if stop == "active":
            os.write(master, b"u")
            preview_deadline = time.monotonic() + 5
            while time.monotonic() < preview_deadline and b"Continue" not in output:
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        output.extend(os.read(master, 65536))
                    except OSError:
                        break
                if proc.poll() is not None:
                    break
            if b"Continue" not in output:
                raise AssertionError("transaction preview did not open")
            os.write(master, b"\t\r")
            deadline = time.monotonic() + 8
            # Ratatui may retain the initial "Up" from "Updates loaded." and
            # emit only the changed suffix of "Upgrading" to the terminal.
            while time.monotonic() < deadline and b"grading" not in output:
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        output.extend(os.read(master, 65536))
                    except OSError:
                        break
                if proc.poll() is not None:
                    break
            if b"grading" not in output:
                raise AssertionError("transaction did not start")
            os.kill(proc.pid, signal.SIGTERM)
        elif stop != "normal":
            os.kill(proc.pid, {"term": signal.SIGTERM, "int": signal.SIGINT, "hup": signal.SIGHUP}[stop])
        else:
            os.write(master, b"q")
        if proc.wait(timeout=8) != 0:
            raise AssertionError("application exited unsuccessfully")
        after = termios.tcgetattr(slave)
        if before != after:
            raise AssertionError("terminal attributes were not restored")
        while select.select([master], [], [], 0)[0]:
            try:
                output.extend(os.read(master, 65536))
            except OSError:
                break
        if b"\x1b[?1049l" not in output or b"\x1b[?25h" not in output:
            raise AssertionError("alternate screen or cursor was not restored")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)
        os.close(slave)


def main():
    binary = sys.argv[1]
    for mode in ("normal", "term", "int", "hup", "active"):
        try:
            run(binary, mode)
        except (OSError, AssertionError, subprocess.TimeoutExpired) as exc:
            print("FAIL {}: {}".format(mode, exc))
            return 1
        print("PASS " + mode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
