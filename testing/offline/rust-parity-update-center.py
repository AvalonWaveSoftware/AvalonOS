#!/usr/bin/env python3
"""Compare current demo screens after the same actions in two PTYs."""
import codecs
import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "testing/offline/fixtures/rust-parity/update-center/demo.json"
PKG = ROOT / "overlay/usr/share/avalonos-update-center"
PALETTE = ROOT / "overlay/usr/share/AvalonOS/palette.env"
WIDTH, HEIGHT = 200, 60


class TerminalScreen:
    """Track text and cursor operations in incremental UTF-8/VT output."""

    def __init__(self, width=WIDTH, height=HEIGHT):
        self.width, self.height = width, height
        self.rows = [[" "] * width for _ in range(height)]
        self.x = self.y = 0
        self.saved = (0, 0)
        self.state, self.sequence = "text", ""
        self.wrap_pending = False
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def snapshot(self):
        return "\n".join("".join(row).rstrip() for row in self.rows)

    def feed(self, data):
        for char in self.decoder.decode(data):
            self._character(char)

    def _linefeed(self):
        if self.y == self.height - 1:
            self.rows.pop(0)
            self.rows.append([" "] * self.width)
        else:
            self.y += 1
        self.wrap_pending = False

    def _character(self, char):
        if self.state == "osc":
            if char == "\a":
                self.state = "text"
            elif char == "\x1b":
                self.state = "osc-escape"
            return
        if self.state == "osc-escape":
            self.state = "text" if char == "\\" else "osc"
            return
        if self.state == "charset":
            self.state = "text"
            return
        if self.state == "escape":
            self.state = "text"
            if char == "[":
                self.state, self.sequence = "csi", ""
            elif char == "]":
                self.state = "osc"
            elif char in "()*+":
                self.state = "charset"
            elif char == "7":
                self.saved = (self.x, self.y)
            elif char == "8":
                self.x, self.y = self.saved
            return
        if self.state == "csi":
            if "@" <= char <= "~":
                self._csi(char, self.sequence)
                self.state = "text"
            else:
                self.sequence += char
            return
        if char == "\x1b":
            self.state = "escape"
        elif char == "\r":
            self.x, self.wrap_pending = 0, False
        elif char == "\n":
            self._linefeed()
        elif char == "\b":
            self.x, self.wrap_pending = max(0, self.x - 1), False
        elif char == "\t":
            self.x = min(self.width - 1, ((self.x // 8) + 1) * 8)
        elif char >= " " and not ("\x7f" <= char <= "\x9f"):
            if unicodedata.combining(char):
                if self.x > 0:
                    self.rows[self.y][self.x - 1] += char
                return
            if self.wrap_pending:
                self.x = 0
                self._linefeed()
            self.rows[self.y][self.x] = char
            size = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
            if size == 2 and self.x + 1 < self.width:
                self.rows[self.y][self.x + 1] = " "
            self.x += size
            if self.x >= self.width:
                self.x = self.width - 1
                self.wrap_pending = True

    def _csi(self, command, raw):
        private = raw.startswith("?")
        parts = raw.lstrip("?<>=!").split(";")

        def param(index, default=1):
            try:
                return int(parts[index]) or default
            except (IndexError, ValueError):
                return default

        n = param(0)
        if command in "Hf":
            self.y = min(self.height - 1, max(0, n - 1))
            self.x = min(self.width - 1, max(0, param(1) - 1))
        elif command == "G":
            self.x = min(self.width - 1, max(0, n - 1))
        elif command == "d":
            self.y = min(self.height - 1, max(0, n - 1))
        elif command == "A":
            self.y = max(0, self.y - n)
        elif command == "B":
            self.y = min(self.height - 1, self.y + n)
        elif command == "C":
            self.x = min(self.width - 1, self.x + n)
        elif command == "D":
            self.x = max(0, self.x - n)
        elif command == "E":
            self.y, self.x = min(self.height - 1, self.y + n), 0
        elif command == "F":
            self.y, self.x = max(0, self.y - n), 0
        elif command == "J":
            mode = param(0, 0)
            if mode in (2, 3):
                self.rows = [[" "] * self.width for _ in range(self.height)]
            elif mode == 0:
                self.rows[self.y][self.x:] = [" "] * (self.width - self.x)
                for y in range(self.y + 1, self.height):
                    self.rows[y] = [" "] * self.width
            elif mode == 1:
                self.rows[self.y][:self.x + 1] = [" "] * (self.x + 1)
                for y in range(self.y):
                    self.rows[y] = [" "] * self.width
        elif command == "K":
            mode = param(0, 0)
            start, end = (0, self.width) if mode == 2 else ((0, self.x + 1) if mode == 1 else (self.x, self.width))
            self.rows[self.y][start:end] = [" "] * (end - start)
        elif command == "X":
            end = min(self.width, self.x + n)
            self.rows[self.y][self.x:end] = [" "] * (end - self.x)
        elif command == "P":
            row = self.rows[self.y]
            self.rows[self.y] = (row[:self.x] + row[min(self.width, self.x + n):] + [" "] * n)[:self.width]
        elif command == "@":
            row = self.rows[self.y]
            self.rows[self.y] = (row[:self.x] + [" "] * n + row[self.x:])[:self.width]
        elif command == "s":
            self.saved = (self.x, self.y)
        elif command == "u":
            self.x, self.y = self.saved
        elif command == "h" and private and "1049" in parts:
            self.rows = [[" "] * self.width for _ in range(self.height)]
            self.x = self.y = 0
        if command not in ("m", "h", "l"):
            self.wrap_pending = False

    def click(self, label, top_only=False):
        """Build an SGR mouse click at a visible label's position."""
        for y, row in enumerate(self.rows):
            if top_only and y > 5:
                break
            x = "".join(row).find(label)
            if x >= 0:
                return f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode()
        raise AssertionError(f"cannot find visible button/tab {label!r}")


def matches(screen, case):
    return (all(text in screen for text in case["expect"])
            and all(text not in screen for text in case.get("absent", [])))


def capture(argv, cases):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", HEIGHT, WIDTH, 0, 0))
    env = dict(os.environ, TERM="xterm-256color", PYTHONPATH=str(PKG),
               AVALONOS_TEST_HOOKS="1", AVALONOS_PALETTE_ENV=str(PALETTE),
               PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                                start_new_session=True)
    except OSError:
        os.close(master)
        os.close(slave)
        raise
    screen = TerminalScreen()
    try:
        checkpoints = []
        for index, case in enumerate(cases):
            action = case.get("click")
            if action:
                try:
                    click = screen.click(action, top_only=action == "Flatpak")
                except AssertionError as exc:
                    raise AssertionError(f"{case['name']}: {exc}") from exc
                os.write(master, click)
            elif case["keys"]:
                os.write(master, case["keys"].encode())
            started = time.monotonic()
            deadline = started + 15
            while time.monotonic() < deadline:
                readable, _, _ = select.select([master], [], [], 0.1)
                if readable:
                    try:
                        screen.feed(os.read(master, 65536))
                    except OSError:
                        break
                if time.monotonic() - started >= 0.3 and matches(screen.snapshot(), case):
                    break
                if proc.poll() is not None:
                    break
            snapshot = screen.snapshot()
            checkpoints.append(snapshot)
            if not matches(snapshot, case):
                # Later keys depend on this state; do not drive a stale screen.
                checkpoints.extend([""] * (len(cases) - index - 1))
                break
        return checkpoints, proc.poll()
    finally:
        if proc.poll() is None:
            try:
                os.write(master, b"q")
                proc.wait(timeout=4)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait(timeout=5)
        os.close(master)
        os.close(slave)


def has_test_hooks(path):
    try:
        return b"AVALONOS_TEST_HOOKS" in path.read_bytes()
    except OSError:
        return False


def resolve_binary():
    name = "avalonos-software-center"
    bin_dir = os.environ.get("AVALONOS_RS_BIN_DIR")
    if bin_dir:
        return Path(bin_dir) / name
    return ROOT / "rust/target/release" / name


def main():
    negative = len(sys.argv) == 2 and sys.argv[1] == "--negative-control"
    if len(sys.argv) > 1 and not negative:
        print("usage: rust-parity-update-center.sh [--negative-control]", file=sys.stderr)
        return 2
    cases = json.loads(FIXTURE.read_text())
    binary = resolve_binary()
    if os.environ.get("AVALONOS_RS_BIN_DIR"):
        if not (binary.is_file() and os.access(binary, os.X_OK) and has_test_hooks(binary)):
            print("FAIL launch or interaction: {} is missing, not executable, or lacks AVALONOS_TEST_HOOKS".format(binary))
            print("0 pass / 1 fail")
            return 1
    python = [sys.executable, "-c", "from avalonos_update_center.main import main; raise SystemExit(main(['--demo']))"]
    try:
        old, _ = capture(python, cases)
        # The renamed product retains the demo behavior but has a new title.
        rust_cases = [dict(case, expect=[text.replace("AvalonOS Update Center",
                       "AvalonOS Software Center") for text in case["expect"]])
                      for case in cases]
        new, _ = capture([str(binary), "--demo"], rust_cases)
    except (OSError, AssertionError) as exc:
        print("FAIL launch or interaction: {}".format(exc))
        print("0 pass / 1 fail")
        return 1
    failures = 0
    for case, rust_case, left, right in zip(cases, rust_cases, old, new):
        if not matches(left, case) or not matches(right, rust_case):
            failures += 1
            print("FAIL {}: Python missing {}; Rust missing {}; Python unexpected {}; Rust unexpected {}".format(
                case["name"], [s for s in case["expect"] if s not in left],
                [s for s in rust_case["expect"] if s not in right],
                [s for s in case.get("absent", []) if s in left],
                [s for s in case.get("absent", []) if s in right]))
        else:
            print("PASS " + case["name"])
    print("{} pass / {} fail".format(len(cases) - failures, failures))
    if failures:
        return 1
    if negative:
        changed = dict(rust_cases[0], expect=rust_cases[0]["expect"] + ["__deliberately_absent_fixture__"])
        detected = not matches(new[0], changed)
        print(("PASS" if detected else "FAIL") + " negative control detected fixture perturbation")
        return 0 if detected else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
