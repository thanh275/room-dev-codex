"""Run the Worker in a private PTY and restore the Terminal tab on exit."""

import errno
import json
import os
from pathlib import Path
import pty
import select
import signal
import stat
import sys
import termios
import time
import tty


QUIT_TIMEOUT = 8

# Mouse events and encodings, focus reports, paste, synchronized update, alternate
# screen, keypad, keyboard reporting, and cursor state.
RESET = b"".join(
    f"\x1b[?{mode}l".encode() for mode in (
        2026, 1049, 1047, 47, 9, 1000, 1001, 1002, 1003, 1004, 1005, 1006,
        1007, 1015, 1016, 2004, 1,
    )
) + b"\x1b>\x1b[>4;0m\x1b[=0u\x1b[0 q\x1b[?25h\x1b[0m"


def receipt(path, data):
    if path is not None:
        temp = path.with_suffix(".tmp")
        with temp.open("x", encoding="utf-8") as output:
            json.dump(data, output)
        os.replace(temp, path)


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def restore(fd, settings, title):
    # Keep the outer TTY raw until Terminal has had a chance to stop reporting.
    # TCSAFLUSH drops input reports still queued for the shell.
    try:
        write_all(fd, RESET + title)
        termios.tcdrain(fd)
        time.sleep(0.08)
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, settings)


def reset_legacy_tty(device):
    """Turn off reporting in an already idle, identity-checked pre-wrapper tab."""
    if not device.startswith("/dev/ttys") or not device.removeprefix("/dev/ttys").isalnum():
        return False
    try:
        fd = os.open(device, os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode):
                return False
            write_all(fd, RESET)
            termios.tcdrain(fd)
            time.sleep(0.08)
            termios.tcflush(fd, termios.TCIFLUSH)
        finally:
            os.close(fd)
    except (OSError, termios.error):
        return False
    return True


def run(command, title, receipt_path):
    with open("/dev/tty", "r+b", buffering=0) as terminal:
        fd = terminal.fileno()
        settings = termios.tcgetattr(fd)
        size = termios.tcgetwinsize(fd)
        changed_size = False
        request = None

        def on_signal(signum, _frame):
            nonlocal request, changed_size
            if signum == signal.SIGWINCH:
                changed_size = True
            elif signum != signal.SIGUSR1 or request is None:
                request = signum

        for signum in (signal.SIGUSR1, signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGWINCH):
            signal.signal(signum, on_signal)

        pid, master = pty.fork()
        if pid == 0:
            try:
                for signum in (signal.SIGUSR1, signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGWINCH):
                    signal.signal(signum, signal.SIG_DFL)
                termios.tcsetattr(0, termios.TCSANOW, settings)
                termios.tcsetwinsize(0, size)
                os.execv(command[0], command)
            except OSError as exc:
                os.write(2, f"Worker launch failed: {exc}\n".encode())
                os._exit(126)

        info = {"pid": os.getpid(), "tui_pid": pid, "tty": os.ttyname(0)}
        status = None
        quit_deadline = None
        quit_keys_sent = False
        pending_input = b""
        try:
            os.set_blocking(master, False)
            tty.setraw(fd)
            receipt(receipt_path, {**info, "state": "RUNNING"})
            while True:
                exited, wait_status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
                if exited and not os.WIFSTOPPED(wait_status):
                    status = wait_status
                    break
                if exited and request is None and quit_deadline is None:
                    restore(fd, settings, title)
                    os.kill(os.getpid(), signal.SIGTSTP)
                    tty.setraw(fd)
                    changed_size = True
                    os.kill(pid, signal.SIGCONT)
                if changed_size:
                    changed_size = False
                    termios.tcsetwinsize(master, termios.tcgetwinsize(fd))

                requested = request
                request = None
                if requested == signal.SIGUSR1 and quit_deadline is None:
                    quit_deadline = time.monotonic() + QUIT_TIMEOUT
                    quit_keys_sent = False
                if quit_deadline is not None and time.monotonic() >= quit_deadline:
                    requested = signal.SIGTERM
                if requested is not None and requested != signal.SIGUSR1:
                    pending_input = b""
                    os.kill(pid, requested)
                    os.kill(pid, signal.SIGCONT)
                    quit_deadline = None
                if quit_deadline is not None and not quit_keys_sent:
                    # Deliver keys only once Codex is interactive and in the
                    # foreground. Keep the regular keyboard out during shutdown.
                    if os.tcgetpgrp(master) == pid and not (
                        termios.tcgetattr(master)[3] & termios.ISIG
                    ):
                        pending_input = b"\x03\x03"
                        quit_keys_sent = True

                inputs = [master] if quit_deadline is not None or pending_input else [master, fd]
                outputs = [master] if pending_input else []
                ready, writable, _ = select.select(inputs, outputs, [], 0.1)
                if master in ready:
                    try:
                        output = os.read(master, 65536)
                    except OSError as exc:
                        if exc.errno not in {errno.EIO, errno.EAGAIN}:
                            raise
                        output = b""
                    if output:
                        write_all(fd, output)
                if master in writable:
                    try:
                        pending_input = pending_input[os.write(master, pending_input):]
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            pending_input = b""
                        elif exc.errno != errno.EAGAIN:
                            raise
                if fd in ready:
                    pending_input = os.read(fd, 4096)
                    if not pending_input:
                        request = signal.SIGHUP
        finally:
            try:
                if status is None:
                    # A broken terminal transport can no longer host the TUI.
                    os.close(master)
                    os.kill(pid, signal.SIGHUP)
                    os.kill(pid, signal.SIGCONT)
                    _, status = os.waitpid(pid, 0)
                else:
                    os.close(master)
            finally:
                restore(fd, settings, title)
                if status is not None:
                    code = os.waitstatus_to_exitcode(status)
                    exit_code = code if code >= 0 else 128 - code
                    receipt(receipt_path, {**info, "state": "RESTORED", "exit_code": exit_code})
        return exit_code


def main():
    title = f"\x1b]0;{sys.argv[2]}\x07".encode()
    receipt_path = None if sys.argv[3] == "-" else Path(sys.argv[3])
    command = sys.argv[4:]
    if receipt_path is None and not os.isatty(0):
        # Keep the title wrapper usable in a non-interactive launcher check.
        import subprocess
        code = subprocess.call(command)
        write_all(1, title)
        return code if code >= 0 else 128 - code
    return run(command, title, receipt_path)


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
