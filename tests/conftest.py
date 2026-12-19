"""Shared pytest fixtures for the FlashGuard Python test-suites.

The C build tree is located through the FG_BUILD_DIR environment variable and
defaults to <repo>/build, so `cmake -B build && cmake --build build && pytest`
works from a clean clone.
"""
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tests"))


class LineProcess:
    """A long-running child that answers one output line per input line."""

    def __init__(self, argv):
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def ask(self, line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        return self.proc.stdout.readline().strip()

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=10)


@pytest.fixture(scope="session")
def crypto_cli():
    # imported here so that suites that need nothing but pytest (tests/hygiene) do not pull in python-can,
    # can-isotp, udsoncan and cryptography through tests/support.py
    from support import binary

    proc = LineProcess([str(binary("fg_crypto_cli"))])
    yield proc
    proc.close()
