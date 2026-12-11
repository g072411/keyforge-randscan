"""keyforge - multi-coin secp256k1 key search / recovery research tool."""

from __future__ import annotations

import sys as _sys

__version__ = "1.0.0"


class _NullWriter:
    """Drop-in for sys.stdout/sys.stderr when the process has no console.

    pythonw.exe (used by the desktop client's .bat) sets sys.stdout and
    sys.stderr to None, so every print()/write() would otherwise fail with
    ``AttributeError: 'NoneType' object has no attribute 'write'``.
    """

    encoding = "utf-8"
    errors = "replace"

    def write(self, text):  # noqa: D102
        return len(text) if isinstance(text, str) else 0

    def writelines(self, lines):  # noqa: D102
        for _ in lines:
            pass

    def flush(self):  # noqa: D102
        pass

    def isatty(self):  # noqa: D102
        return False

    def fileno(self):  # noqa: D102
        raise OSError("this stream has no file descriptor")


def _install_safe_stdio() -> None:
    """Never leave sys.stdout/sys.stderr as None (pythonw, frozen apps, spawn children)."""
    if _sys.stdout is not None and _sys.stderr is not None:
        return
    sink = _NullWriter()
    if _sys.stdout is None:
        _sys.stdout = sink
    if _sys.stderr is None:
        _sys.stderr = sink
    if _sys.stdin is None:
        try:
            import io
            _sys.stdin = io.StringIO("")
        except Exception:  # noqa: BLE001
            pass


_install_safe_stdio()
