"""Optionally print key sandbox steps to stdout, usually the Celery worker terminal."""

from __future__ import annotations

import os


def _console_print_enabled() -> bool:
    v = os.environ.get("AUTOAUDIT_SANDBOX_CONSOLE_PRINT", "").strip().lower()
    return v in ("1", "true", "yes", "on")


def sandbox_console_print(msg: str) -> None:
    if _console_print_enabled():
        print(msg, flush=True)
