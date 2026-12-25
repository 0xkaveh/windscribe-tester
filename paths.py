"""Resolve bundled resources versus writable app directories.

Read-only assets such as ui.html are loaded from sys._MEIPASS when the app is
frozen, otherwise from the directory that contains this module.

Writable folders (backups/ and results/) always live beside the executable or
the source tree — never inside a temporary unpack directory.
"""

from __future__ import annotations

import sys
from pathlib import Path


def resource_dir() -> Path:
    """Directory that holds bundled read-only files such as ui.html."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent


def app_dir() -> Path:
    """Writable directory beside the app executable or source tree."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def ui_html_path() -> Path:
    return resource_dir() / "ui.html"


def backups_dir() -> Path:
    return app_dir() / "backups"


def results_dir() -> Path:
    return app_dir() / "results"
