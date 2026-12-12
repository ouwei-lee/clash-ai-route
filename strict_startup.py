"""Remove a login task created by an older AI filter version."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_LAUNCHCTL = "/bin/launchctl"


def _label(instance: str) -> str:
    if not re.fullmatch(r"[a-f0-9]{12,16}", instance):
        raise ValueError("Invalid AI filter instance identifier.")
    return f"local.clash-ai-filter.{instance}"


def _windows_remove(label: str) -> None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, label)
    except FileNotFoundError:
        pass


def _launch_target(label: str) -> tuple[str, Path]:
    domain = f"gui/{os.getuid()}"
    plist = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    return domain, plist


def _launchd_loaded(target: str) -> bool:
    return subprocess.run(
        [_LAUNCHCTL, "print", target],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0


def _mac_remove(label: str) -> None:
    domain, plist = _launch_target(label)
    target = f"{domain}/{label}"
    if _launchd_loaded(target):
        subprocess.run([_LAUNCHCTL, "bootout", target], check=True)
    plist.unlink(missing_ok=True)


def remove_startup(instance: str) -> None:
    """Remove the old worker registration for this instance."""
    label = _label(instance)
    if sys.platform == "win32":
        _windows_remove(label)
    elif sys.platform == "darwin":
        _mac_remove(label)
    else:
        raise RuntimeError("Automatic login startup is supported on Windows and macOS.")
