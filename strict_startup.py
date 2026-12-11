"""Register a per-user background worker at login."""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import re
import socket
import subprocess
import sys
import tempfile

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_LAUNCHCTL = "/bin/launchctl"


def _label(instance: str) -> str:
    if not re.fullmatch(r"[a-f0-9]{12,16}", instance):
        raise ValueError("Invalid AI filter instance identifier.")
    return f"local.clash-ai-filter.{instance}"


def _windows_install(root: Path, command: list[str], label: str) -> None:
    import winreg

    interpreter = Path(command[0])
    pythonw = interpreter.with_name("pythonw.exe")
    login_command = [str(pythonw if pythonw.is_file() else interpreter), *command[1:]]
    value = subprocess.list2cmdline(login_command)
    # Windows documents a 260-character limit for commands in Run keys.
    if len(value.encode("utf-16-le")) // 2 > 260:
        raise RuntimeError("Windows login command is too long. Use shorter installation paths.")

    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0,
                           winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        try:
            registered, _value_type = winreg.QueryValueEx(key, label)
        except FileNotFoundError:
            registered = None
        if registered == value:
            port = json.loads((root / "settings.json").read_text(encoding="utf-8"))["port"]
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    return
            except OSError:
                pass
        with (root / "service.log").open("ab") as stdout, (root / "service-error.log").open("ab") as stderr:
            process = subprocess.Popen(
                command,
                cwd=str(root),
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP,
            )
        try:
            winreg.SetValueEx(key, label, 0, winreg.REG_SZ, value)
        except OSError:
            process.terminate()
            raise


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


def _write_plist(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
        stream.write(value)
    try:
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def _mac_install(root: Path, command: list[str], label: str) -> None:
    domain, plist = _launch_target(label)
    target = f"{domain}/{label}"
    content = plistlib.dumps({
        "Label": label,
        "ProgramArguments": command,
        "WorkingDirectory": str(root),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 30,
        "ProcessType": "Background",
        "StandardOutPath": str(root / "service.log"),
        "StandardErrorPath": str(root / "service-error.log"),
    })
    unchanged = plist.is_file() and plist.read_bytes() == content
    loaded = _launchd_loaded(target)
    if unchanged and loaded:
        return
    if not unchanged:
        _write_plist(plist, content)
    if loaded:
        subprocess.run([_LAUNCHCTL, "bootout", target], check=True)
    subprocess.run([_LAUNCHCTL, "bootstrap", domain, str(plist)], check=True)


def _mac_remove(label: str) -> None:
    domain, plist = _launch_target(label)
    target = f"{domain}/{label}"
    if _launchd_loaded(target):
        subprocess.run([_LAUNCHCTL, "bootout", target], check=True)
    plist.unlink(missing_ok=True)


def install_startup(root: Path, interpreter: Path, runner: Path, instance: str) -> None:
    """Enable login startup for one configured instance and start it now."""
    label = _label(instance)
    root = root.resolve()
    command = [str(interpreter.absolute()), "-B", str(runner.resolve()), "serve", "--instance-dir", str(root)]
    if sys.platform == "win32":
        _windows_install(root, command, label)
    elif sys.platform == "darwin":
        _mac_install(root, command, label)
    else:
        raise RuntimeError("Automatic login startup is supported on Windows and macOS.")


def remove_startup(instance: str) -> None:
    """Disable login startup; a Windows worker already running is left alone."""
    label = _label(instance)
    if sys.platform == "win32":
        _windows_remove(label)
    elif sys.platform == "darwin":
        _mac_remove(label)
    else:
        raise RuntimeError("Automatic login startup is supported on Windows and macOS.")
