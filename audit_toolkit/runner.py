"""Safe command execution and OS platform detection helpers."""

from __future__ import annotations

import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class CommandResult:
    """Captured result of a system inspection command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def get_os_info() -> tuple[str, str, str]:
    """Return (normalized_os, os_version, hostname)."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        norm = "macos"
        ver = platform.mac_ver()[0] or platform.release()
    elif sys_name == "windows":
        norm = "windows"
        ver = platform.version()
    else:
        norm = "linux"
        ver = platform.release()
    return norm, ver, socket.gethostname()


def command_exists(name: str) -> bool:
    """Return True if an executable is available on PATH."""
    return shutil.which(name) is not None


def run_cmd(args: Sequence[str], timeout: int = 10) -> CommandResult:
    """Run a read-only inspection command safely without a shell."""
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(proc.returncode, proc.stdout.strip(), proc.stderr.strip())
    except FileNotFoundError:
        return CommandResult(127, "", f"Command not found: {args[0]}")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"Command timed out after {timeout}s")
    except OSError as exc:
        return CommandResult(1, "", str(exc))
