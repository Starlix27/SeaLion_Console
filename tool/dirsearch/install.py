"""Installer for dirsearch — web path scanner."""

import os
import subprocess
import sys
from pathlib import Path

def _pip(*args: str) -> None:
    """pip install --user con fallback per ambienti externally-managed (PEP 668)."""
    rc = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--user", *args],
        check=False,
    ).returncode
    if rc != 0:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--user",
             "--break-system-packages", *args],
            check=True,
        )




def _apt_update_once(subprocess_mod, os_mod) -> None:
    """apt-get update una sola volta per sessione della console."""
    if os_mod.environ.get("SEALION_APT_UPDATED"):
        return
    subprocess_mod.run(["sudo", "apt-get", "update", "-qq"], check=False)
    os_mod.environ["SEALION_APT_UPDATED"] = "1"

def install(dest: Path) -> int:
    _apt_update_once(subprocess, os)
    result = subprocess.run(
        ["sudo", "apt-get", "install", "-y", "dirsearch"],
        capture_output=True,
    )
    if result.returncode == 0:
        print("dirsearch installato con successo.")
        return 0
    # Fallback pip: prima --user, poi --break-system-packages (Debian 12+/Kali PEP 668)
    r = _pip('--user', 'dirsearch', 'pip3', 'install', 'dirsearch')
    print("dirsearch installato con successo via pip.")
    return 0


ENTRY_POINT = "dirsearch"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
