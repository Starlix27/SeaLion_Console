"""Installer for ODAT — Oracle Database Attacking Tool."""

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


REPO_URL = "https://github.com/quentinhardy/odat.git"



def _apt_update_once(subprocess_mod, os_mod) -> None:
    """apt-get update una sola volta per sessione della console."""
    if os_mod.environ.get("SEALION_APT_UPDATED"):
        return
    subprocess_mod.run(["sudo", "apt-get", "update", "-qq"], check=False)
    os_mod.environ["SEALION_APT_UPDATED"] = "1"

def install(dest: Path) -> int:
    _apt_update_once(subprocess, os)
    subprocess.run(
        ["sudo", "apt-get", "install", "-y", "git", "python3-pip",
         "python3-dev", "build-essential", "libaio1", "python3-scapy"],
        check=True,
    )
    repo_dir = dest / "odat"
    if repo_dir.exists():
        subprocess.run(["git", "-C", str(repo_dir), "pull", "--ff-only"], check=False)
    else:
        subprocess.run(["git", "clone", REPO_URL, str(repo_dir)], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "submodule", "init"], check=False)
        subprocess.run(["git", "-C", str(repo_dir), "submodule", "update"], check=False)
    _pip('python-libnmap', 'colorlog', 'termcolor', 'passlib', 'pycryptodome', 'openpyxl')
    print("ODAT installato con successo.")
    return 0


ENTRY_POINT = "python3 \"{dest}/odat/odat.py\""


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
