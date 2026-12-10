"""Installer for Gobuster — directory/DNS/VHost fuzzer."""

import os
import subprocess
import sys
from pathlib import Path



def _apt_update_once(subprocess_mod, os_mod) -> None:
    """apt-get update una sola volta per sessione della console."""
    if os_mod.environ.get("SEALION_APT_UPDATED"):
        return
    subprocess_mod.run(["sudo", "apt-get", "update", "-qq"], check=False)
    os_mod.environ["SEALION_APT_UPDATED"] = "1"

def install(dest: Path) -> int:
    _apt_update_once(subprocess, os)
    subprocess.run(
        ["sudo", "apt-get", "install", "-y", "gobuster"],
        check=True,
    )
    print("Gobuster installato con successo.")
    return 0


ENTRY_POINT = "gobuster"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
