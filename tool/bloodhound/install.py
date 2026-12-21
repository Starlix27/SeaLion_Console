"""Installer for bloodhound-python (collector Linux).
La GUI BloodHound CE richiede Docker: vedi help.md."""

import subprocess
import sys
from pathlib import Path


def _pip(*args: str) -> None:
    rc = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--user", *args], check=False
    ).returncode
    if rc != 0:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--user",
             "--break-system-packages", *args], check=True
        )


def install(dest: Path) -> int:
    _pip("bloodhound")
    print("bloodhound-python installato. Per la GUI CE serve Docker (vedi help.md).")
    return 0


ENTRY_POINT = "bloodhound-python"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
