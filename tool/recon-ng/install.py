"""Installer for Recon-ng — web reconnaissance framework."""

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



def install(dest: Path) -> int:
    _pip('git+https://github.com/lanmaster53/recon-ng.git')
    print("Recon-ng installato con successo.")
    return 0


ENTRY_POINT = "recon-ng"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
