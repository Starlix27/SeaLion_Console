"""Installer for wafw00f — WAF detection tool."""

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


PACKAGE = "git+https://github.com/EnableSecurity/wafw00f"


def install(dest: Path) -> int:
    _pip()
    print("wafw00f installato con successo.")
    return 0


ENTRY_POINT = "wafw00f"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
