"""Installer for thefuck — correttore di comandi sbagliati."""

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
    _pip("thefuck")
    print("thefuck installato con successo.")
    print("Per attivarlo aggiungi al tuo ~/.bashrc o ~/.zshrc:")
    print('  eval "$(thefuck --alias)"')
    return 0


ENTRY_POINT = "thefuck"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
