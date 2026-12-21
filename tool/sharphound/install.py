"""Downloader per SharpHound (tool Windows — va deliveryato sul target).
Scarica lo zip ufficiale in locale per il successivo upload sul target."""

import subprocess
import sys
import zipfile
from pathlib import Path

URL = "https://github.com/SpecterOps/SharpHound/releases/latest/download/SharpHound.zip"


def install(dest: Path) -> int:
    zip_path = dest / "SharpHound.zip"
    subprocess.run(["curl", "-sL", URL, "-o", str(zip_path)], check=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest / "SharpHound")
    print("SharpHound scaricato (binario Windows) — deliveryalo sul target, NON gira su Linux.")
    return 0


ENTRY_POINT = "# tool Windows: delivery on target"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
