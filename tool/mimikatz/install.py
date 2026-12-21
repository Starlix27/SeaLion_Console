"""Downloader per mimikatz (tool Windows — va deliveryato sul target).
Scarica il binario dalla release ufficiale per l'upload sul target."""

import subprocess
import sys
import zipfile
from pathlib import Path

URL = "https://github.com/gentilkiwi/mimikatz/releases/latest/download/mimikatz_trunk.zip"


def install(dest: Path) -> int:
    zip_path = dest / "mimikatz_trunk.zip"
    subprocess.run(["curl", "-sL", URL, "-o", str(zip_path)], check=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest / "mimikatz")
    print("mimikatz scaricato (binario Windows in x64/) — deliveryalo sul target, NON gira su Linux.")
    return 0


ENTRY_POINT = "# tool Windows: delivery on target"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
