"""Installer for fping — host discovery ICMP."""

import subprocess
import sys
from pathlib import Path


def install(dest: Path) -> int:
    subprocess.run(["sudo", "apt-get", "install", "-y", "fping"], check=True)
    print("fping installato.")
    return 0


ENTRY_POINT = "fping"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
