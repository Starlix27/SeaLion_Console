"""Installer for rpcclient — parte della suite Samba (pacchetto smbclient)."""

import subprocess
import sys
from pathlib import Path


def install(dest: Path) -> int:
    subprocess.run(["sudo", "apt-get", "install", "-y", "smbclient"], check=True)
    print("rpcclient installato (pacchetto smbclient).")
    return 0


ENTRY_POINT = "rpcclient"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
