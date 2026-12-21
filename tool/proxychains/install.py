"""Installer for proxychains4 — proxyfica qualunque tool."""

import subprocess
import sys
from pathlib import Path


def install(dest: Path) -> int:
    subprocess.run(["sudo", "apt-get", "install", "-y", "proxychains4"], check=True)
    print("proxychains installato (config: /etc/proxychains4.conf).")
    return 0


ENTRY_POINT = "proxychains"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
