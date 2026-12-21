"""Installer for chisel — tunnel HTTP/SOCKS per pivoting."""

import subprocess
import sys
from pathlib import Path

REPO = "https://github.com/jpillora/chisel/releases/latest/download/chisel_linux_amd64.gz"


def install(dest: Path) -> int:
    gz = dest / "chisel.gz"
    subprocess.run(["curl", "-sL", REPO, "-o", str(gz)], check=True)
    subprocess.run(["gunzip", "-f", str(gz)], check=True)
    (dest / "chisel").chmod(0o755)
    print("chisel installato. Per il target Windows scarica chisel_windows_amd64.gz dalle release.")
    return 0


ENTRY_POINT = '"{dest}/chisel"'

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
