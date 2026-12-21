"""Installer for kerbrute — enumerazione Kerberos (binario Go precompilato)."""

import subprocess
import sys
from pathlib import Path

URL = "https://github.com/ropnop/kerbrute/releases/latest/download/kerbrute_linux_amd64"


def install(dest: Path) -> int:
    bin_path = dest / "kerbrute"
    subprocess.run(["curl", "-sL", URL, "-o", str(bin_path)], check=True)
    bin_path.chmod(0o755)
    print(f"kerbrute installato in {bin_path}")
    return 0


ENTRY_POINT = '"{dest}/kerbrute"'

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
