"""Installer for trufflehog — secrets scanner (binario precompilato)."""

import subprocess
import sys
import tarfile
from pathlib import Path

URL = "https://github.com/trufflesecurity/trufflehog/releases/latest/download/trufflehog_linux_amd64.tar.gz"


def install(dest: Path) -> int:
    tar_path = dest / "trufflehog.tar.gz"
    subprocess.run(["curl", "-sL", URL, "-o", str(tar_path)], check=True)
    with tarfile.open(tar_path) as t:
        t.extractall(dest)
    (dest / "trufflehog").chmod(0o755)
    print(f"trufflehog installato in {dest / 'trufflehog'}")
    return 0


ENTRY_POINT = '"{dest}/trufflehog"'

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
