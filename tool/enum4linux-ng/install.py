"""Installer for enum4linux-ng — SMB/RPC enumeration tool."""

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


REPO_URL = "https://github.com/cddmp/enum4linux-ng.git"


def install(dest: Path) -> int:
    subprocess.run(
        ["sudo", "apt-get", "install", "-y", "git", "python3-pip"],
        check=True,
    )
    repo_dir = dest / "enum4linux-ng"
    if repo_dir.exists():
        subprocess.run(["git", "-C", str(repo_dir), "pull", "--ff-only"], check=False)
    else:
        subprocess.run(["git", "clone", REPO_URL, str(repo_dir)], check=True)
    req = repo_dir / "requirements.txt"
    if req.exists():
        _pip('-r', str(req))
    print("enum4linux-ng installato con successo.")
    return 0


ENTRY_POINT = "python3 \"{dest}/enum4linux-ng/enum4linux-ng.py\""


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
