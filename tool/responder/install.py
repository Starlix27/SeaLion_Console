"""Installer for Responder — LLMNR/NBT-NS poisoner."""

import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/lgandx/Responder.git"


def install(dest: Path) -> int:
    repo = dest / "Responder"
    if repo.exists():
        subprocess.run(["git", "-C", str(repo), "pull", "--ff-only"], check=False)
    else:
        subprocess.run(["git", "clone", REPO_URL, str(repo)], check=True)
    print(f"Responder installato in {repo} — esegui: sudo python3 {repo}/Responder.py -I tun0")
    return 0


ENTRY_POINT = 'sudo python3 "{dest}/Responder/Responder.py"'

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
