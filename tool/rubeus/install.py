"""Downloader per Rubeus (tool Windows — delivery su target).
Scarica i sorgenti; compilare con Visual Studio o scaricare la release."""

import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/GhostPack/Rubeus.git"


def install(dest: Path) -> int:
    repo = dest / "Rubeus"
    if repo.exists():
        subprocess.run(["git", "-C", str(repo), "pull", "--ff-only"], check=False)
    else:
        subprocess.run(["git", "clone", REPO_URL, str(repo)], check=True)
    print("Rubeus clonato: compila con 'dotnet build' o scarica l'exe dalla release — tool Windows.")
    return 0


ENTRY_POINT = "# tool Windows: delivery on target"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
