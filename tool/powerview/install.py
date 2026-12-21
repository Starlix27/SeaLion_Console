"""Downloader per PowerSploit/PowerView (script PowerShell — delivery su target Windows)."""

import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/PowerShellMafia/PowerSploit.git"


def install(dest: Path) -> int:
    repo = dest / "PowerSploit"
    if repo.exists():
        subprocess.run(["git", "-C", str(repo), "pull", "--ff-only"], check=False)
    else:
        subprocess.run(["git", "clone", REPO_URL, str(repo)], check=True)
    print(f"PowerView pronto: {repo}/Recon/PowerView.ps1 — deliveryalo ed eseguilo su Windows.")
    return 0


ENTRY_POINT = "# tool Windows: delivery on target (Recon/PowerView.ps1)"

if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
