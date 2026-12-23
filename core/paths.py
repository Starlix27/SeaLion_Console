"""Costanti di percorso e versione per SeaLion Console."""
from __future__ import annotations

import subprocess
from pathlib import Path

APP_NAME = "SeaLion Console"


def _find_project_root() -> Path:
    """Trova la root dei dati (VERSION, assets, notes, tool, vuln).

    Funziona sia dal checkout sorgente sia da installazione pip/pipx,
    dove i dati vengono copiati in <prefix>/share/sealion.
    """
    import sys

    candidates = [
        Path(__file__).resolve().parent.parent,          # checkout sorgente
        Path(sys.prefix) / "share" / "sealion",          # pip install (venv/pipx)
        Path.home() / ".local" / "share" / "sealion",    # pip install --user
        Path("/usr/local/share/sealion"),
        Path("/usr/share/sealion"),
    ]
    for cand in candidates:
        if (cand / "VERSION").exists():
            return cand
    return candidates[0]


PROJECT_ROOT = _find_project_root()

_VERSION_FILE = PROJECT_ROOT / "VERSION"
VERSION = (
    _VERSION_FILE.read_text(encoding="utf-8").strip()
    if _VERSION_FILE.exists()
    else "0.0.0"
)


def version_hash() -> str:
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short=8", "HEAD"],
            cwd=PROJECT_ROOT, stderr=subprocess.DEVNULL,
        ).decode().strip()
    except Exception:
        sha = "unknown"
    return f"{VERSION}-{sha}"


REPO_RAW = "https://raw.githubusercontent.com/Starlix27/SeaLion_Console/main/VERSION"
REPO_URL = "https://github.com/Starlix27/SeaLion_Console.git"

ASCII_FILE = PROJECT_ROOT / "assets" / "ascii-art.txt"
SEALSAY_FILE = PROJECT_ROOT / "assets" / "sealion_say.txt"
TIPS_FILE = PROJECT_ROOT / "assets" / "tips.txt"
GIF_FILE = PROJECT_ROOT / "assets" / "spinning.gif"

TOOL_ROOT = PROJECT_ROOT / "tool"
VULN_ROOT = PROJECT_ROOT / "vuln"
NOTES_ROOT = PROJECT_ROOT / "notes"
RECON_ROOT = PROJECT_ROOT / "recon"  # scansioni numerate (dati runtime)

INSTALL_ROOT = Path.home() / ".sealionconsole" / "tools"
USER_BIN = Path.home() / ".local" / "bin"
PET_FILE = Path.home() / ".sealionconsole" / "pet.json"
LOG_DIR = Path.home() / ".sealionconsole" / "logs"
