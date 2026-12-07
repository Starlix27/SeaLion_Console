"""Costanti di percorso e versione per SeaLion Console."""
from __future__ import annotations

import subprocess
from pathlib import Path

APP_NAME = "SeaLion Console"
PROJECT_ROOT = Path(__file__).resolve().parent.parent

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

INSTALL_ROOT = Path.home() / ".sealionconsole" / "tools"
USER_BIN = Path.home() / ".local" / "bin"
PET_FILE = Path.home() / ".sealionconsole" / "pet.json"
LOG_DIR = Path.home() / ".sealionconsole" / "logs"
