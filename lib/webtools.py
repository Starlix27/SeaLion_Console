"""Catalogo web attack tools — installer e stato per il comando `tools`.

Ogni entry: nome, attacco, come verificarne la presenza e come installarlo.
L'installazione di un tool fallita non blocca gli altri (isolata per entry).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

USER_BIN = Path.home() / ".local" / "bin"
INSTALL_ROOT = Path.home() / ".sealionconsole" / "tools"


def _pip(args: list[str]) -> None:
    """pip install che sopravvive agli ambienti externally-managed (PEP 668)."""
    rc = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--user", *args], check=False
    ).returncode
    if rc != 0:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--user",
             "--break-system-packages", *args],
            check=True,
        )


def _wrapper(name: str, body: str) -> None:
    USER_BIN.mkdir(parents=True, exist_ok=True)
    p = USER_BIN / name
    p.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n", encoding="utf-8")
    p.chmod(0o755)
    print(f"  wrapper: {p}")


# ---------------------------------------------------------------------------
# Installer dei singoli tool
# ---------------------------------------------------------------------------

def _install_dalfox() -> None:
    if shutil.which("dalfox"):
        print("[=] dalfox già presente, skip.")
        return
    print("[*] dalfox (binario da GitHub)…")
    with urllib.request.urlopen(
        "https://api.github.com/repos/hahwul/dalfox/releases/latest", timeout=30
    ) as r:
        rel = json.load(r)
    asset = next(
        a for a in rel["assets"]
        if "linux-x86_64" in a["name"] and a["name"].endswith(".tar.gz")
    )
    with tempfile.TemporaryDirectory() as td:
        tgz = Path(td) / "dalfox.tar.gz"
        urllib.request.urlretrieve(asset["browser_download_url"], tgz)
        with tarfile.open(tgz) as tf:
            tf.extractall(td, filter="data")
        binary = next(Path(td).rglob("dalfox"))
        USER_BIN.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, USER_BIN / "dalfox")
        (USER_BIN / "dalfox").chmod(0o755)
    print("  dalfox -> ~/.local/bin/dalfox")


def _install_sstimap() -> None:
    target = INSTALL_ROOT / "SSTImap"
    if target.exists():
        print("[=] SSTImap già presente, skip.")
    else:
        print("[*] SSTImap (git clone)…")
        subprocess.run(
            ["git", "clone", "--depth", "1",
             "https://github.com/vladko312/SSTImap.git", str(target)],
            check=True,
        )
    _pip(["-r", str(target / "requirements.txt")])
    _wrapper("sstimap", f'exec python3 "{target}/sstimap.py" "$@"')


def _install_xsstrike() -> None:
    target = INSTALL_ROOT / "XSStrike"
    if target.exists():
        print("[=] XSStrike già presente, skip.")
    else:
        print("[*] XSStrike (git clone)…")
        subprocess.run(
            ["git", "clone", "--depth", "1",
             "https://github.com/s0md3v/XSStrike.git", str(target)],
            check=True,
        )
    _pip(["-r", str(target / "requirements.txt")])
    _wrapper("xsstrike", f'exec python3 "{target}/xsstrike.py" "$@"')


def _install_commix() -> None:
    target = INSTALL_ROOT / "commix"
    if target.exists():
        print("[=] commix già presente, skip.")
    else:
        print("[*] commix (git clone)…")
        subprocess.run(
            ["git", "clone", "--depth", "1",
             "https://github.com/commixproject/commix.git", str(target)],
            check=True,
        )
    _wrapper("commix", f'exec python3 "{target}/commix.py" "$@"')


def _install_dirsearch() -> None:
    if shutil.which("dirsearch"):
        print("[=] dirsearch già presente, skip.")
        return
    print("[*] dirsearch (pip)…")
    _pip(["dirsearch"])


def _install_arjun() -> None:
    if shutil.which("arjun"):
        print("[=] arjun già presente, skip.")
        return
    print("[*] arjun (pip)…")
    _pip(["arjun"])


def _install_zaproxy() -> None:
    if shutil.which("zaproxy") or shutil.which("zap"):
        print("[=] ZAP già presente, skip.")
        return
    print("[*] OWASP ZAP (apt, richiede sudo)…")
    subprocess.run(["sudo", "apt-get", "update", "-qq"], check=False)
    subprocess.run(["sudo", "apt-get", "install", "-y", "zaproxy"], check=False)


@dataclass
class WebTool:
    name: str
    attack: str
    binary: str                    # binario da cercare nel PATH
    install_fn: str                # nome funzione di installazione in questo modulo
    repo_dir: Path | None = None   # dir git clone (check alternativo al PATH)

    def installed(self) -> bool:
        if shutil.which(self.binary):
            return True
        if (USER_BIN / self.binary).exists():
            return True
        if self.repo_dir is not None and self.repo_dir.exists():
            return True
        return False


WEBTOOLS: list[WebTool] = [
    WebTool("dalfox",    "XSS scanner (headless)",       "dalfox",    "_install_dalfox"),
    WebTool("xsstrike",  "XSS scanner avanzato",         "xsstrike",  "_install_xsstrike",
            repo_dir=INSTALL_ROOT / "XSStrike"),
    WebTool("sstimap",   "SSTI → RCE",                   "sstimap",   "_install_sstimap",
            repo_dir=INSTALL_ROOT / "SSTImap"),
    WebTool("commix",    "Command injection",            "commix",    "_install_commix",
            repo_dir=INSTALL_ROOT / "commix"),
    WebTool("arjun",     "parameter discovery",          "arjun",     "_install_arjun"),
    WebTool("dirsearch", "directory discovery",          "dirsearch", "_install_dirsearch"),
    WebTool("zaproxy",   "scanner generalista OWASP",    "zaproxy",   "_install_zaproxy"),
]


def get_tool(name: str) -> WebTool | None:
    for t in WEBTOOLS:
        if t.name == name.lower():
            return t
    return None


def status() -> list[tuple[WebTool, bool]]:
    return [(t, t.installed()) for t in WEBTOOLS]


def install_tool(tool: WebTool) -> int:
    """Installa un singolo tool. L'errore è isolato e ritornato come exit code."""
    if not shutil.which("git"):
        subprocess.run(["sudo", "apt-get", "install", "-y", "git"], check=False)
    try:
        fn = globals()[tool.install_fn]
        fn()
        return 0
    except Exception as exc:
        print(f"[!] {tool.name}: installazione fallita ({exc})")
        return 1
