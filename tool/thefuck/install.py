"""Installer for thefuck — correttore di comandi sbagliati."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ALIAS_LINE = 'eval "$(thefuck --alias)"'
RC_FILES = (".bashrc", ".zshrc")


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


def _setup_alias() -> list[str]:
    """Aggiunge automaticamente l'alias di thefuck ai file rc della shell.

    Tocca solo gli rc che esistono già (~/.bashrc, ~/.zshrc) e non duplica
    la riga se è già presente. Ritorna i nomi dei file modificati.
    """
    updated: list[str] = []
    home = Path.home()
    for rc_name in RC_FILES:
        rc = home / rc_name
        if not rc.is_file():
            continue
        try:
            content = rc.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "thefuck --alias" in content:
            continue  # già configurato
        try:
            with rc.open("a", encoding="utf-8") as f:
                if not content.endswith("\n"):
                    f.write("\n")
                f.write(f"\n# thefuck — correttore di comandi (SeaLion Console)\n{ALIAS_LINE}\n")
            updated.append(rc_name)
        except OSError:
            continue
    return updated


def install(dest: Path) -> int:
    _pip("thefuck")
    print("thefuck installato con successo.")
    updated = _setup_alias()
    if updated:
        files = ", ".join(f"~/{n}" for n in updated)
        print(f"Alias attivato automaticamente in: {files}")
        print("Apri un nuovo terminale (o esegui: source ~/.bashrc) per usarlo.")
    else:
        home = Path.home()
        if any("thefuck --alias" in (home / n).read_text(encoding="utf-8", errors="replace")
               for n in RC_FILES if (home / n).is_file()):
            print("Alias già presente nei file rc: nessuna modifica necessaria.")
        else:
            print("Per attivarlo aggiungi al tuo ~/.bashrc o ~/.zshrc:")
            print(f"  {ALIAS_LINE}")
    return 0


ENTRY_POINT = "thefuck"


if __name__ == "__main__":
    sys.exit(install(Path.cwd()))
