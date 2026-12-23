"""Sistema di dipendenze per le funzionalità di SeaLion Console.

Ogni funzionalità (recon, catch, …) dichiara in FEATURE_DEPS i tool di cui
ha bisogno. Prima dell'esecuzione, `ensure_feature_deps` verifica quali
mancano e propone l'installazione automatica tramite gli install.py di tool/.

Un tool si considera installato se:
  - il suo binario è nel PATH, oppure
  - esiste il launcher in ~/.local/bin, oppure
  - esiste la sua directory di installazione in ~/.sealionconsole/tools.
"""
from __future__ import annotations

import shutil
import sys

from core.logging_setup import get_logger
from core.models import ToolEntry, find_tool
from core.paths import INSTALL_ROOT, USER_BIN

log = get_logger("deps")

# funzionalità -> tool consigliati (nomi delle cartelle in tool/)
FEATURE_DEPS: dict[str, list[str]] = {
    "recon": [
        "nmap",        # port scan + NSE + UDP (richiesto)
        "rustscan",    # sweep TCP veloce prima di nmap
        "feroxbuster", # content discovery (fallback: gobuster/dirsearch)
        "ffuf",        # VHost scan
        "gobuster",    # directory scan fallback
        "wafw00f",     # WAF detection
        "nikto",       # web vulnerability scan
        "arjun",       # parameter discovery
        "httrack",     # mirror del sito
        "smbmap",      # share SMB: permessi, albero, anteprime
        "seclists",    # wordlist per directory/VHost scan
    ],
}

# tool il cui "binario" non è omonimo alla cartella tool/
_BINARY_OVERRIDES: dict[str, str] = {
    "seclists": "",  # pacchetto di wordlist, nessun binario: vale solo la dir
}


def _tool_installed(tool: ToolEntry) -> bool:
    binary = _BINARY_OVERRIDES.get(tool.name, tool.name)
    if binary and shutil.which(binary):
        return True
    if (USER_BIN / tool.name).exists():
        return True
    # la directory di installazione viene creata PRIMA di lanciare
    # l'installer: conta solo il marker scritto a installazione riuscita,
    # altrimenti un'installazione fallita risulterebbe "installata"
    if (INSTALL_ROOT / tool.name / ".sealion-installed").exists():
        return True
    return False


def check_feature_deps(feature: str) -> tuple[list[ToolEntry], list[str]]:
    """Ritorna (missing_tools, unknown_names) per la funzionalità data."""
    missing: list[ToolEntry] = []
    unknown: list[str] = []
    for name in FEATURE_DEPS.get(feature, []):
        tool = find_tool(name)
        if tool is None:
            log.warning("Dipendenza '%s' di %s non trovata in tool/", name, feature)
            unknown.append(name)
            continue
        if not _tool_installed(tool):
            missing.append(tool)
    log.debug("check_feature_deps(%s): %d mancanti, %d sconosciute",
              feature, len(missing), len(unknown))
    return missing, unknown


def ensure_feature_deps(feature: str, interactive: bool = True) -> bool:
    """Verifica le dipendenze e propone l'installazione dei tool mancanti.

    Ritorna True se tutto è a posto (o se l'utente ha scelto di procedere
    comunque), False solo se l'installazione di TUTTI i tool è fallita.
    """
    from plugins.tools import run_install

    missing, unknown = check_feature_deps(feature)
    if unknown:
        log.warning("Dipendenze senza installer: %s", ", ".join(unknown))
    if not missing:
        return True

    names = ", ".join(f"\033[1m{t.name}\033[0m" for t in missing)
    print(f"\n  \033[93mDipendenze mancanti per '{feature}':\033[0m {names}")
    print("  Alcuni passaggi verranno saltati se non le installi.\n")

    install = False
    if interactive and sys.stdin.isatty():
        try:
            answer = input("  Installare ora? [s/N] ").strip().lower()
        except EOFError:
            answer = ""
        install = answer in {"s", "si", "sì", "y", "yes"}
    # Non interattivo (pipeline/CI): non installare automaticamente,
    # limitati a segnalare. Si installa con: install <nome> da slconsole.

    if not install:
        print("  Proseguo senza installare (i passaggi relativi verranno saltati).")
        print("  Per installare: \033[93minstall <nome>\033[0m da slconsole.")
        return True

    failures = 0
    for tool in missing:
        print(f"\n\033[94m==>\033[0m Installazione dipendenza: \033[1m{tool.name}\033[0m")
        try:
            rc = run_install(tool)
        except Exception as exc:
            log.exception("Installazione dipendenza %s fallita", tool.name)
            print(f"  \033[91mErrore durante l'installazione di {tool.name}: "
                  f"{exc}\033[0m")
            rc = 1
        if rc != 0:
            failures += 1
            print(f"  \033[93m{tool.name} non installato (codice {rc}), "
                  f"proseguo comunque.\033[0m")

    ok = len(missing) - failures
    print(f"\n  Dipendenze installate: {ok}/{len(missing)}")
    return ok > 0 or failures == 0
