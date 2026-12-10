#!/usr/bin/env python3
"""SeaLion Console — entry point.

Architettura modulare:
    core/       — infrastruttura (paths, models, logging, plugin base, ui)
    plugins/    — un modulo per gruppo di comandi, tutti derivati da
                  core.plugin.ConsolePlugin e isolati dal PluginRegistry:
                  il crash di un modulo non compromette la console.
    lib/        — implementazioni degli handler di business.

Debug: log completo in ~/.sealionconsole/logs/sealion.log;
SEALION_DEBUG=1 per vederlo anche a terminale.
"""
from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.logging_setup import get_logger, setup_logging
from core.models import ConsoleState, find_tool, normalize
from core.paths import (APP_NAME, GIF_FILE, PET_FILE, PROJECT_ROOT, REPO_RAW,
                        REPO_URL, VERSION, version_hash)
from core.plugin import PluginRegistry, load_plugins
from core.ui import (_paged_print, _play_ctrlc_gif, _print_web_link,
                     _smart_input, print_banner, print_sealsay,
                     render_markdown, set_completable)

log = get_logger("sealion")

# ---------------------------------------------------------------------------
# Compatibilità con i moduli legacy in lib/ e tool/, che importano nomi da
# 'sealion' (ex monolite). I simboli sopra sono già stati re-esportati;
# qui aggiungiamo quelli definiti nei plugin.
# ---------------------------------------------------------------------------
from plugins.tools import run_install  # noqa: F401  (lib.gtfobins)

# Registry globale dei plugin (caricati una sola volta).
REGISTRY = PluginRegistry()
load_plugins(REGISTRY)
set_completable(sorted(REGISTRY.names() | {"back", "help", "exit", "quit"}))


def auto_update() -> None:
    """All'apertura fa il pull da SeaLion_Console (max 1 check al giorno).

    Se c'è lavoro locale non committato viene messo da parte con uno stash
    automatico, il repo viene allineato al remoto (git pull --ff-only) e poi
    lo stash viene ripristinato. Nessun reset --hard: se il pull fallisce si
    continua con la versione locale, senza toccare nulla."""
    if os.environ.get("SEALION_NO_UPDATE"):
        return
    if not (PROJECT_ROOT / ".git").is_dir():
        return

    # max un check di rete al giorno: fuori dalla cache si parte subito
    stamp = Path.home() / ".sealionconsole" / "last_update_check"
    import datetime
    today = datetime.date.today().isoformat()
    try:
        if stamp.read_text().strip() == today:
            return
    except OSError:
        pass
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.write_text(today)
    except OSError:
        pass

    # cache intel dei report (CISA KEV + EPSS) in background, mai bloccante
    try:
        import threading
        from lib.report import update_intel_cache
        threading.Thread(target=update_intel_cache, daemon=True).start()
    except Exception:
        log.debug("update_intel_cache non disponibile", exc_info=True)

    def _git(*args: str, timeout: int = 15) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-C", str(PROJECT_ROOT), *args],
            capture_output=True, text=True, timeout=timeout,
        )

    try:
        r = _git("fetch", "--force", REPO_URL, "main", timeout=8)
        if r.returncode != 0:
            print("\033[90m[update] Nessuna connessione al repo: continuo offline.\033[0m")
            return
        local = _git("rev-parse", "HEAD").stdout.strip()
        remote = _git("rev-parse", "FETCH_HEAD").stdout.strip()
        if not remote or local == remote:
            print("\033[90m[update] SeaLion Console è già aggiornato.\033[0m")
            return
        dirty = bool(_git("status", "--porcelain").stdout.strip())
        stashed = False
        if dirty:
            s = _git("stash", "push", "-u", "-m", "sealion-autostash")
            stashed = s.returncode == 0
        # solo fast-forward: mai reset --hard, i commit locali non si toccano
        r = _git("merge", "--ff-only", "FETCH_HEAD", timeout=30)
        pop_ok = True
        if stashed:
            pop = _git("stash", "pop", timeout=30)
            pop_ok = pop.returncode == 0
            if not pop_ok:
                print("\033[93;1m[update]\033[0m Conflitto nel ripristino delle "
                      "modifiche locali: sono nello stash "
                      "(\033[1mgit stash list\033[0m / \033[1mgit stash pop\033[0m).")
        if r.returncode == 0:
            note = ""
            if stashed:
                note = (" (modifiche locali ripristinate)" if pop_ok
                        else " (modifiche locali nello stash)")
            print(f"\033[92m[update]\033[0m Aggiornato a {remote[:7]}{note}")
        else:
            print("\033[93m[update]\033[0m Aggiornamento non fast-forward, "
                  "continuo con la versione locale.\n"
                  "  Per aggiornare: git pull --rebase nella cartella del progetto.")
    except Exception:
        log.exception("auto_update fallita")


def _auto_install_deps() -> None:
    """Installa le dipendenze opzionali (chafa) — solo al primo avvio."""
    marker = Path.home() / ".sealionconsole" / ".deps_checked"
    if marker.exists():
        return
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("ok")
    except OSError:
        pass
    from core.models import is_linux
    from shutil import which
    if not is_linux():
        return
    missing = [pkg for pkg in ["chafa"] if not which(pkg)]
    if not missing:
        return
    try:
        subprocess.run(
            ["sudo", "-n", "apt", "install", "-y"] + missing,
            capture_output=True, timeout=30,
        )
    except Exception:
        log.debug("auto install deps fallito", exc_info=True)


def print_help_text() -> None:
    print()
    print("\033[1mComandi disponibili:\033[0m")
    print()
    print("  \033[92;1m— Docs\033[0m")
    print("  list               Elenca i tool disponibili")
    print("  use <nome|num>     Seleziona un tool")
    print("  install [nome]     Installa il tool selezionato o specificato")
    print("  update <nome>      Reinstalla/aggiorna un tool")
    print("  search <query>     Cerca tool per nome o testo")
    print("  find <parola>      Cerca un testo in vuln, tool e notes")
    print("  vuln <protocollo>  Mostra cheatsheet  (vuln list per elenco)")
    print("  notes <argomento>  Mostra una guida    (notes list per elenco)")
    print()
    print("  \033[92;1m— Serve\033[0m")
    print("  serve <azione>     Server HTTP di delivery (serve help per dettagli)")
    print("  serve list         Elenca i file in static/")
    print()
    print("  \033[92;1m  Serve Operations\033[0m")
    print("  loot [azione]      Gestisci file ricevuti dalla vulnbox (loot help)")
    print("  tunnel <azione>    Port forwarding via chisel (tunnel help)")
    print("  pivot <azione>     IP tunneling via ligolo-ng (pivot help)")
    print("  catch <azione>     OOB listeners: tcp, dns, ftp, smb (catch help)")
    print("  recon <target>     Reconnaissance automatica (recon help)")
    print("  linseal -i         Comandi spiegati per replicare l'enum Linux a mano")
    print("  gtfobins <bin> [fn]  Payload privesc/SUID/sudo offline (install gtfobins)")
    print("  tools [install]      Web attack tools: dalfox, XSStrike, SSTImap, commix…")
    print("  reconfind <query>  Trova il tool giusto per porta/servizio/task")
    print()
    print("  \033[92;1m— Wordlists\033[0m")
    print("  wordfind [url]     Wizard wordlist per fuzzing/bruteforce")
    print("  passfind           Wizard password cracking (hash, file, archivi, servizi)")
    print("  wordgen            Wizard creazione wordlist personalizzate")
    print("  burp               BURP — Profiler password avanzato (sostituisce CUPP)")
    print()
    print("  \033[92;1m— Report\033[0m")
    print('  report new "Cliente" Crea un report di pentest dal template')
    print("  report <azione>    Gestisci i report (report help per dettagli)")
    print()
    print("  \033[92;1m— Terminale\033[0m")
    print("  sealsay [testo]    Stampa un messaggio in stile cowsay")
    print("  pet [azione]       Il tuo sealion virtuale (pet help)")
    print("  back               Torna alla console principale")
    print("  help               Mostra questo aiuto")
    print()
    print("  \033[1mESC\033[0m                Esci da " + APP_NAME)
    print("  \033[1mCtrl+C\033[0m             \033[95m~spin~\033[0m")


def parse_console_command(line: str) -> list[str]:
    tokens = shlex.split(line)
    if tokens and tokens[0].lower() in {"slconsole", "sealion", "sealionconsole"}:
        return tokens[1:]
    return tokens


def _print_version() -> int:
    vh = version_hash()
    print(f"  {APP_NAME} v{vh}")
    try:
        import urllib.request
        with urllib.request.urlopen(REPO_RAW, timeout=3) as r:
            remote = r.read().decode().strip()
        if remote == VERSION:
            print(f"  \033[92m✓ Aggiornato\033[0m")
        else:
            print(f"  \033[93m⚠ Nuova versione disponibile: {remote}\033[0m")
            print(f"  \033[93m  Aggiorna con: git pull\033[0m")
    except Exception:
        log.debug("check versione remota fallito", exc_info=True)
    return 0


def run_command(argv: list[str], state: ConsoleState | None = None) -> int:
    """Parsa e dispaccia un comando ai plugin, con isolamento degli errori."""
    from plugins.attack import reorder_recon_args

    argv = reorder_recon_args(argv)

    parser = REGISTRY.build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 1

    if args.version:
        return _print_version()

    if args.help or args.command is None:
        print_help_text()
        return 0

    return REGISTRY.dispatch(args.command, args, state)


def run_console() -> int:
    state = ConsoleState()
    sys.stdout.write("\033]0;SLConsole\007")
    sys.stdout.flush()
    try:
        from lib.serve import _autostart_server
        _autostart_server()
    except Exception:
        log.exception("Autostart del server HTTP fallito")
        print("\033[93m[!] Server HTTP non avviato (vedi log di debug).\033[0m")
    print_banner()
    from core.ui import _serve_get_url
    url = _serve_get_url()
    if url:
        print(f"  \033[96mSLWeb:\033[0m {url}")
    print("Digita 'help' per i comandi, \033[1mESC\033[0m per uscire.")
    try:
        from lib.pet import _pet_load, _pet_check_needs
        for msg in _pet_check_needs(_pet_load()):
            print(f"  \033[93m{msg}\033[0m")
    except Exception:
        log.debug("check pet all'avvio fallito", exc_info=True)

    from plugins.docs import _extract_vuln_tools
    from plugins.search import _render_highlighted
    from plugins.tools import print_tool_context, run_install

    while True:
        prompt = f"\033[94mConsole({state.current_tool.name})> \033[0m" if state.current_tool else f"\033[94mslconsole({state.current_vuln})> \033[0m" if state.current_vuln else "\033[94mslconsole> \033[0m"
        try:
            line = _smart_input(prompt)
        except KeyboardInterrupt:
            _play_ctrlc_gif()
            continue

        if line is None:
            print("**Auh! Auh! Ouh!**")
            return 0

        line = line.strip()
        if not line:
            continue

        lowered = line.lower()
        if lowered in {"exit", "quit"}:
            return 0
        if lowered in {"help", "?"}:
            if state.current_tool:
                print_tool_context(state.current_tool)
            else:
                print_help_text()
            continue
        if lowered == "back":
            state.current_tool = None
            state.current_vuln = None
            state.last_vuln_tools = []
            state._find_results = []
            state._find_query = ""
            print("Tornato alla console principale.")
            continue

        argv = parse_console_command(line)
        if not argv:
            continue

        if argv[0] in {"serve", "catch", "report"} and len(argv) >= 2 and argv[1] in {"-h", "--help"}:
            argv = [argv[0], "help"] + argv[2:]

        if state.current_tool is not None and argv[0] == "install" and len(argv) == 1:
            rc = run_install(state.current_tool)
            if rc != 0:
                print(f"Installazione terminata con errore (codice {rc}).")
            continue

        if argv[0] == "use" and len(argv) == 2 and argv[1].isdigit() and state._find_results:
            idx = int(argv[1]) - 1
            if 0 <= idx < len(state._find_results):
                src, label, file_path, _ = state._find_results[idx]
                section_map = {"vuln": "vuln", "tool": "tools", "notes": "notes"}
                _print_web_link(section_map.get(src, src), file_path.stem if src != "tool" else label)
                text = file_path.read_text(encoding="utf-8", errors="replace")
                _render_highlighted(text, state._find_query)
                if src == "tool":
                    tool = find_tool(label)
                    if tool:
                        state.current_tool = tool
                        state.current_vuln = None
                        state.last_vuln_tools = []
                elif src == "vuln":
                    state.current_vuln = file_path.stem
                    state.current_tool = None
                    state.last_vuln_tools = _extract_vuln_tools(text)
                continue

        if argv[0] not in REGISTRY.names() | {"--version", "-h", "--help"}:
            print("Comando non riconosciuto. Digita 'help' per i comandi.")
            continue

        rc = run_command(argv, state)
        if rc != 0 and rc != 1:
            print(f"Comando terminato con codice {rc}.")


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    setup_logging()
    auto_update()
    _auto_install_deps()

    if not argv:
        return run_console()

    if len(argv) == 1 and argv[0] in {"-h", "--help"}:
        print_banner()
        print_help_text()
        return 0

    if len(argv) == 1 and argv[0] == "--version":
        return _print_version()

    return run_command(argv, ConsoleState())


def sealsay_main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(prog="sealsay", add_help=False)
    parser.add_argument("message", nargs="*")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 1

    print_sealsay(" ".join(args.message) if args.message else "SeaLion")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
