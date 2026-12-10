"""Plugin di gestione tool: list, use, back, install."""
from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys

from core.logging_setup import get_logger
from core.models import (ConsoleState, ToolEntry, discover_tools, find_tool,
                         get_install_dir, is_linux, normalize)
from core.paths import USER_BIN
from core.plugin import ConsolePlugin
from core.ui import _print_web_link, render_markdown

log = get_logger("tools")


def print_tool_help(tool: ToolEntry) -> None:
    text = tool.help_file.read_text(encoding="utf-8", errors="replace").rstrip()
    _print_web_link("tools", tool.name)
    render_markdown(text)


def print_tool_entry(tool: ToolEntry, index: int | None = None) -> None:
    if index is None:
        print(f"  - {tool.name}")
    else:
        print(f"  [{index}] {tool.name}")


def print_tool_context(tool: ToolEntry) -> None:
    print(f"\n--- {tool.name} ---")
    print(f"Cartella sorgente:       {tool.path}")
    print(f"Cartella installazione:  {get_install_dir(tool)}")
    print()
    print_tool_help(tool)
    print("\nDigita 'install' per installare, 'back' per tornare indietro.")


def tool_match_score(tool: ToolEntry, query: str) -> tuple[int, str]:
    """Return (score, reason) — lower score = better match. -1 = no match."""
    nq = normalize(query)
    name = normalize(tool.name)
    if name.startswith(nq):
        return (0, "nome")
    if nq in name:
        return (1, "nome")
    help_text = tool.help_file.read_text(encoding="utf-8", errors="replace")
    if nq in help_text.lower():
        for line in help_text.splitlines():
            if nq in line.lower():
                snippet = line.strip()
                if len(snippet) > 80:
                    snippet = snippet[:77] + "..."
                return (2, snippet)
        return (2, "menzionato nel help")
    return (-1, "")


def resolve_target(target: str | None, state: ConsoleState | None) -> ToolEntry | None:
    if target is None:
        return state.current_tool if state is not None else None

    if target.isdigit() and state is not None:
        if state.current_vuln and state.last_vuln_tools:
            index = int(target) - 1
            if 0 <= index < len(state.last_vuln_tools):
                return find_tool(state.last_vuln_tools[index])
        tools = discover_tools()
        if state.last_search_results:
            tools = state.last_search_results
        index = int(target) - 1
        if 0 <= index < len(tools):
            return tools[index]

    return find_tool(target)


def load_install_module(tool: ToolEntry):
    spec = importlib.util.spec_from_file_location(
        f"sealionconsole_install_{tool.name}", tool.install_file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


INSTALLED_MARKER = ".sealion-installed"


def _remove_stale_launcher(tool: ToolEntry, binary: str) -> None:
    """Rimuove un launcher rotto che esegue sé stesso (wrapper ricorsivo).

    Bug storico: ~/.local/bin/<nome> conteneva `exec <nome> "$@"` e, essendo
    ~/.local/bin in testa al PATH, il comando chiamava sé stesso all'infinito.
    """
    launcher = USER_BIN / tool.name
    try:
        body = launcher.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    if f"exec {binary} " in body or body.rstrip().endswith(f"exec {binary}"):
        try:
            launcher.unlink()
            print(f"  Rimosso launcher ricorsivo: {launcher}")
        except OSError:
            pass


def publish_launcher(tool: ToolEntry, install_dir, entry_point_template: str) -> None:
    command = entry_point_template.format(dest=install_dir)
    first_word = command.split()[0]

    # Tool installato via apt/pip (ENTRY_POINT = nome nudo, senza {dest}):
    # il binario è già nel PATH — un wrapper omonimo in ~/.local/bin sarebbe
    # ricorsivo (vedi _remove_stale_launcher). Non serve alcun launcher.
    if "{dest}" not in entry_point_template and "/" not in first_word:
        _remove_stale_launcher(tool, first_word)
        resolved = shutil.which(first_word)
        if resolved and not str(resolved).startswith(str(USER_BIN)):
            print(f"\nBinario già nel PATH ({resolved}): nessun launcher necessario.")
            return

    USER_BIN.mkdir(parents=True, exist_ok=True)
    launcher_path = USER_BIN / tool.name
    launcher_body = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'exec {command} "$@"\n'
    )
    launcher_path.write_text(launcher_body, encoding="utf-8")
    launcher_path.chmod(0o755)
    print(f"\nLauncher creato: {launcher_path}")

    if str(USER_BIN) not in (subprocess.run(["bash", "-lc", "echo $PATH"], capture_output=True, text=True).stdout or ""):
        print(f"  Assicurati che {USER_BIN} sia nel tuo PATH.")


def run_install(tool: ToolEntry) -> int:
    if not is_linux():
        print(f" {tool.name} è disponibile solo su Linux.", file=sys.stderr)
        return 1

    install_dir = get_install_dir(tool)
    install_dir.mkdir(parents=True, exist_ok=True)

    print(f"\nInstallazione di {tool.name}…")
    print(f"Destinazione: {install_dir}\n")

    try:
        mod = load_install_module(tool)
        rc = mod.install(install_dir)
    except FileNotFoundError as exc:
        log.exception("Installazione di %s fallita", tool.name)
        print(f"Comando di sistema mancante: {exc.filename}. "
              f"Questo installer richiede apt (Debian/Kali/Parrot) o i tool "
              f"indicati nell'help di {tool.name}.", file=sys.stderr)
        return 1
    except Exception as exc:
        log.exception("Installazione di %s fallita", tool.name)
        print(f"Errore durante l'installazione: {exc}", file=sys.stderr)
        return 1

    marker = install_dir / INSTALLED_MARKER
    if rc != 0:
        marker.unlink(missing_ok=True)
        return rc

    # marker di installazione riuscita: deps.py lo usa per non riproporre
    # l'installazione (la sola esistenza della directory non basta, viene
    # creata prima di lanciare l'installer)
    try:
        marker.write_text("ok\n", encoding="utf-8")
    except OSError:
        pass

    entry_point = getattr(mod, "ENTRY_POINT", None)
    if entry_point:
        publish_launcher(tool, install_dir, entry_point)

    return 0


class ListPlugin(ConsolePlugin):
    name = "list"
    summary = "Elenca i tool disponibili"

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        tools = discover_tools()
        # azzera la ricerca precedente: gli indici numerici di use/install
        # devono riferirsi all'elenco appena mostrato, non a una search vecchia
        state.last_search_results = []
        if not tools:
            print("Nessun tool trovato.")
            print("Per aggiungere un tool, crea una cartella con install.py e help.md.")
            return 0
        print(f"\nTool disponibili ({len(tools)}):\n")
        for index, tool in enumerate(tools, start=1):
            print_tool_entry(tool, index)
        print()
        return 0


class UsePlugin(ConsolePlugin):
    name = "use"
    summary = "Seleziona un tool"
    needs_state = True

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("target")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        tool = resolve_target(args.target, state)
        if not tool:
            print(f"Tool non trovato: {args.target}", file=sys.stderr)
            return 1
        state.current_tool = tool
        state.current_vuln = None
        state.last_vuln_tools = []
        print_tool_context(tool)
        return 0


class InstallPlugin(ConsolePlugin):
    name = "install"
    summary = "Installa il tool selezionato o specificato"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("target", nargs="?")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        target = getattr(args, "target", None)
        tool = resolve_target(target, state)
        if not tool:
            print("Nessun tool selezionato. Usa 'install <nome>' oppure prima "
                  "'use <nome>'.", file=sys.stderr)
            return 1
        return run_install(tool)


class UpdatePlugin(ConsolePlugin):
    name = "update"
    summary = "Reinstalla/aggiorna un tool (git pull, apt upgrade)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("target", nargs="?")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        target = getattr(args, "target", None)
        tool = resolve_target(target, state)
        if not tool:
            print("Nessun tool selezionato. Usa 'update <nome>' oppure prima "
                  "'use <nome>'.", file=sys.stderr)
            return 1
        print(f"Aggiornamento di {tool.name} (rieseguo l'installer)…")
        return run_install(tool)


PLUGINS = [ListPlugin, UsePlugin, InstallPlugin, UpdatePlugin]
