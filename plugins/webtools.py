"""Plugin tools — modulo dedicato ai web attack tools.

    tools                  Stato dei tool (installati/mancanti)
    tools install <nome>   Installa un tool (dalfox, xsstrike, sstimap, commix…)
    tools install all      Installa tutti i tool mancanti

Ogni installazione è isolata: un fallimento non blocca gli altri né la
console (il PluginRegistry cattura comunque qualunque eccezione).
"""
from __future__ import annotations

import argparse

from core.models import ConsoleState
from core.plugin import ConsolePlugin


class WebtoolsPlugin(ConsolePlugin):
    name = "tools"
    summary = "Web attack tools: stato e installazione (tools install all)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default=None)
        p.add_argument("target", nargs="?", default=None)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        from lib import webtools

        action = args.action

        if action in {None, "list", "status"}:
            print("\n\033[1mWeb attack tools:\033[0m\n")
            for tool, ok in webtools.status():
                mark = "\033[92m✓ installato\033[0m" if ok else "\033[93m✗ mancante\033[0m"
                print(f"  {mark}  \033[1m{tool.name:<10s}\033[0m {tool.attack}")
            print("\n  Installa con: \033[93mtools install <nome>\033[0m "
                  "oppure \033[93mtools install all\033[0m\n")
            return 0

        if action == "install":
            if args.target is None:
                print("Specifica un tool: tools install <nome|all>")
                return 1
            if args.target.lower() == "all":
                failures = 0
                for tool, ok in webtools.status():
                    if ok:
                        print(f"\033[90m[=] {tool.name} già presente, skip.\033[0m")
                        continue
                    print(f"\n\033[94m==>\033[0m Installazione \033[1m{tool.name}\033[0m…")
                    failures += webtools.install_tool(tool)
                print(f"\n  Completato con {failures} errori.")
                return 0 if failures == 0 else 1
            tool = webtools.get_tool(args.target)
            if tool is None:
                print(f"Tool sconosciuto: {args.target}")
                print("Disponibili: " + ", ".join(t.name for t, _ in webtools.status()))
                return 1
            if tool.installed():
                print(f"{tool.name} è già installato.")
                return 0
            return webtools.install_tool(tool)

        if action in {"help", "-h", "--help"}:
            print("\n  tools                  stato dei web attack tools")
            print("  tools install <nome>   installa un tool")
            print("  tools install all      installa tutto il mancante\n")
            return 0

        print(f"Azione sconosciuta: {action} (tools help per la guida)")
        return 1


PLUGINS = [WebtoolsPlugin]
