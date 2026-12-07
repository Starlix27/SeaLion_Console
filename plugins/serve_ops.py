"""Plugin Serve Operations: serve, loot, tunnel, pivot (delega a lib.serve).

Ogni comando importa il proprio handler solo al momento dell'esecuzione
(import lazy): se lib.serve ha un problema, solo questi comandi falliscono
e l'errore viene isolato dal registry senza bloccare la console.
"""
from __future__ import annotations

import argparse

from core.models import ConsoleState
from core.plugin import ConsolePlugin


def _serve_handler(name: str):
    """Import lazy dell'handler da lib.serve (isolato dal registry)."""
    import lib.serve as serve_mod
    return getattr(serve_mod, name)


class ServePlugin(ConsolePlugin):
    name = "serve"
    summary = "Server HTTP di delivery (serve help per dettagli)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default="status")
        p.add_argument("subtopic", nargs="?", default=None)
        p.add_argument("--port", type=int, default=None)
        p.add_argument("--lhost", default=None)
        p.add_argument("--lport", type=int, default=None)
        p.add_argument("--force", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _serve_handler("cmd_serve")(args, state)


class LootPlugin(ConsolePlugin):
    name = "loot"
    summary = "Gestisci file ricevuti dalla vulnbox (loot help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default="list")
        p.add_argument("target", nargs="?", default=None)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _serve_handler("cmd_loot")(args, state)


class TunnelPlugin(ConsolePlugin):
    name = "tunnel"
    summary = "Port forwarding via chisel (tunnel help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default="status")
        p.add_argument("port", nargs="?", type=int, default=None)
        p.add_argument("--local-port", type=int, default=9000)
        p.add_argument("--server-port", type=int, default=8443)
        p.add_argument("--force", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _serve_handler("cmd_tunnel")(args, state)


class PivotPlugin(ConsolePlugin):
    name = "pivot"
    summary = "IP tunneling via ligolo-ng (pivot help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default="status")
        p.add_argument("route_action", nargs="?", default=None)
        p.add_argument("cidr", nargs="?", default=None)
        p.add_argument("--port", type=int, default=11601)
        p.add_argument("--force", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _serve_handler("cmd_pivot")(args, state)


PLUGINS = [ServePlugin, LootPlugin, TunnelPlugin, PivotPlugin]
