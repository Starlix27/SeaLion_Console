"""Moduli di attacco: recon, catch, linseal, reconfind, ctf-wr, gtfobins.

Ogni modulo è un plugin autonomo con import lazy del proprio handler in lib/:
il crash o l'ImportError di uno non influisce sugli altri né sulla console
(il PluginRegistry isola l'eccezione e la logga con traceback).
"""
from __future__ import annotations

import argparse
import importlib

from core.models import ConsoleState
from core.plugin import ConsolePlugin


def _handler(module: str, name: str):
    """Import lazy dell'handler. Le eccezioni risalgono al registry che le isola."""
    mod = importlib.import_module(module)
    return getattr(mod, name)


def reorder_recon_args(argv: list[str]) -> list[str]:
    """Riordina gli argomenti di 'recon': posizionali prima, flag dopo.

    Conserva il comportamento originale del parser (argparse non accetta
    flag dopo i posizionali con nargs='?').
    """
    if not argv or argv[0] != "recon":
        return argv
    reordered = [argv[0]]
    flags: list[str] = []
    positionals: list[str] = []
    skip_next = False
    for a in argv[1:]:
        if skip_next:
            skip_next = False
            flags.append(a)
        elif a.startswith("--") and "=" not in a and a in ("--phase", "--name"):
            flags.append(a)
            skip_next = True
        elif a.startswith("-"):
            flags.append(a)
        else:
            positionals.append(a)
    reordered.extend(positionals)
    reordered.extend(flags)
    return reordered


class ReconPlugin(ConsolePlugin):
    name = "recon"
    summary = "Reconnaissance automatica (recon help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("target", nargs="?", default=None)
        p.add_argument("name", nargs="?", default=None)
        p.add_argument("-o", dest="save", action="store_true", default=False)
        p.add_argument("-l", dest="loot", action="store_true", default=False)
        p.add_argument("-s", dest="separate", action="store_true", default=False)
        p.add_argument("-i", "--info", dest="info", action="store_true", default=False)
        p.add_argument("-v", "--verbose", dest="verbose", action="store_true", default=False)
        p.add_argument("--fast", action="store_true", default=False)
        p.add_argument("--medium", action="store_true", default=False)
        p.add_argument("--wordlists", action="store_true", default=False)
        p.add_argument("--phase", default=None)
        p.add_argument("--no-ping", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        # Scan reale (target presente, non help/info/report): verifica le
        # dipendenze e propone l'installazione di quelle mancanti.
        target = getattr(args, "target", None)
        if (target and target.lower() not in {"help", "report", "list"}
                and not getattr(args, "info", False)):
            from core.deps import ensure_feature_deps
            ensure_feature_deps("recon")
        return _handler("lib.recon", "cmd_recon")(args, state)


class CatchPlugin(ConsolePlugin):
    name = "catch"
    summary = "OOB listeners: tcp, dns, ftp, smb (catch help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default=None)
        p.add_argument("extra", nargs="?", default=None)
        p.add_argument("--port", type=int, default=None)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.catch", "cmd_catch")(args, state)


class LinsealPlugin(ConsolePlugin):
    name = "linseal"
    summary = "Comandi spiegati per replicare l'enum Linux a mano"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("-i", "--info", dest="info", action="store_true", default=False)
        p.add_argument("-v", "--verbose", dest="verbose", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.linseal", "cmd_linseal")(args, state)


class ReconfindPlugin(ConsolePlugin):
    name = "reconfind"
    summary = "Trova il tool giusto per porta/servizio/task"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default=None)
        p.add_argument("extra", nargs="*", default=[])
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.reconfind", "cmd_reconfind")(args, state)


class CtfWrPlugin(ConsolePlugin):
    name = "ctf-wr"
    summary = "Pipeline web CTF (ctf-wr -h per la guida)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("args", nargs=argparse.REMAINDER)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.ctfwr", "cmd_ctf_wr")(args, state)


class GtfobinsPlugin(ConsolePlugin):
    name = "gtfobins"
    summary = "Payload privesc/SUID/sudo offline (install gtfobins)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("args", nargs=argparse.REMAINDER)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.gtfobins", "cmd_gtfobins")(args, state)


PLUGINS = [ReconPlugin, CatchPlugin, LinsealPlugin,
           ReconfindPlugin, CtfWrPlugin, GtfobinsPlugin]
