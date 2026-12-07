"""Plugin Wordlists: wordfind, passfind, wordgen, burp (delega a lib.wizards/lib.burp)."""
from __future__ import annotations

import argparse

from core.models import ConsoleState
from core.plugin import ConsolePlugin


def _handler(module: str, name: str):
    """Import lazy dell'handler: isolato dal registry in caso di errore."""
    import importlib
    mod = importlib.import_module(module)
    return getattr(mod, name)


class WordfindPlugin(ConsolePlugin):
    name = "wordfind"
    summary = "Wizard wordlist per fuzzing/bruteforce"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("url", nargs="?", default=None)
        p.add_argument("--full", action="store_true", default=False)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.wizards", "cmd_wordfind")(args, state)


class PassfindPlugin(ConsolePlugin):
    name = "passfind"
    summary = "Wizard password cracking (hash, file, archivi, servizi)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        return subparsers.add_parser(self.name, add_help=False)

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.wizards", "cmd_passfind")(args, state)


class WordgenPlugin(ConsolePlugin):
    name = "wordgen"
    summary = "Wizard creazione wordlist personalizzate"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        return subparsers.add_parser(self.name, add_help=False)

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.wizards", "cmd_wordgen")(args, state)


class BurpPlugin(ConsolePlugin):
    name = "burp"
    summary = "BURP — Profiler password avanzato (sostituisce CUPP)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("--fast", action="store_true", default=False)
        p.add_argument("--full", action="store_true", default=False)
        p.add_argument("--profile", default=None)
        p.add_argument("-o", "--output", default=None)
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        return _handler("lib.burp", "cmd_burp")(args, state)


PLUGINS = [WordfindPlugin, PassfindPlugin, WordgenPlugin, BurpPlugin]
