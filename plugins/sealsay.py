"""Plugin sealsay: stampa un messaggio in stile cowsay."""
from __future__ import annotations

import argparse
import sys

from core.models import ConsoleState
from core.plugin import ConsolePlugin
from core.ui import print_sealsay


def _read_sealsay_message(argv: list[str]) -> str:
    if argv:
        return " ".join(argv).strip()

    if not sys.stdin.isatty():
        piped = sys.stdin.read().strip()
        if piped:
            return piped

    return "SeaLion"


class SealsayPlugin(ConsolePlugin):
    name = "sealsay"
    summary = "Stampa un messaggio in stile cowsay"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("message", nargs="*")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        message = _read_sealsay_message(getattr(args, "message", []))
        print_sealsay(message)
        return 0


PLUGINS = [SealsayPlugin]
