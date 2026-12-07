"""Plugin pet: il sealion virtuale (delega a lib.pet con import lazy)."""
from __future__ import annotations

import argparse

from core.models import ConsoleState
from core.plugin import ConsolePlugin


class PetPlugin(ConsolePlugin):
    name = "pet"
    summary = "Il tuo sealion virtuale (pet help)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default=None)
        p.add_argument("message", nargs="*", default=[])
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        from lib.pet import cmd_pet
        return cmd_pet(args, state)


PLUGINS = [PetPlugin]
