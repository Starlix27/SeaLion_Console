"""Plugin report: gestione report di pentest (delega a lib.report)."""
from __future__ import annotations

import argparse

from core.models import ConsoleState
from core.plugin import ConsolePlugin


class ReportPlugin(ConsolePlugin):
    name = "report"
    summary = "Gestisci i report (report help per dettagli)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name, add_help=False)
        p.add_argument("action", nargs="?", default=None)
        p.add_argument("target", nargs="?", default=None)
        p.add_argument("extra", nargs="*", default=[])
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        from lib.report import cmd_report
        return cmd_report(args, state)


PLUGINS = [ReportPlugin]
