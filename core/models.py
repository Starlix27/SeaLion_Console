"""Modelli dati condivisi e scoperta dei tool installabili."""
from __future__ import annotations

import platform
from dataclasses import dataclass, field
from pathlib import Path

from core.logging_setup import get_logger
from core.paths import INSTALL_ROOT, TOOL_ROOT

log = get_logger("models")


@dataclass
class ToolEntry:
    name: str
    path: Path
    install_file: Path
    help_file: Path


@dataclass
class ConsoleState:
    current_tool: ToolEntry | None = None
    current_vuln: str | None = None
    last_search_results: list[ToolEntry] = field(default_factory=list)
    last_vuln_tools: list[str] = field(default_factory=list)
    _find_results: list = field(default_factory=list)
    _find_query: str = ""


def normalize(value: str) -> str:
    return value.strip().lower()


def is_linux() -> bool:
    return platform.system().lower() == "linux"


def discover_tools() -> list[ToolEntry]:
    tools: list[ToolEntry] = []
    try:
        entries = sorted(TOOL_ROOT.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        log.warning("TOOL_ROOT non leggibile: %s", TOOL_ROOT)
        return []
    for path in entries:
        if not path.is_dir() or path.name.startswith(".") or path.name.startswith("__"):
            continue
        install_file = path / "install.py"
        help_file = path / "help.md"
        if not help_file.exists():
            help_file = path / "help.txt"
        if install_file.exists() and help_file.exists():
            tools.append(ToolEntry(name=path.name, path=path,
                                   install_file=install_file, help_file=help_file))
    log.debug("discover_tools: %d tool trovati", len(tools))
    return tools


def find_tool(name: str) -> ToolEntry | None:
    needle = normalize(name)
    for tool in discover_tools():
        if normalize(tool.name) == needle:
            return tool
    return None


def get_install_dir(tool: ToolEntry) -> Path:
    return INSTALL_ROOT / tool.name
