"""Plugin di ricerca: search (tool) e find (vuln/tool/notes)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from core.logging_setup import get_logger
from core.models import ConsoleState, discover_tools, normalize
from core.paths import NOTES_ROOT, VULN_ROOT
from core.plugin import ConsolePlugin
from core.ui import (PAGE_SIZE, _highlight_name, _highlight_snippet,
                     _paged_print, _read_key)
from plugins.tools import tool_match_score

log = get_logger("search")


def _print_search_page(results: list[tuple], query: str, page: int) -> int:
    total = len(results)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE
    start = page * PAGE_SIZE
    end = min(start + PAGE_SIZE, total)
    print(f"\033[2J\033[H", end="")
    print(f"\n  \033[1mRicerca:\033[0m '\033[94m{query}\033[0m'  —  {total} risultat{'o' if total == 1 else 'i'}\n")

    for i in range(start, end):
        tool, score, reason = results[i]
        highlighted = _highlight_name(tool.name, query)
        if score <= 1:
            print(f"  \033[92m[{i+1}]\033[0m {highlighted}")
        else:
            print(f"  \033[93m[{i+1}]\033[0m {highlighted}")
            print(f"       \033[2m↳ {reason}\033[0m")

    print()
    if total_pages > 1:
        bar = ""
        for p in range(total_pages):
            if p == page:
                bar += f" \033[94;1m[{p+1}]\033[0m"
            else:
                bar += f" \033[2m {p+1} \033[0m"
        print(f"  {bar}   \033[2m← → naviga · q esci\033[0m\n")
    else:
        print(f"  \033[2mDigita 'use <num>' per aprire un tool.\033[0m\n")
    return total_pages


def _interactive_pages(results: list[tuple], query: str,
                       printer, page0: int) -> None:
    total_pages = page0
    if total_pages <= 1 or not sys.stdin.isatty():
        return
    page = 0
    while True:
        key = _read_key()
        if key == "right" and page < total_pages - 1:
            page += 1
            printer(results, query, page)
        elif key == "left" and page > 0:
            page -= 1
            printer(results, query, page)
        elif key in ("quit", "esc", "enter"):
            break


class SearchPlugin(ConsolePlugin):
    name = "search"
    summary = "Cerca tool per nome o testo"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("query", nargs="+")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        query = " ".join(args.query) if isinstance(args.query, list) else args.query
        query = normalize(query)
        scored = [(t, *tool_match_score(t, query)) for t in discover_tools()]
        matches = sorted([(t, s, r) for t, s, r in scored if s >= 0], key=lambda x: x[1])
        if not matches:
            print("Nessun risultato.")
            return 0
        state.last_search_results = [t for t, _, _ in matches]
        pages = _print_search_page(matches, query, 0)
        _interactive_pages(matches, query, _print_search_page, pages)
        return 0


# ---------------------------------------------------------------------------
# find
# ---------------------------------------------------------------------------

def _extract_context(text: str, query_lower: str, context_lines: int = 1) -> list[str]:
    lines = text.splitlines()
    matched: list[str] = []
    for i, line in enumerate(lines):
        if query_lower in line.lower():
            start = max(0, i - context_lines)
            end = min(len(lines), i + context_lines + 1)
            snippet = " ".join(lines[start:end]).strip()
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            matched.append(snippet)
            if len(matched) >= 3:
                break
    return matched


def _collect_find_matches(query: str) -> list[tuple[str, str, Path, list[str]]]:
    nq = normalize(query)
    results: list[tuple[str, str, Path, list[str]]] = []

    from plugins.docs import NOTES_NAMES, VULN_NAMES

    for vuln_file in sorted(VULN_ROOT.glob("*.md")) if VULN_ROOT.is_dir() else []:
        text = vuln_file.read_text(encoding="utf-8", errors="replace")
        if nq in text.lower():
            ctx = _extract_context(text, nq)
            label = VULN_NAMES.get(vuln_file.stem, vuln_file.stem)
            results.append(("vuln", label, vuln_file, ctx))

    for tool in discover_tools():
        text = tool.help_file.read_text(encoding="utf-8", errors="replace")
        if nq in text.lower():
            ctx = _extract_context(text, nq)
            results.append(("tool", tool.name, tool.help_file, ctx))

    for note_file in sorted(NOTES_ROOT.rglob("*.md")) if NOTES_ROOT.is_dir() else []:
        text = note_file.read_text(encoding="utf-8", errors="replace")
        if nq in text.lower():
            ctx = _extract_context(text, nq)
            label = NOTES_NAMES.get(note_file.stem, str(note_file.relative_to(NOTES_ROOT).with_suffix("")))
            results.append(("notes", label, note_file, ctx))

    return results


def _render_highlighted(text: str, query: str) -> None:
    lower_q = query.lower()
    output: list[str] = []
    for line in text.splitlines():
        idx = line.lower().find(lower_q)
        if idx >= 0:
            ql = len(query)
            output.append(line[:idx] + f"\033[94;1m{line[idx:idx+ql]}\033[0m" + line[idx+ql:])
        else:
            output.append(line)
    _paged_print(output)


def _print_find_page(matches: list[tuple], query: str, page: int) -> int:
    total = len(matches)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE
    start = page * PAGE_SIZE
    end = min(start + PAGE_SIZE, total)
    type_labels = {"vuln": "vuln", "tool": "tool", "notes": "notes"}
    print(f"\033[2J\033[H", end="")
    print(f"\n  \033[1mRicerca:\033[0m '\033[94m{query}\033[0m'  —  {total} corrispondenz{'a' if total == 1 else 'e'}\n")

    for i in range(start, end):
        src, label, _, ctx = matches[i]
        tag = type_labels[src]
        print(f"  \033[92m[{i+1}]\033[0m \033[90m[{tag}]\033[0m {label}")
        for snippet in ctx[:2]:
            highlighted = _highlight_snippet(snippet, query)
            print(f"       \033[2m{highlighted}\033[0m")

    print()
    if total_pages > 1:
        bar = ""
        for p in range(total_pages):
            if p == page:
                bar += f" \033[94;1m[{p+1}]\033[0m"
            else:
                bar += f" \033[2m {p+1} \033[0m"
        print(f"  {bar}   \033[2m← → naviga · q esci\033[0m\n")
    else:
        print(f"  \033[2mUsa 'use <num>' per aprire la pagina con il termine evidenziato.\033[0m\n")
    return total_pages


class FindPlugin(ConsolePlugin):
    name = "find"
    summary = "Cerca un testo in vuln, tool e notes"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("query", nargs="+")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        query = " ".join(args.query) if isinstance(args.query, list) else args.query
        if not query.strip():
            print("Specifica una parola da cercare.", file=sys.stderr)
            return 1

        matches = _collect_find_matches(query)
        if not matches:
            print(f"Nessun risultato per '{query}'.")
            return 0

        state._find_results = matches
        state._find_query = query.strip()

        pages = _print_find_page(matches, query, 0)
        _interactive_pages(matches, query, _print_find_page, pages)
        return 0


PLUGINS = [SearchPlugin, FindPlugin]
