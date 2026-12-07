"""Helper di UI: paging, markdown, banner/sealsay, input interattivo."""
from __future__ import annotations

import platform
import random
import select
import subprocess
import sys
import textwrap
from shutil import get_terminal_size, which

from core.logging_setup import get_logger
from core.paths import (APP_NAME, ASCII_FILE, GIF_FILE, SEALSAY_FILE,
                        TIPS_FILE, version_hash)

log = get_logger("ui")

PAGE_SIZE = 5

try:
    from http_server import get_web_url as _serve_get_url
except Exception:  # noqa: BLE001 - il server web è opzionale
    log.debug("http_server non disponibile: link SLWeb disabilitati")

    def _serve_get_url():
        return None


def _paged_print(lines: list[str], page_size: int = 30) -> None:
    if not sys.stdin.isatty() or len(lines) <= page_size:
        print("\n".join(lines))
        return
    import tty, termios
    pos = 0
    total = len(lines)
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)

    def show_page():
        end = min(pos + page_size, total)
        for line in lines[pos:end]:
            print(line)
        remaining = total - end
        if remaining > 0:
            sys.stdout.write(f"\033[93m--- ↓ continua ({remaining} righe) · Q esci ---\033[0m")
            sys.stdout.flush()

    show_page()
    while pos + page_size < total:
        try:
            tty.setraw(fd)
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                ch2 = sys.stdin.read(1)
                if ch2 == "[":
                    ch3 = sys.stdin.read(1)
                    if ch3 in ("B", "C"):
                        termios.tcsetattr(fd, termios.TCSADRAIN, old)
                        sys.stdout.write("\r\033[K")
                        sys.stdout.flush()
                        pos += page_size
                        show_page()
                        continue
                else:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old)
                    sys.stdout.write("\r\033[K")
                    sys.stdout.flush()
                    return
            elif ch in ("q", "Q"):
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
                return
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


def render_markdown(text: str) -> None:
    try:
        from rich.console import Console
        from rich.markdown import Markdown
        from io import StringIO
        buf = StringIO()
        console = Console(file=buf, force_terminal=True)
        console.print(Markdown(text))
        rendered = buf.getvalue()
    except ImportError:
        rendered = text
    _paged_print(rendered.splitlines())


def _print_web_link(section: str, key: str) -> None:
    url = _serve_get_url()
    if url:
        print(f"\n  \033[96mSLWeb:\033[0m {url}/{section}/{key}\n")


def _read_key() -> str:
    import tty, termios
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            ch2 = sys.stdin.read(1)
            if ch2 == "[":
                ch3 = sys.stdin.read(1)
                if ch3 == "C":
                    return "right"
                if ch3 == "D":
                    return "left"
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "q":
            return "quit"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _highlight_name(name: str, query: str) -> str:
    lower = name.lower()
    ql = query.lower()
    idx = lower.find(ql)
    if idx >= 0:
        return name[:idx] + f"\033[94;1m{name[idx:idx+len(ql)]}\033[0m" + name[idx+len(ql):]
    return name


def _highlight_snippet(text: str, query: str) -> str:
    lower = text.lower()
    ql = query.lower()
    qlen = len(ql)
    if not ql or ql not in lower:
        return text
    parts: list[str] = []
    pos = 0
    while pos < len(text):
        idx = lower.find(ql, pos)
        if idx < 0:
            parts.append(text[pos:])
            break
        parts.append(text[pos:idx])
        parts.append(f"\033[93;1m{text[idx:idx+qlen]}\033[0m\033[2m")
        pos = idx + qlen
    return "".join(parts)


# ---------------------------------------------------------------------------
# Banner / sealsay
# ---------------------------------------------------------------------------

def load_logo() -> str:
    if ASCII_FILE.exists():
        content = ASCII_FILE.read_text(encoding="utf-8", errors="replace").rstrip()
        if content:
            return content
    return APP_NAME


def load_sealsay_art() -> str:
    if SEALSAY_FILE.exists():
        content = SEALSAY_FILE.read_text(encoding="utf-8", errors="replace").rstrip()
        if content:
            return content
    return load_logo()


def load_tips() -> list[str]:
    if TIPS_FILE.exists():
        return [l for l in TIPS_FILE.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    return ["SeaLion"]


def _build_sealsay_bubble(message: str, max_width: int = 40) -> list[str]:
    wrapped: list[str] = []
    for raw_line in message.splitlines() or [""]:
        if len(raw_line) <= max_width:
            wrapped.append(raw_line)
        else:
            wrapped.extend(textwrap.wrap(raw_line, width=max_width) or [""])
    width = max(len(line) for line in wrapped)
    bubble: list[str] = []
    bubble.append(f" .{'─' * (width + 2)}.")
    for line in wrapped:
        bubble.append(f"│  {line.ljust(width)} │")
    bubble.append(f" '{'─' * (width + 2)}'")
    bubble.append("/")
    return bubble


def print_sealsay(message: str) -> None:
    art_lines = load_sealsay_art().splitlines()
    art_width = max(len(l) for l in art_lines) if art_lines else 0

    term_width = get_terminal_size((80, 24)).columns
    bubble_decoration = 6  # "│  " + " │"
    max_text = max(20, term_width - art_width - 2 - bubble_decoration)

    bubble_lines = _build_sealsay_bubble(message, max_width=max_text)
    bubble_height = len(bubble_lines)

    mouth_row = 6
    bubble_start = max(0, mouth_row - bubble_height)

    total = max(len(art_lines), bubble_start + bubble_height)
    for i in range(total):
        art_part = art_lines[i] if i < len(art_lines) else ""
        bubble_idx = i - bubble_start
        if 0 <= bubble_idx < bubble_height:
            print(f"{art_part:<{art_width}}  {bubble_lines[bubble_idx]}")
        else:
            print(art_part)


def print_banner() -> None:
    tip = random.choice(load_tips())
    print_sealsay(tip)
    print(f"\n{APP_NAME} v{version_hash()} — personal tool vault\n")


def _play_ctrlc_gif() -> None:
    if not GIF_FILE.exists():
        print("\033[93m[!]\033[0m GIF non trovata in assets/spinning.gif")
        return

    cols, rows = get_terminal_size((80, 24))
    h = max(10, rows - 2)

    renderer = which("chafa") or which("img2txt")
    if not renderer:
        print("\033[93m[!]\033[0m Installa chafa per la GIF: sudo apt install chafa")
        return

    sys.stdout.write("\033[?1049h\033[H")
    sys.stdout.flush()

    try:
        if "chafa" in renderer:
            cmd = ["chafa", "-w", "9",
                   "-s", f"{cols}x{h}", "--duration=inf", str(GIF_FILE)]
            proc = subprocess.Popen(cmd, stderr=subprocess.DEVNULL)
            proc.wait()
        else:
            while True:
                proc = subprocess.Popen(
                    ["img2txt", "-W", str(cols), "-H", str(h), str(GIF_FILE)],
                    stderr=subprocess.DEVNULL,
                )
                proc.wait()
    except KeyboardInterrupt:
        try:
            proc.terminate()
            proc.wait(timeout=1)
        except Exception:
            pass
    finally:
        sys.stdout.write("\033[?1049l")
        sys.stdout.flush()


# ---------------------------------------------------------------------------
# Notifiche del pet
# ---------------------------------------------------------------------------

_pet_notified: dict[str, int | None] = {"fullness": None, "happiness": None}


def _pet_threshold(value: int) -> int | None:
    if value <= 0:
        return 0
    if value <= 10:
        return 10
    if value <= 30:
        return 30
    return None


def _pet_notify_check() -> list[str]:
    try:
        from lib.pet import _pet_load, _pet_check_needs
        pet = _pet_load()
        needs = _pet_check_needs(pet)
    except Exception:
        log.debug("check pet fallito", exc_info=True)
        return []
    changed = False
    for key in ("fullness", "happiness"):
        th = _pet_threshold(int(pet.get(key, 50)))
        prev = _pet_notified.get(key)
        if th is None:
            if prev is not None:
                _pet_notified[key] = None
        elif prev is None or th < prev:
            _pet_notified[key] = th
            changed = True
    return needs if changed else []


# ---------------------------------------------------------------------------
# Input interattivo
# ---------------------------------------------------------------------------

_COMPLETABLE: list[str] = []
_input_history: list[str] = []


def set_completable(commands: list[str]) -> None:
    """La console registra i comandi completabili dalla registry dei plugin."""
    global _COMPLETABLE
    _COMPLETABLE = sorted(set(commands) | {"exit"})


def _smart_input(prompt: str) -> str | None:
    """Input interattivo: ESC=esci, Ctrl+C=GIF. Ritorna None su ESC."""
    if not sys.stdin.isatty():
        try:
            return input(prompt)
        except EOFError:
            return None

    import tty, termios

    sys.stdout.write(prompt)
    sys.stdout.flush()

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    buf: list[str] = []
    pos = 0
    hist_idx = len(_input_history)
    saved_buf: list[str] = []

    def refresh() -> None:
        text = "".join(buf)
        sys.stdout.write(f"\r\033[K{prompt}{text}")
        back = len(buf) - pos
        if back > 0:
            sys.stdout.write(f"\033[{back}D")
        sys.stdout.flush()

    try:
        tty.setraw(fd)
        while True:
            ready = select.select([sys.stdin], [], [], 60.0)[0]
            if not ready:
                msgs = _pet_notify_check()
                if msgs:
                    sys.stdout.write("\r\033[K")
                    for m in msgs:
                        sys.stdout.write(f"\033[93m  {m}\033[0m\r\n")
                    refresh()
                continue
            ch = sys.stdin.read(1)

            if ch == "\x1b":
                ch2 = sys.stdin.read(1)
                if ch2 == "[":
                    ch3 = sys.stdin.read(1)
                    if ch3 == "A" and _input_history:
                        if hist_idx > 0:
                            if hist_idx == len(_input_history):
                                saved_buf = list(buf)
                            hist_idx -= 1
                            buf = list(_input_history[hist_idx])
                            pos = len(buf)
                            refresh()
                    elif ch3 == "B":
                        if hist_idx < len(_input_history):
                            hist_idx += 1
                            buf = list(saved_buf) if hist_idx == len(_input_history) else list(_input_history[hist_idx])
                            pos = len(buf)
                            refresh()
                    elif ch3 == "C" and pos < len(buf):
                        pos += 1
                        sys.stdout.write("\033[C")
                        sys.stdout.flush()
                    elif ch3 == "D" and pos > 0:
                        pos -= 1
                        sys.stdout.write("\033[D")
                        sys.stdout.flush()
                    elif ch3 == "H":
                        pos = 0
                        refresh()
                    elif ch3 == "F":
                        pos = len(buf)
                        refresh()
                    elif ch3 == "3":
                        if select.select([sys.stdin], [], [], 0.2)[0]:
                            sys.stdin.read(1)
                        if pos < len(buf):
                            buf.pop(pos)
                            refresh()
                elif ch2 == "\x1b":
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                    return None

            elif ch == "\x03":
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                raise KeyboardInterrupt

            elif ch in ("\r", "\n"):
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                line = "".join(buf)
                if line.strip():
                    _input_history.append(line)
                return line

            elif ch in ("\x7f", "\x08"):
                if pos > 0:
                    buf.pop(pos - 1)
                    pos -= 1
                    refresh()

            elif ch == "\x04":
                if not buf:
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                    return None

            elif ch == "\x15":
                buf = buf[pos:]
                pos = 0
                refresh()

            elif ch == "\x0b":
                buf = buf[:pos]
                refresh()

            elif ch == "\x17":
                while pos > 0 and buf[pos - 1] == " ":
                    buf.pop(pos - 1); pos -= 1
                while pos > 0 and buf[pos - 1] != " ":
                    buf.pop(pos - 1); pos -= 1
                refresh()

            elif ch == "\x01":
                pos = 0
                refresh()

            elif ch == "\x05":
                pos = len(buf)
                refresh()

            elif ch == "\x0c":
                sys.stdout.write("\033[2J\033[H")
                refresh()

            elif ch == "\t":
                partial = "".join(buf[:pos]).lstrip()
                if partial and " " not in partial:
                    matches = [c for c in _COMPLETABLE if c.startswith(partial.lower())]
                    if len(matches) == 1:
                        tail = matches[0][len(partial):] + " "
                        for c in tail:
                            buf.insert(pos, c); pos += 1
                        refresh()
                    elif matches:
                        sys.stdout.write("\r\n  " + "  ".join(matches) + "\r\n")
                        refresh()

            elif 32 <= ord(ch) < 127:
                buf.insert(pos, ch)
                pos += 1
                refresh()

    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
