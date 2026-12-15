"""Plugin documentazione: vuln (cheatsheet protocolli) e notes (guide)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from core.logging_setup import get_logger
from core.models import ConsoleState, normalize
from core.paths import NOTES_ROOT, VULN_ROOT
from core.plugin import ConsolePlugin
from core.ui import _print_web_link, render_markdown

log = get_logger("docs")

VULN_CATEGORIES: dict[str, list[str]] = {
    "Trasferimento File": ["ftp", "smb", "nfs"],
    "DNS & Ricognizione": ["dns"],
    "Email": ["smtp", "imap-pop3"],
    "Monitoraggio Rete": ["snmp"],
    "Database": ["mysql", "mssql", "oracle-tns"],
    "Accesso Remoto": ["ssh", "rdp", "winrm", "wmi"],
    "Hardware & Management": ["ipmi"],
}

VULN_ALIASES: dict[str, str] = {
    "imap": "imap-pop3", "pop3": "imap-pop3", "pop": "imap-pop3",
    "imap pop3": "imap-pop3", "imap/pop3": "imap-pop3", "dovecot": "imap-pop3",
    "oracle": "oracle-tns", "tns": "oracle-tns", "oracletns": "oracle-tns", "oracle tns": "oracle-tns",
    "samba": "smb", "cifs": "smb", "netbios": "smb", "rpc": "smb",
    "ftps": "ftp", "tftp": "ftp", "sftp": "ftp", "vsftpd": "ftp",
    "bind": "dns", "bind9": "dns", "nslookup": "dns", "dig": "dns",
    "sshd": "ssh", "openssh": "ssh",
    "mstsc": "rdp", "xfreerdp": "rdp", "rdesktop": "rdp",
    "idrac": "ipmi", "ilo": "ipmi", "bmc": "ipmi",
    "postfix": "smtp", "sendmail": "smtp",
    "nfsd": "nfs", "portmapper": "nfs",
    "mssqlserver": "mssql", "sqlserver": "mssql",
    "mariadb": "mysql", "mysqld": "mysql",
}

VULN_NAMES: dict[str, str] = {
    "ftp": "FTP — File Transfer Protocol",
    "smb": "SMB — Server Message Block",
    "nfs": "NFS — Network File System",
    "dns": "DNS — Domain Name System",
    "smtp": "SMTP — Simple Mail Transfer Protocol",
    "imap-pop3": "IMAP/POP3 — Protocolli di lettura email",
    "snmp": "SNMP — Simple Network Management Protocol",
    "mysql": "MySQL — Database Relazionale",
    "mssql": "MSSQL — Microsoft SQL Server",
    "oracle-tns": "Oracle TNS — Transparent Network Substrate",
    "ipmi": "IPMI — Intelligent Platform Management Interface",
    "ssh": "SSH — Secure Shell",
    "rdp": "RDP — Remote Desktop Protocol",
    "winrm": "WinRM — Windows Remote Management",
    "wmi": "WMI — Windows Management Instrumentation",
}


NOTES_CATEGORIES: dict[str, list[str]] = {
    "Metodologia": ["footprinting", "info-gathering"],
    "Offensive": ["shells", "password-cracking", "network-services"],
    "Post-Exploitation": ["privilege-escalation"],
    "Protocolli": ["ssh-notes", "impacket-notes"],
    "Sistemi Operativi": ["windows-powershell"],
}

NOTES_NAMES: dict[str, str] = {
    "footprinting": "Footprinting — Metodologia di Enumerazione",
    "info-gathering": "Information Gathering — Ricognizione",
    "shells": "Shell & Post-Exploitation — Reverse, Bind, Web Shell, PrivEsc",
    "password-cracking": "Password Cracking — JtR & Hashcat",
    "network-services": "Network Services — WinRM, SSH, RDP, SMB",
    "privilege-escalation": "Privilege Escalation — SUID, Cronjob, sudo, GTFOBins",
    "ssh-notes": "SSH — Note Operative",
    "impacket-notes": "Impacket — Toolkit Python per reti Windows",
    "windows-powershell": "Windows PowerShell — Comandi Facili con Equivalenti Linux",
}


def discover_vulns() -> list[str]:
    if not VULN_ROOT.is_dir():
        return []
    return sorted(p.stem for p in VULN_ROOT.glob("*.md"))


def discover_notes() -> list[str]:
    if not NOTES_ROOT.is_dir():
        return []
    return sorted(
        str(p.relative_to(NOTES_ROOT).with_suffix(""))
        for p in NOTES_ROOT.rglob("*.md")
    )


def _find_note_file(key: str) -> Path | None:
    """Risolve una chiave nota: file singolo o dentro una sottocartella.

    Accetta 'sqli', 'web/sqli' e 'web sqli' (spazi -> '/').
    """
    candidates = [
        NOTES_ROOT / f"{key}.md",
        NOTES_ROOT / f"{key.replace(' ', '/')}.md",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _note_title(note_file: Path) -> str:
    """Titolo dalla prima heading '#' del file (fallback: stem)."""
    try:
        for line in note_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("# "):
                return line[2:].strip()
    except OSError:
        pass
    return note_file.stem


def _extract_vuln_tools(md_text: str) -> list[str]:
    tools: list[str] = []
    in_section = False
    for line in md_text.splitlines():
        if line.startswith("## Tool consigliati"):
            in_section = True
            continue
        if in_section:
            if line.startswith("## "):
                break
            stripped = line.strip()
            if stripped.startswith("- **") and "**" in stripped[4:]:
                name = stripped[4:stripped.index("**", 4)]
                tools.append(name)
    return tools


class VulnPlugin(ConsolePlugin):
    name = "vuln"
    summary = "Mostra cheatsheet (vuln list per elenco)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("protocol", nargs="+")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        raw = " ".join(args.protocol) if isinstance(args.protocol, list) else args.protocol
        key = normalize(raw)

        if key in {"list", "*", "all"}:
            md_parts = ["# Protocolli disponibili\n"]
            available = set(discover_vulns())
            for cat_name, cat_protos in VULN_CATEGORIES.items():
                cat_items = [p for p in cat_protos if p in available]
                if not cat_items:
                    continue
                md_parts.append(f"## {cat_name}\n")
                md_parts.append("| Protocollo | Nome |")
                md_parts.append("|------------|------|")
                for proto_key in cat_items:
                    name = VULN_NAMES.get(proto_key, proto_key)
                    md_parts.append(f"| `{proto_key}` | {name} |")
                md_parts.append("")
            uncategorized = available - {p for ps in VULN_CATEGORIES.values() for p in ps}
            if uncategorized:
                md_parts.append("## Altro\n")
                md_parts.append("| Protocollo | Nome |")
                md_parts.append("|------------|------|")
                for proto_key in sorted(uncategorized):
                    name = VULN_NAMES.get(proto_key, proto_key)
                    md_parts.append(f"| `{proto_key}` | {name} |")
                md_parts.append("")
            md_parts.append(f"**Alias supportati:** `{'`, `'.join(sorted(VULN_ALIASES.keys()))}`\n")
            render_markdown("\n".join(md_parts))
            return 0

        key = VULN_ALIASES.get(key, key)
        vuln_file = VULN_ROOT / f"{key}.md"

        if not vuln_file.exists():
            print(f"Protocollo '{raw}' non trovato.", file=sys.stderr)
            print("Usa 'vuln list' per vedere i protocolli disponibili.")
            return 1

        md_text = vuln_file.read_text(encoding="utf-8", errors="replace")
        _print_web_link("vuln", key)
        render_markdown(md_text)

        state.current_vuln = key
        state.current_tool = None
        tools = _extract_vuln_tools(md_text)
        state.last_vuln_tools = tools
        if tools:
            print(f"\nUsa 'use <num>' per selezionare un tool consigliato (1-{len(tools)}).")

        return 0


class NotesPlugin(ConsolePlugin):
    name = "notes"
    summary = "Mostra una guida (notes list per elenco)"

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        p = subparsers.add_parser(self.name)
        p.add_argument("topic", nargs="+")
        return p

    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        raw = " ".join(args.topic) if isinstance(args.topic, list) else args.topic
        key = normalize(raw)

        if key in {"list", "*", "all"}:
            md_parts = ["# Note disponibili\n"]
            available = set(discover_notes())
            top_level = {n for n in available if "/" not in n}
            grouped: dict[str, list[str]] = {}
            for note_key in sorted(available - top_level):
                folder = note_key.split("/", 1)[0]
                grouped.setdefault(folder, []).append(note_key)
            for cat_name, cat_notes in NOTES_CATEGORIES.items():
                cat_items = [n for n in cat_notes if n in top_level]
                if not cat_items:
                    continue
                md_parts.append(f"## {cat_name}\n")
                md_parts.append("| Chiave | Nome |")
                md_parts.append("|--------|------|")
                for note_key in cat_items:
                    name = NOTES_NAMES.get(note_key, note_key)
                    md_parts.append(f"| `{note_key}` | {name} |")
                md_parts.append("")
            uncategorized = top_level - {n for ns in NOTES_CATEGORIES.values() for n in ns}
            if uncategorized:
                md_parts.append("## Altro\n")
                md_parts.append("| Chiave | Nome |")
                md_parts.append("|--------|------|")
                for note_key in sorted(uncategorized):
                    name = NOTES_NAMES.get(note_key, note_key)
                    md_parts.append(f"| `{note_key}` | {name} |")
                md_parts.append("")
            for folder, folder_notes in grouped.items():
                md_parts.append(f"## {folder.capitalize()}/ — sottocategoria (`notes {folder} <topic>`)\n")
                md_parts.append("| Chiave | Nome |")
                md_parts.append("|--------|------|")
                for note_key in folder_notes:
                    name = NOTES_NAMES.get(note_key) or _note_title(NOTES_ROOT / f"{note_key}.md")
                    md_parts.append(f"| `{note_key}` | {name} |")
                md_parts.append("")
            render_markdown("\n".join(md_parts))
            return 0

        note_file = _find_note_file(key)

        if note_file is None:
            # Magari è una sottocartella: elencane il contenuto
            folder = NOTES_ROOT / key.replace(" ", "/")
            if folder.is_dir():
                md_parts = [f"# Note in `{key.replace(' ', '/')}/`\n",
                            "| Chiave | Nome |", "|--------|------|"]
                for p in sorted(folder.rglob("*.md")):
                    rel = str(p.relative_to(NOTES_ROOT).with_suffix(""))
                    md_parts.append(f"| `{rel}` | {_note_title(p)} |")
                md_parts.append(f"\nApri con `notes {key} <topic>` (es. `notes {key} "
                                f"{sorted(x.stem for x in folder.rglob('*.md'))[0]}`).")
                render_markdown("\n".join(md_parts))
                return 0
            print(f"Nota '{raw}' non trovata.", file=sys.stderr)
            print("Usa 'notes list' per vedere le note disponibili.")
            return 1

        md_text = note_file.read_text(encoding="utf-8", errors="replace")
        rel_key = str(note_file.relative_to(NOTES_ROOT).with_suffix(""))
        _print_web_link("notes", rel_key)
        render_markdown(md_text)
        return 0


PLUGINS = [VulnPlugin, NotesPlugin]
