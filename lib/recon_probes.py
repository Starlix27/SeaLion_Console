"""Sonde mail e SMB usate da slrecon.sh tramite l'helper di lib/recon.py.

Ogni sonda stampa un riepilogo leggibile su stdout, salva l'output completo
in recon/<id>/raw/ e registra gli eventi per SLWeb.
"""
from __future__ import annotations

import csv
import hashlib
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import signal
import tempfile
import time
from pathlib import Path

from lib.recon import OUTPUT_LIMIT, append_event

# ── Mail ─────────────────────────────────────────────────────────────────────

_MAIL_PORTS = {
    25: ("smtp", False), 465: ("smtp", True), 587: ("smtp", False),
    110: ("pop3", False), 995: ("pop3", True),
    143: ("imap", False), 993: ("imap", True),
}
_MAIL_TIMEOUT = 10
_MAX_REPLY = 65536


def _tls_context() -> ssl.SSLContext:
    """Nessuna verifica: qui interessa leggere il certificato, non fidarsi."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def _reply_complete(proto: str, data: bytes, multiline: bool) -> bool:
    if not data.endswith(b"\n"):
        return False
    last = data.rstrip(b"\r\n").split(b"\n")[-1]
    if proto == "smtp":
        return re.match(rb"\d{3}( |$)", last.rstrip(b"\r")) is not None
    if proto == "pop3":
        return not multiline or last == b"." or data.startswith(b"-ERR")
    return not multiline or re.match(rb"a\d+ ", last) is not None


class _MailSession:
    def __init__(self, target: str, port: int, proto: str, implicit_tls: bool):
        self.proto = proto
        self.target = target
        self.log: list[str] = []
        self.sock = socket.create_connection((target, port), timeout=_MAIL_TIMEOUT)
        self.cert: bytes | None = None
        self.tls_version = ""
        if implicit_tls:
            self.start_tls()

    def start_tls(self) -> None:
        self.sock = _tls_context().wrap_socket(self.sock, server_hostname=self.target)
        self.cert = self.sock.getpeercert(binary_form=True)
        self.tls_version = self.sock.version() or ""
        self.log.append(f"*** TLS attivo ({self.tls_version})")

    def read(self, multiline: bool = False) -> str:
        data = b""
        while len(data) < _MAX_REPLY and not _reply_complete(self.proto, data, multiline):
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            data += chunk
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").strip("\n")
        self.log.append(text)
        return text

    def ask(self, command: str, multiline: bool = True) -> str:
        self.log.append(f">>> {command}")
        self.sock.sendall(command.encode("ascii") + b"\r\n")
        return self.read(multiline)

    def capabilities(self) -> str:
        return self.ask({"smtp": "EHLO sealion.local", "pop3": "CAPA",
                         "imap": "a1 CAPABILITY"}[self.proto])


def parse_auth_methods(proto: str, text: str) -> list[str]:
    """Metodi di autenticazione annunciati da EHLO / CAPA / CAPABILITY."""
    methods: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if proto == "smtp":
            match = re.match(r"\d{3}[- ]AUTH[ =](.*)", line, re.I)
            methods += match.group(1).split() if match else []
        elif proto == "pop3":
            words = line.split()
            if words and words[0].upper() == "SASL":
                methods += words[1:]
            elif line.upper() == "USER":
                methods.append("USER")
        else:
            methods += re.findall(r"\bAUTH=(\S+)", line, re.I)
    return list(dict.fromkeys(m.upper() for m in methods))


def _starttls(session: _MailSession, caps: str) -> bool:
    word, command, success = {
        "smtp": ("STARTTLS", "STARTTLS", r"220"),
        "pop3": ("STLS", "STLS", r"\+OK"),
        "imap": ("STARTTLS", "a2 STARTTLS", r"a2 OK"),
    }[session.proto]
    if not re.search(rf"\b{word}\b", caps, re.I):
        return False
    reply = session.ask(command)
    if not re.search(rf"^{success}", reply, re.I | re.M):
        return False
    session.start_tls()
    return True


def _describe_cert(der: bytes) -> dict:
    info = {"sha256": hashlib.sha256(der).hexdigest(), "output": ""}
    if shutil.which("openssl"):
        result = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer",
             "-dates", "-ext", "subjectAltName"],
            input=der, capture_output=True, timeout=10)
        info["output"] = result.stdout.decode("utf-8", errors="replace").strip()
    for key, pattern in (("subject", r"^subject=\s*(.*)$"), ("issuer", r"^issuer=\s*(.*)$"),
                         ("not_after", r"^notAfter=(.*)$")):
        match = re.search(pattern, info["output"], re.M)
        info[key] = match.group(1).strip() if match else ""
    info["dns_names"] = ", ".join(re.findall(r"DNS:([^,\s]+)", info["output"]))
    return info


def probe_mail(scan_dir: Path, target: str, port: int) -> int:
    proto, implicit = _MAIL_PORTS[port]
    raw_file = f"raw/mail_{port}.txt"
    session = None

    def event(state: str, title: str, **details) -> None:
        append_event(scan_dir, "mail", "tcp", port, state, title,
                     {"raw_file": raw_file, "service": proto, **details})

    error = ""
    try:
        session = _MailSession(target, port, proto, implicit)
        banner = session.read()
        event("banner", f"{port}/tcp {banner.splitlines()[0] if banner else '(banner vuoto)'}",
              output=banner[:OUTPUT_LIMIT])
        print(f"Banner: {banner}")
        clear_caps = session.capabilities()
        caps = clear_caps
        if not implicit:
            try:
                if _starttls(session, clear_caps):
                    caps = session.capabilities()
            except (OSError, ssl.SSLError) as exc:
                error = f"STARTTLS: {exc}"
        methods = list(dict.fromkeys(parse_auth_methods(proto, clear_caps)
                                     + parse_auth_methods(proto, caps)))
        in_clear = [] if implicit else parse_auth_methods(proto, clear_caps)
        names = ", ".join(methods)
        event("auth-methods", f"{port}/tcp AUTH: {names or 'nessun metodo annunciato'}",
              auth=names, auth_without_tls=", ".join(in_clear), output=caps[:OUTPUT_LIMIT])
        print(f"AUTH: {names or 'nessun metodo annunciato'}")
        if in_clear:
            print(f"AUTH senza TLS: {', '.join(in_clear)}")
    except (OSError, ssl.SSLError) as exc:
        error = str(exc) or type(exc).__name__
    if session is not None and session.cert:
        cert = _describe_cert(session.cert)
        event("tls-cert", f"{port}/tcp certificato {cert['subject'] or cert['sha256']}",
              tls_version=session.tls_version, **cert)
        print(f"Certificato TLS ({session.tls_version}):\n{cert['output'] or cert['sha256']}")
    if error:
        append_event(scan_dir, "warning", "tcp", port, "error",
                     f"Sonda mail sulla porta {port} incompleta",
                     {"command": f"mail probe {target}:{port} ({proto})", "stderr": error,
                      "step": "mail", "raw_file": raw_file})
        print(f"Errore: {error}")
    if session is not None:
        session.sock.close()
    log = "\n".join(session.log) if session is not None else ""
    (scan_dir / raw_file).write_text(f"{log}\n{f'!!! {error}' if error else ''}\n",
                                     encoding="utf-8", errors="replace")
    return 1 if error else 0


# ── SMB ──────────────────────────────────────────────────────────────────────

TEXT_EXTENSIONS = frozenset({
    ".txt", ".md", ".ini", ".conf", ".cfg", ".xml", ".json", ".yml", ".yaml",
    ".log", ".csv", ".env",
})
MAX_PREVIEW_BYTES = 65536
MAX_PREVIEW_FILES = 25
MAX_SHARE_ENTRIES = 2000
TREE_DEPTH = 3
SMB_BUDGET = 180  # secondi per l'intera sonda SMB
_ADMIN_SHARES = frozenset({"ADMIN$", "C$", "IPC$"})
_SMBMAP_FLAGS = ["--timeout", "5", "--no-banner", "--no-color"]


def _clean(text: str) -> str:
    """Toglie lo spinner di smbmap, che riscrive la riga con \\r."""
    lines = [line.rstrip("\r").split("\r")[-1].rstrip() for line in text.split("\n")]
    return "\n".join(line for line in lines if line.strip())


def parse_smbmap_shares(text: str) -> list[dict]:
    """Righe "\\tNOME   \\tPERMESSI\\tCOMMENTO" della tabella di smbmap."""
    shares = []
    for line in text.split("\n"):
        match = re.match(r"\t(.+?)\s*\t(READ, WRITE|READ ONLY|WRITE ONLY|NO ACCESS)(?:\t(.*))?$",
                         line)
        if match:
            shares.append({"name": match.group(1), "permissions": match.group(2),
                           "comment": (match.group(3) or "").strip()})
    return shares


def smb_signing(target: str, port: int = 445, timeout: float = 5) -> str | None:
    """required / enabled / disabled dal SecurityMode di SMB2 NEGOTIATE."""
    header = (b"\xfeSMB" + (64).to_bytes(2, "little") + bytes(6) + (0).to_bytes(2, "little")
              + (1).to_bytes(2, "little") + bytes(48))
    dialects = (0x0202, 0x0210, 0x0300, 0x0302)
    body = ((36).to_bytes(2, "little") + len(dialects).to_bytes(2, "little")
            + (1).to_bytes(2, "little") + bytes(6) + os.urandom(16) + bytes(8)
            + b"".join(d.to_bytes(2, "little") for d in dialects))
    packet = header + body
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.sendall(len(packet).to_bytes(4, "big") + packet)
            reply = b""
            while len(reply) < 72:
                chunk = sock.recv(4096)
                if not chunk:
                    return None
                reply += chunk
    except OSError:
        return None
    # 4 byte NetBIOS + 64 di header + 2 di StructureSize, poi SecurityMode.
    if reply[4:8] != b"\xfeSMB" or reply[12:16] != bytes(4):
        return None
    mode = int.from_bytes(reply[70:72], "little")
    return "required" if mode & 2 else "enabled" if mode & 1 else "disabled"


class _SmbProbe:
    def __init__(self, scan_dir: Path, target: str, recs: Path):
        self.scan_dir = scan_dir
        self.target = target
        self.recs = recs
        self.raw = scan_dir / "raw" / "smb.txt"
        self.user = os.environ.get("SLRECON_SMB_USER", "")
        self.password = os.environ.get("SLRECON_SMB_PASS", "")
        self.domain = os.environ.get("SLRECON_SMB_DOMAIN", "")
        self.failed = False
        self.deadline = time.monotonic() + SMB_BUDGET
        self.expired = False

    def event(self, state: str, title: str, **details) -> None:
        append_event(self.scan_dir, "smb", "tcp", 445, state, title,
                     {"raw_file": "raw/smb.txt", **details})

    def warn(self, title: str, command: str, stderr: str) -> None:
        self.failed = True
        append_event(self.scan_dir, "warning", "tcp", 445, "error", title,
                     {"command": command, "stderr": stderr[-600:], "step": "smb",
                      "raw_file": "raw/smb.txt"})
        self.recommend(f"[WARN] {title}")
        print(f"[!] {title}")

    def recommend(self, *lines: str) -> None:
        with open(self.recs, "a", encoding="utf-8", errors="replace") as handle:
            handle.writelines(line.replace("\n", " ") + "\n" for line in lines)

    def run(self, cmd: list[str], timeout: int, cwd: str | None = None) -> str | None:
        """Output combinato del comando, o None se fallisce (con warning)."""
        shown = shlex.join("********" if self.password and a == self.password else a
                           for a in cmd)
        left = self.deadline - time.monotonic()
        if left <= 0:
            if not self.expired:
                self.expired = True
                self.warn(f"SMB: raggiunto il limite di {SMB_BUDGET} s, risultati parziali",
                          shown, "")
            return None
        # Output su file e gruppo di processi separato: allo scadere si chiude
        # tutto, senza aspettare eventuali figli rimasti appesi.
        with tempfile.TemporaryFile() as out:
            try:
                process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out,
                                           stderr=subprocess.STDOUT, cwd=cwd,
                                           start_new_session=True)
            except FileNotFoundError:
                self.warn(f"{cmd[0]} non installato", shown, f"{cmd[0]}: command not found")
                return None
            try:
                code = process.wait(min(timeout, left))
            except subprocess.TimeoutExpired:
                code = 124
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()
            out.seek(0)
            output = out.read()
        text = _clean(output.decode("utf-8", errors="replace"))
        with open(self.raw, "a", encoding="utf-8", errors="replace") as handle:
            handle.write(f"$ {shown}\n{text}\n\n")
        # smbclient esce con 1 quando la sessione è negata: lo legge il chiamante.
        if code not in (0, 1) or "Traceback (most recent call last)" in text:
            reason = "timeout" if code == 124 else f"exit {code}"
            self.warn(f"{cmd[0]} fallito ({reason})", shown, text)
            return None
        return text

    def smbmap(self, user: str, password: str, *extra: str, timeout: int = 90,
               cwd: str | None = None) -> str | None:
        cmd = ["smbmap", "-H", self.target, *_SMBMAP_FLAGS]
        if user:
            cmd += ["-u", user, "-p", password]
            if self.domain and user == self.user:
                cmd += ["-d", self.domain]
        return self.run(cmd + list(extra), timeout, cwd)

    # ── passi ──

    def signing(self) -> None:
        value = smb_signing(self.target)
        if value is None and shutil.which("nmap"):  # host solo SMBv1
            text = self.run(["nmap", "-Pn", "-p", "139,445", "--script", "smb-security-mode",
                             "--script-timeout", "30s", self.target], 60) or ""
            match = re.search(r"message_signing:\s*(\w+)", text)
            if match:
                value = {"supported": "enabled"}.get(match.group(1), match.group(1))
        if value is None:
            self.warn("SMB signing non determinabile", f"SMB NEGOTIATE {self.target}:445",
                      "nessuna risposta SMB2 o SMBv1 utilizzabile")
            return
        self.event("smb-signing", f"SMB signing: {value}", signing=value)
        print(f"SMB signing: {value}")
        if value != "required":
            self.recommend(f"[ENUM] SMB signing {value} on {self.target} — NTLM relay possible")

    def nt_status(self) -> str:
        """Codice NT_STATUS della null session (smbmap non lo riporta)."""
        if not shutil.which("smbclient"):
            return ""
        text = self.run(["smbclient", "-L", f"//{self.target}", "-N"], 30) or ""
        match = re.search(r"NT_STATUS_\w+", text)
        return match.group(0) if match else ""

    def login(self) -> tuple[str, str, str, list[dict]] | None:
        """Prova le credenziali date, oppure null session e poi guest."""
        attempts = ([("credentials", self.user, self.password)] if self.user
                    else [("null session", "", ""), ("guest", "guest", "")])
        fallback = None
        for session, user, password in attempts:
            text = self.smbmap(user, password)
            if text is None:
                return fallback
            found = re.search(r"and (\d+) authenticated session", text)
            authenticated = bool(found and int(found.group(1)))
            denied = "Access denied" in text
            shares = parse_smbmap_shares(text)
            admin = "ADMIN!!!" in text
            status = "" if shares or session != "null session" else self.nt_status()
            if "Detected 0 hosts serving SMB" in text:
                result = "unreachable"
            elif shares:
                result = "ok"
            elif denied or status == "NT_STATUS_ACCESS_DENIED":
                result = "denied"
                status = status or "NT_STATUS_ACCESS_DENIED"
            elif not authenticated:
                result = "login-failed"
            else:
                result = "no-shares"
            label = f"credenziali {user}" if session == "credentials" else session
            title = f"{label}: " + {
                "ok": f"accesso riuscito, {len(shares)} share" + (" (admin)" if admin else ""),
                "denied": "accesso negato (NT_STATUS_ACCESS_DENIED)",
                "login-failed": f"login rifiutato{f' ({status})' if status else ''}",
                "no-shares": "sessione valida, 0 share visibili",
                "unreachable": "porta 445 non raggiungibile",
            }[result]
            self.event("auth-status", title, session=session, result=result,
                       user=user, admin=admin, nt_status=status)
            print(title)
            if shares:
                return session, user, password, shares
            if result == "unreachable":
                return None
        return fallback

    def tree(self, share: str, user: str, password: str) -> None:
        with tempfile.TemporaryDirectory(prefix="slrecon_smb_") as tmp:
            listing = Path(tmp) / "tree.csv"
            text = self.smbmap(user, password, "--no-write-check", "-r", share,
                               "--depth", str(TREE_DEPTH), "--csv", str(listing), timeout=180)
            if text is None or not listing.is_file():
                return
            with open(listing, newline="", encoding="utf-8", errors="replace") as handle:
                rows = [r for r in csv.DictReader(handle)
                        if (r.get("Share") or "") == share and r.get("Path")]
        previews = 0
        for index, row in enumerate(rows):
            if index >= MAX_SHARE_ENTRIES:
                self.event("share-entry", f"{share}: altre {len(rows) - index} voci non mostrate",
                           share=share)
                break
            path = re.sub(r"/+", "/", row["Path"])
            size = int(row["fileSize"]) if (row.get("fileSize") or "").isdigit() else 0
            is_dir = row.get("isDir") == "d"
            info = {"share": share, "path": path, "mtime": row.get("Date") or "",
                    "type": "directory" if is_dir else "file"}
            if not is_dir:
                info["size"] = size
            self.event("share-entry", path + ("/" if is_dir else f" ({size} B)"), **info)
            print(f"  {path}{'/' if is_dir else f'  ({size} B)'}")
            if (is_dir or Path(path).suffix.lower() not in TEXT_EXTENSIONS
                    and Path(path).name.lower() != ".env"):
                continue
            if self.expired or size > MAX_PREVIEW_BYTES or previews >= MAX_PREVIEW_FILES:
                continue
            previews += 1
            self.preview(path, info, user, password)

    def preview(self, path: str, info: dict, user: str, password: str) -> None:
        # smbmap salva nella cwd: una cartella temporanea per ogni file, così il
        # nome scelto dal server non viene mai usato per costruire un percorso.
        with tempfile.TemporaryDirectory(prefix="slrecon_smb_") as tmp:
            if self.smbmap(user, password, "--download", path.replace("/", "\\"),
                           timeout=30, cwd=tmp) is None:
                return
            files = [p for p in Path(tmp).iterdir() if p.is_file() and not p.is_symlink()]
            if not files:
                return
            with open(files[0], "rb") as handle:
                data = handle.read(MAX_PREVIEW_BYTES + 1)
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", errors="replace")
        elif b"\0" in data:
            return  # binario con estensione testuale
        else:
            text = data.decode("utf-8", errors="replace")
        self.event("file-preview", path, **info, preview=text[:OUTPUT_LIMIT],
                   truncated=len(text) > OUTPUT_LIMIT)

    def main(self) -> int:
        self.raw.write_text("", encoding="utf-8")
        access = self.login()
        self.signing()
        if access is None:
            return 1 if self.failed else 0
        session, user, password, shares = access
        admin = any(s["name"].upper() == "ADMIN$" and s["permissions"] == "READ, WRITE"
                    for s in shares)
        for share in shares:
            name, perms = share["name"], share["permissions"]
            self.event("share", f"{name} — {perms}" + (f" — {share['comment']}"
                                                         if share["comment"] else ""),
                       share=name, permissions=perms, comment=share["comment"], session=session)
            print(f"{name}  {perms}  {share['comment']}")
            if "READ" not in perms or (name.upper() in _ADMIN_SHARES and not admin):
                continue
            unc = shlex.quote(f"//{self.target}/{name}")
            login = "-N" if not user else "-U " + shlex.quote(user)
            self.recommend(f'[ENUM] SMB share "{name}" — {perms} access:',
                           f"  → smbclient {unc} {login}")
            if "WRITE" in perms:
                self.recommend("  → WRITABLE! Prova un upload con: put <file>")
        for share in shares:
            if not self.expired and "READ" in share["permissions"] and (
                    share["name"].upper() not in _ADMIN_SHARES or admin):
                self.tree(share["name"], user, password)
        return 1 if self.failed else 0


def probe_smb(scan_dir: Path, target: str, recs: Path) -> int:
    return _SmbProbe(scan_dir, target, recs).main()
