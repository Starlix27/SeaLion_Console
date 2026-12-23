"""Riepilogo per porta: che servizio c'è e che cosa è stato trovato.

Legge gli eventi di una scansione e, per ogni porta aperta, produce una
didascalia e l'elenco dei risultati. Le operazioni eseguite restano nel
registro eventi: qui entra solo ciò che dice qualcosa sul target.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from lib.recon import PORT_SCAN_TYPES, read_events

MAX_ITEMS = 40  # voci massime per risultato
_LEVELS = {"info": 0, "warn": 1, "high": 2}

# nome nmap → descrizione usata nella didascalia
_ROLES = {
    "ftp": "un server FTP (trasferimento file)", "ssh": "un server SSH (accesso remoto)",
    "telnet": "un server Telnet (accesso remoto in chiaro)",
    "smtp": "un server SMTP (invio posta)", "submission": "un server SMTP (invio posta autenticato)",
    "smtps": "un server SMTP su TLS", "pop3": "un server POP3 (lettura posta)",
    "pop3s": "un server POP3 su TLS", "imap": "un server IMAP (lettura posta)",
    "imaps": "un server IMAP su TLS", "domain": "un server DNS",
    "http": "un server web", "https": "un server web su TLS", "http-proxy": "un server web o proxy",
    "kerberos-sec": "Kerberos: l'host è un domain controller", "kpasswd5": "il cambio password Kerberos",
    "msrpc": "l'endpoint mapper RPC di Windows", "rpcbind": "rpcbind (elenco servizi RPC)",
    "netbios-ssn": "SMB su NetBIOS (condivisione file)", "microsoft-ds": "SMB (condivisione file)",
    "ldap": "un server LDAP (directory)", "ldapssl": "un server LDAP su TLS",
    "globalcatldap": "il Global Catalog di Active Directory",
    "globalcatldapssl": "il Global Catalog di Active Directory su TLS",
    "nfs": "un server NFS (condivisione file)", "nfs_acl": "un server NFS (condivisione file)",
    "mysql": "un database MySQL/MariaDB", "postgresql": "un database PostgreSQL",
    "ms-sql-s": "un database Microsoft SQL Server", "oracle-tns": "un database Oracle",
    "mongodb": "un database MongoDB", "mongod": "un database MongoDB",
    "redis": "un server Redis (chiave-valore)", "ms-wbt-server": "RDP (desktop remoto)",
    "vnc": "un server VNC (desktop remoto)", "snmp": "un agente SNMP (monitoraggio)",
    "ajp13": "il connettore AJP di Tomcat", "wsman": "WinRM (gestione remota Windows)",
    "ntp": "un server NTP (orario)", "netbios-ns": "il servizio nomi NetBIOS",
    "ncacn_http": "RPC su HTTP di Windows", "mc-nmf": ".NET Message Framing (Windows)",
    "tcpwrapped": "un servizio che chiude subito la connessione",
}
_PORT_SERVICES = {5985: "wsman", 5986: "wsman", 47001: "wsman"}
# Servizio atteso quando la fase porte non è stata eseguita (--phase services).
_DEFAULT_SERVICES = {21: "ftp", 22: "ssh", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos-sec",
                     110: "pop3", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
                     445: "microsoft-ds", 465: "smtps", 587: "submission", 993: "imaps",
                     995: "pop3s", 2049: "nfs", 3306: "mysql", 3389: "ms-wbt-server",
                     5432: "postgresql", 6379: "redis", 27017: "mongodb"}

# Script senza informazioni utili sul target, o già coperti da altri risultati.
_IGNORED_SCRIPTS = frozenset({
    "http-headers", "ssl-date", "clock-skew", "smb2-time", "fingerprint-strings",
    "http-server-header", "tls-nextprotoneg", "tls-alpn", "smb2-capabilities", "msrpc-enum",
    "path-mtu", "qscan", "unusual-port", "banner", "http-date", "http-comments-displayer",
    "http-useragent-tester", "http-fetch", "http-mobileversion-checker", "http-xssed",
    "http-referer-checker", "firewalk", "traceroute-geolocation", "resolveall", "fcrdns",
    "dns-blacklist", "whois-ip", "whois-domain", "asn-query", "ipidseq", "hostmap-crtsh",
    "port-states", "reverse-index", "smb-mbenum", "ssl-cert-intaddr", "http-security-headers",
    "http-vhosts", "ssl-known-key", "http-grep",
})
# Doppioni in inglese di eventi già strutturati.
_REDUNDANT = re.compile(
    r"^Web server on |search for CVEs$|^robots\.txt found| redirects to |^SMB signing |^SMB share ")
_NO_RESULT = re.compile(
    r"^\s*(ERROR|false$|Couldn't find|Couldn't |Could not|No (accounts|previously)|"
    r"TIMEOUT|SMB: Couldn't|Failed|Invalid|\(no output\))", re.I)


def _lines(text: str) -> list[str]:
    return [line.strip().lstrip("|_ ").strip() for line in str(text or "").splitlines()
            if line.strip(" |_\t")]


def _field(text: str, name: str) -> str:
    match = re.search(rf"^\s*[|_ ]*{name}\s*[:=]\s*(.+)$", text or "", re.I | re.M)
    return match.group(1).strip() if match else ""


def _join(items: list[str], limit: int = 5) -> str:
    items = [str(i) for i in items]
    if len(items) > limit:
        return ", ".join(items[:limit]) + f" e altri {len(items) - limit}"
    return " e ".join([", ".join(items[:-1]), items[-1]]) if len(items) > 1 else "".join(items)


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


class _Port:
    def __init__(self, port: int, proto: str):
        self.port, self.proto = port, proto
        self.service = self.product = self.version = self.extra = ""
        self.findings: dict[str, dict] = {}
        self.say: list[tuple[int, str]] = []   # (ordine, frase della didascalia)
        self.next: list[str] = []
        self.failed = 0
        self.data: dict = {}

    def add(self, label: str, items, level: str = "info") -> None:
        items = [items] if isinstance(items, str) else list(items)
        entry = self.findings.setdefault(label, {"label": label, "level": level, "items": []})
        if _LEVELS[level] > _LEVELS[entry["level"]]:
            entry["level"] = level
        for item in items:
            item = str(item).strip()
            if item and item not in entry["items"]:
                entry["items"].append(item)
        if not entry["items"]:
            del self.findings[label]

    def tell(self, sentence: str, order: int = 5) -> None:
        if sentence not in [s for _, s in self.say]:
            self.say.append((order, sentence))

    def suggest(self, text: str) -> None:
        if text not in self.next:
            self.next.append(text)

    def bucket(self, name: str) -> list:
        return self.data.setdefault(name, [])


# ── Script NSE ───────────────────────────────────────────────────────────────

def _nse_certificate(p: _Port, out: str) -> None:
    subject = re.search(r"commonName=([^/\n]+)", out)
    names = re.findall(r"DNS:([^,\s]+)", out)
    expiry = re.search(r"Not valid after:\s*(\S+)", out)
    p.bucket("cert").append((subject.group(1).strip() if subject else "", names,
                             expiry.group(1)[:10] if expiry else ""))


def _nse_ciphers(p: _Port, out: str) -> None:
    versions = re.findall(r"^\s*[|_ ]*((?:TLS|SSL)v[\d.]+):", out, re.M)
    old = [v for v in versions if v in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")]
    grade = _field(out, "least strength")
    if versions:
        p.add("Versioni TLS", ", ".join(versions) + (f" (grado minimo {grade})" if grade else ""),
              "warn" if old else "info")
    if old:
        p.tell(f"Accetta ancora versioni TLS obsolete ({_join(old)}).", 7)


def _nse_ftp_anon(p: _Port, out: str) -> None:
    if "login allowed" not in out.lower():
        return
    files = [line for line in _lines(out) if re.match(r"[-dl][rwx-]{9}|\d\d-\d\d-\d\d", line)]
    p.add("Accesso anonimo", "consentito", "high")
    p.add("File visibili via FTP", files)
    p.tell("Consente l'accesso anonimo"
           + (f" e mostra {_count(len(files), 'elemento', 'elementi')}." if files else "."), 1)
    p.suggest("Scaricare i file accessibili e verificare se la cartella è scrivibile.")


def _nse_ntlm(p: _Port, out: str) -> None:
    names = {k: _field(out, k) for k in ("DNS_Computer_Name", "DNS_Domain_Name",
                                         "NetBIOS_Computer_Name", "Product_Version")}
    host = names["DNS_Computer_Name"] or names["NetBIOS_Computer_Name"]
    if host:
        p.add("Nome host", host)
        p.add("Dominio", names["DNS_Domain_Name"])
        p.tell(f"Rivela il nome host {host}"
               + (f" e il dominio {names['DNS_Domain_Name']}." if names["DNS_Domain_Name"] else "."), 3)
    if names["Product_Version"]:
        p.add("Versione Windows", names["Product_Version"])


def _nse_smb_os(p: _Port, out: str) -> None:
    system = _field(out, "OS")
    host = _field(out, "FQDN") or _field(out, "Computer name")
    domain = _field(out, "Domain name")
    p.add("Sistema operativo", system)
    p.add("Nome host", host)
    p.add("Dominio", domain)
    if system:
        p.tell(f"Il sistema dichiarato è {system}.", 2)


def _nse_ldap_rootdse(p: _Port, out: str) -> None:
    host, base = _field(out, "dnsHostName"), _field(out, "defaultNamingContext") or _field(out, "rootDomainNamingContext")
    p.add("Nome host", host)
    p.add("Base DN", base)
    if base:
        domain = ".".join(re.findall(r"DC=([^,]+)", base, re.I))
        p.tell(f"Gestisce il dominio {domain or base}" + (f" dall'host {host}." if host else "."), 2)


def _nse_robots(p: _Port, out: str) -> None:
    for line in _lines(out)[1:]:
        p.bucket("robots").extend(line.split())


def _nse_http_enum(p: _Port, out: str) -> None:
    p.bucket("paths").extend(line for line in _lines(out) if line.startswith("/"))


def _nse_methods(p: _Port, out: str) -> None:
    risky = _field(out, "Potentially risky methods")
    if risky:
        p.add("Metodi HTTP rischiosi", risky, "warn")
        p.tell(f"Accetta metodi HTTP potenzialmente pericolosi ({risky.replace(' ', ', ')}).", 6)


def _nse_title(p: _Port, out: str) -> None:
    redirect = re.search(r"redirect to (\S+)", out)
    if redirect:
        p.data["redirect"] = redirect.group(1)
        return
    title = (_lines(out) or [""])[0]
    if title and not title.startswith("Site doesn't have a title"):
        p.add("Titolo pagina", title)
        p.tell(f"La pagina principale si intitola “{title}”.", 2)


def _nse_capabilities(p: _Port, out: str) -> None:
    p.add("Funzioni annunciate", " ".join(_lines(out)))


def _nse_relay(p: _Port, out: str) -> None:
    if re.search(r"is an open relay", out, re.I):
        p.add("Open relay", "il server inoltra posta per chiunque", "high")
        p.tell("È un open relay: inoltra posta di mittenti esterni.", 1)


def _nse_users(p: _Port, out: str) -> None:
    if _NO_RESULT.search(out):
        return
    users = []
    for line in _lines(out):
        match = re.match(r"(?:[^\\\s]+\\)?([\w.$-]+)(?: \(RID: \d+\))?$", line)
        if match:
            users.append(match.group(1))
    p.bucket("users").extend(users)


def _nse_signing(p: _Port, out: str) -> None:
    low = out.lower()
    if "message signing" in low and "smb_signing" not in p.data:
        p.data["smb_signing"] = "required" if "enabled and required" in low else "enabled"


def _nse_zone(p: _Port, out: str) -> None:
    names = [line.split()[0] for line in _lines(out) if len(line.split()) > 1]
    if names:
        p.add("Trasferimento di zona", list(dict.fromkeys(names)), "high")
        p.tell(f"Consente il trasferimento di zona ({_count(len(names), 'record', 'record')}).", 1)
        p.suggest("Aggiungere i nomi trovati a /etc/hosts e controllarli uno per uno.")


def _nse_nfs(p: _Port, out: str) -> None:
    exports = [line for line in _lines(out) if line.startswith("/")]
    if exports:
        p.add("Cartelle esportate", exports, "warn")
        p.tell(f"Esporta {_join(exports, 3)}.", 1)
        p.suggest("Montare le cartelle esportate e controllare permessi e no_root_squash.")


def _nse_empty_password(p: _Port, out: str) -> None:
    accounts = [line for line in _lines(out) if "empty password" in line]
    if accounts:
        p.add("Account senza password", accounts, "high")
        p.tell("Accetta account senza password.", 1)


def _nse_hostkey(p: _Port, out: str) -> None:
    p.add("Chiavi host", re.findall(r"\(([A-Z0-9]+)\)", out))


_NSE = {
    "ssl-cert": _nse_certificate, "ssl-enum-ciphers": _nse_ciphers, "ftp-anon": _nse_ftp_anon,
    "rdp-ntlm-info": _nse_ntlm, "http-ntlm-info": _nse_ntlm, "ms-sql-ntlm-info": _nse_ntlm,
    "smtp-ntlm-info": _nse_ntlm, "smb-os-discovery": _nse_smb_os, "ldap-rootdse": _nse_ldap_rootdse,
    "http-robots.txt": _nse_robots, "http-enum": _nse_http_enum, "http-methods": _nse_methods,
    "http-title": _nse_title, "smtp-commands": _nse_capabilities,
    "pop3-capabilities": _nse_capabilities, "imap-capabilities": _nse_capabilities,
    "smtp-open-relay": _nse_relay, "smtp-enum-users": _nse_users, "smb-enum-users": _nse_users,
    "smb-security-mode": _nse_signing, "smb2-security-mode": _nse_signing,
    "dns-zone-transfer": _nse_zone, "nfs-showmount": _nse_nfs,
    "mysql-empty-password": _nse_empty_password, "ssh-hostkey": _nse_hostkey,
}


def _script(p: _Port, details: dict) -> None:
    name, out = str(details.get("script") or ""), str(details.get("output") or "")
    if re.search(r"State:\s*(LIKELY )?VULNERABLE", out):
        lines = _lines(out)
        title = next((lines[i + 1] for i, line in enumerate(lines[:-1])
                      if line.rstrip(":") == "VULNERABLE"), name)
        cves = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d+", out)))
        p.add("Vulnerabilità", title + (f" ({', '.join(cves)})" if cves else ""), "high")
        p.tell(f"Risulta vulnerabile: {title}{f' ({cves[0]})' if cves else ''}.", 0)
        return
    if name in _IGNORED_SCRIPTS or not out.strip():
        return
    if name in _NSE:
        _NSE[name](p, out)
    elif not _NO_RESULT.search(out) and "NOT VULNERABLE" not in out:
        p.add(name, [line[:200] for line in _lines(out)[:12]])


# ── Altri eventi ─────────────────────────────────────────────────────────────

def _web(p: _Port, state: str, title: str, d: dict) -> None:
    if state == "headers":
        p.product = p.product or str(d.get("product") or "")
        p.add("Server", str(d.get("product") or ""))
        if d.get("powered_by"):
            p.add("Tecnologia", str(d["powered_by"]))
            p.tell(f"L'applicazione usa {d['powered_by']}.", 2)
    elif state == "redirect":
        p.data["redirect"] = str(d.get("location") or "")
    elif state == "empty-root":
        p.add("Pagina principale", f"vuota (HTTP {d.get('status') or '?'})", "warn")
        p.tell("La pagina principale è vuota: i contenuti sono su altri percorsi o altri nomi host.", 3)
    elif state == "robots":
        for line in _lines(d.get("output")):
            match = re.match(r"(?:dis)?allow:\s*(\S+)", line, re.I)
            if match:
                p.bucket("robots").append(match.group(1))
    elif d.get("path"):
        p.bucket("paths").append(f"{d['path']} (HTTP {d.get('status')})")
    else:
        _generic(p, title, d)


def _wordlist(p: _Port, title: str, d: dict) -> None:
    tool = str(d.get("tool") or "").split(":")[0]
    text = re.sub(r"^\[[^\]]*\]\s*", "", title).strip()
    if tool in ("ferox", "gobuster"):
        ferox = re.match(r"(\d{3})\s+\S+\s+.*?(https?://\S+)", text)
        gobuster = re.match(r"(/?\S+)\s+\(Status: (\d{3})\)", text)
        if ferox:
            path = re.sub(r"^https?://[^/]+", "", ferox.group(2)) or "/"
            p.bucket("paths").append(f"{path} (HTTP {ferox.group(1)})")
        elif gobuster:
            p.bucket("paths").append(f"/{gobuster.group(1).lstrip('/')} (HTTP {gobuster.group(2)})")
    elif tool == "vhost":
        if re.fullmatch(r"[\w.-]+", text):
            p.bucket("vhosts").append(text)
    elif tool == "nikto":
        if text.startswith("+ ") and not re.match(
                r"\+ (Target |Start Time|End Time|Server:|\d+ (host|requests)|No CGI)", text):
            p.add("Segnalazioni Nikto", text[2:])
    elif tool == "arjun":
        if "arameter" in text:
            p.add("Parametri", text)
    elif tool == "wpscan" and text.startswith("[!]"):
        p.add("WordPress", text[3:], "warn")


def _mail(p: _Port, state: str, d: dict) -> None:
    if state == "banner":
        p.add("Banner", (_lines(d.get("output")) or [""])[0])
    elif state == "auth-methods" and d.get("auth"):
        p.add("Metodi di accesso", str(d["auth"]))
        clear = str(d.get("auth_without_tls") or "")
        p.tell(f"Accetta l'autenticazione con {_join(str(d['auth']).split(', '))}"
               + (", anche senza cifratura." if clear else "."), 3)
        if clear:
            p.add("Accesso senza TLS", clear, "warn")
        if "NTLM" in str(d["auth"]):
            p.suggest("Con NTLM si può ricavare il nome dell'host e del dominio dalla challenge.")
    elif state == "tls-cert":
        subject = re.search(r"CN\s*=\s*([^,/]+)", str(d.get("subject") or ""))
        p.bucket("cert").append((subject.group(1).strip() if subject else "",
                                 [n for n in str(d.get("dns_names") or "").split(", ") if n],
                                 str(d.get("not_after") or "")))


def _smb(p: _Port, state: str, title: str, d: dict) -> None:
    if state == "smb-signing":
        p.data["smb_signing"] = d.get("signing")
    elif state == "auth-status":
        if d.get("result") in ("ok", "no-shares"):
            session = str(d.get("session"))
            who = f"le credenziali di {d.get('user')}" if session == "credentials" else session
            p.data.setdefault("session", who)
            p.add("Accesso SMB", title, "high" if d.get("admin") else
                  "info" if session == "credentials" else "warn")
        else:
            p.data.setdefault("denied", title)
            p.add("Accesso SMB", title)
    elif state == "share":
        p.bucket("shares").append((str(d.get("share")), str(d.get("permissions")),
                                   str(d.get("comment") or "")))
    elif state == "share-entry" and d.get("type") == "file":
        p.bucket("files").append(str(d.get("path")))
    elif state == "file-preview":
        p.bucket("previews").append(str(d.get("path")))
        if re.search(r"passw(or)?d|pwd\s*[=:]|secret|BEGIN [A-Z ]*PRIVATE KEY",
                     str(d.get("preview") or ""), re.I):
            p.add("File con possibili credenziali", str(d.get("path")), "high")
            p.bucket("secrets").append(str(d.get("path")))
    elif state == "smb1":
        p.add("Protocollo obsoleto", d.get("items") or [], "warn")
        p.tell("Accetta ancora il protocollo obsoleto SMB 1.0.", 6)
    elif state == "users":
        p.bucket("users").extend(d.get("items") or [])
    elif state in ("groups", "policy", "domain-info", "os-info"):
        label = {"groups": "Gruppi", "policy": "Criteri password",
                 "domain-info": "Dominio", "os-info": "Sistema operativo"}[state]
        p.add(label, d.get("items") or [])
        if state in ("domain-info", "os-info") and d.get("summary"):
            p.tell(str(d["summary"]), 2)


def _generic(p: _Port, title: str, d: dict) -> None:
    if _REDUNDANT.search(title):
        return
    text = re.sub(r"\s+[—–-]+\s+[^—–]*:$|:$", "", title).strip()
    high = d.get("severity") == "high"
    p.add("Risultati", text, "high" if high else "warn")
    if high:
        p.tell(f"{text}.", 1)


# ── Didascalia ───────────────────────────────────────────────────────────────

def _finish(p: _Port) -> dict:
    data = p.data
    if data.get("redirect"):
        p.add("Redirect", data["redirect"])
        p.tell(f"Reindirizza a {data['redirect']}.", 2)
        host = re.match(r"https?://([^/:]+)", data["redirect"])
        if host and not re.fullmatch(r"[\d.]+", host.group(1)):
            p.suggest(f"Aggiungere {host.group(1)} a /etc/hosts e analizzare quel sito.")
    if not p.service:
        p.service = _DEFAULT_SERVICES.get(p.port, "")
    seen_names = set()
    for common, names, expiry in data.get("cert", []):
        every = list(dict.fromkeys(filter(None, [common, *names])))
        if every and frozenset(every) not in seen_names:
            seen_names.add(frozenset(every))
            p.add("Certificato TLS", _join(every, 20) + (f" (scade {expiry})" if expiry else ""))
            p.tell(f"Il certificato è intestato a {_join(every, 4)}.", 4)
    paths = list(dict.fromkeys(data.get("paths", [])))
    if paths:
        p.add("Percorsi trovati", paths)
        p.tell(f"{_count(len(paths), 'percorso raggiungibile', 'percorsi raggiungibili')}: "
               f"{_join(paths, 4)}.", 4)
    robots = list(dict.fromkeys(data.get("robots", [])))
    if robots:
        p.add("Percorsi in robots.txt", robots)
        p.tell(f"robots.txt nomina {_join(robots, 4)}.", 5)
    vhosts = list(dict.fromkeys(data.get("vhosts", [])))
    if vhosts:
        p.add("Virtual host", vhosts, "warn")
        p.tell(f"Risponde anche ai virtual host {_join(vhosts, 5)}.", 3)
        p.suggest("Aggiungere i virtual host a /etc/hosts e analizzarli separatamente.")
    signing = data.get("smb_signing")
    if signing:
        label = {"required": "obbligatoria", "enabled": "attiva ma non obbligatoria",
                 "disabled": "disattivata"}.get(signing, str(signing))
        p.add("Firma SMB", label, "info" if signing == "required" else "warn")
        if signing != "required":
            p.tell(f"La firma SMB è {label}.", 5)
            p.suggest("Senza firma obbligatoria è possibile un attacco NTLM relay verso questo host.")
    shares = list(dict.fromkeys(data.get("shares", [])))
    if shares:
        writable = [n for n, perms, _ in shares if "WRITE" in perms]
        readable = [n for n, perms, _ in shares if "READ" in perms and n.upper() != "IPC$"]
        p.add("Condivisioni", [f"{n} — {perms}{f' — {c}' if c else ''}" for n, perms, c in shares],
              "high" if writable else "warn" if readable else "info")
        text = f"Con {data.get('session', 'la sessione usata')} si vedono " \
               f"{_count(len(shares), 'condivisione', 'condivisioni')}"
        if readable:
            text += f"; leggibili: {_join(readable)}"
        if writable:
            text += f"; scrivibili: {_join(writable)}"
            p.suggest("Verificare che cosa legge o esegue i file nelle condivisioni scrivibili.")
        p.tell(text + ".", 1)
    elif data.get("denied") and "session" not in data:
        p.tell("L'accesso senza credenziali è rifiutato.", 3)
    files = list(dict.fromkeys(data.get("files", [])))
    if files:
        p.add("File nelle condivisioni", files)
        p.tell(f"Contengono {_count(len(files), 'file', 'file')}, "
               f"tra cui {_join(files, 3)}." if len(files) > 3 else
               f"Contengono {_join(files, 3)}.", 2)
    secrets = list(dict.fromkeys(data.get("secrets", [])))
    if secrets:
        p.tell(f"{_join(secrets, 3)} {'sembra' if len(secrets) == 1 else 'sembrano'} "
               "contenere credenziali.", 1)
    users = list(dict.fromkeys(data.get("users", [])))
    if users:
        p.add("Utenti", users, "warn")
        p.tell(f"{_count(len(users), 'utente ricavato', 'utenti ricavati')}: "
               f"{_join([u.split(' ')[0] for u in users], 6)}.", 2)
        p.suggest("Usare l'elenco utenti per provare password deboli, rispettando la soglia di blocco.")

    base = p.service.removeprefix("ssl/")
    role = _ROLES.get(_PORT_SERVICES.get(p.port, base), "")
    if not role:
        role = f"il servizio {base}" if base not in ("", "unknown") else "un servizio non identificato"
    if p.service.startswith("ssl/") and "TLS" not in role:
        role += " su TLS"
    software = " ".join(filter(None, (p.product, p.version)))
    first = f"Qui risponde {role}" + (f": {software}" if software else "")
    first += f" ({p.extra})." if p.extra else "."
    if role == _ROLES["kerberos-sec"]:
        first = "Qui risponde Kerberos: l'host è quasi certamente un domain controller."
    body = [s for _, s in sorted(p.say, key=lambda item: item[0])]
    if not body:
        body = ["Oltre al servizio non è emerso altro."] if software or base not in ("", "unknown") \
            else ["Il servizio non ha rivelato altre informazioni."]
    findings = sorted(p.findings.values(), key=lambda f: -_LEVELS[f["level"]])
    for finding in findings:
        extra = len(finding["items"]) - MAX_ITEMS
        finding["items"] = [i[:300] for i in finding["items"][:MAX_ITEMS]]
        if extra > 0:
            finding["more"] = extra
    return {
        "port": p.port, "proto": p.proto, "service": p.service or "sconosciuto",
        "software": software, "extra": p.extra, "caption": " ".join([first, *body[:7]]),
        "findings": findings, "next": p.next[:4], "failed_checks": p.failed,
        "level": max((f["level"] for f in findings), key=_LEVELS.get, default="info"),
    }


def port_summaries(scan_dir: Path) -> dict:
    """{"host": [...], "ports": [...]} ricavato dagli eventi della scansione."""
    events, after = [], 0
    while True:
        chunk, last = read_events(Path(scan_dir), after)
        if not chunk:
            break
        events += chunk
        after = last

    ports: dict[tuple[int, str], _Port] = {}
    host: list[dict] = []
    for e in events:
        if e["scan_type"] in PORT_SCAN_TYPES and e["state"] == "open" and e["port"]:
            proto = e["proto"] or "tcp"
            p = ports.setdefault((e["port"], proto), _Port(e["port"], proto))
            d = e["details"]
            # -sV è più preciso: il nome dato dalle altre scansioni è solo la porta.
            if e["scan_type"] in ("service_version", "udp") or not p.service:
                p.service = str(d.get("service") or p.service)
            for key, attr in (("product", "product"), ("version", "version"), ("extrainfo", "extra")):
                if d.get(key):
                    setattr(p, attr, str(d[key]))
    known = {number for number, proto in ports if proto == "tcp"}

    def target_port(e: dict) -> _Port | None:
        number, proto = e["port"], e["proto"] or "tcp"
        if not number:
            return None
        if (number, proto) not in ports:
            # La sonda SMB usa 445 e quella LDAP 389 anche se è aperta l'altra.
            twin = {445: 139, 389: 636}.get(number)
            if twin in known:
                number = twin
            elif known and e["scan_type"] == "service_version" and (number, "udp") in ports:
                proto = "udp"
            elif e["scan_type"] == "warning":
                return None
        return ports.setdefault((number, proto), _Port(number, proto))

    for e in events:
        kind, state, title, d = e["scan_type"], e["state"], e["title"], e["details"]
        if kind == "os_detect" and state == "os":
            host.append({"label": "Sistema operativo (stima)", "text": title})
            continue
        if kind == "udp" or (kind in PORT_SCAN_TYPES and state != "finding"):
            if state != "script-output":
                continue
        p = target_port(e)
        if p is None:
            continue
        if kind == "warning":
            p.failed += 1
        elif state == "script-output":
            _script(p, d)
        elif kind == "web":
            _web(p, state, title, d)
        elif kind == "wordlists":
            _wordlist(p, title, d)
        elif kind == "mail":
            _mail(p, state, d)
        elif kind == "smb":
            _smb(p, state, title, d)
        elif state == "finding":
            _generic(p, title, d)
    return {"host": host[:1], "ports": [_finish(ports[key]) for key in sorted(ports)]}


def summary_text(scan_dir: Path) -> str:
    """Lo stesso riepilogo per il terminale e per report.txt."""
    import textwrap
    data = port_summaries(scan_dir)
    if not data["ports"]:
        return "Nessuna porta aperta trovata."
    out = [f"{h['label']}: {h['text']}" for h in data["host"]] + ([""] if data["host"] else [])
    marks = {"high": "!!", "warn": " !", "info": "  "}
    for p in data["ports"]:
        head = f"{p['port']}/{p['proto']}"
        out.append(f"┌─ {head:<10} {p['service']:<16} {p['software']}".rstrip())
        out += [f"│  {line}" for line in textwrap.wrap(p["caption"], 86)]
        if p["findings"]:
            out.append("│")
        for f in p["findings"]:
            items = f["items"][:6]
            hidden = len(f["items"]) - len(items) + f.get("more", 0)
            text = "; ".join(items) + (f"; … altri {hidden}" if hidden else "")
            wrapped = textwrap.wrap(text, 78, initial_indent="", subsequent_indent="     ")
            out.append(f"│ {marks[f['level']]} {f['label']}: {wrapped[0] if wrapped else ''}")
            out += [f"│  {line}" for line in wrapped[1:]]
        out += [f"│  → {hint}" for hint in p["next"]]
        out += ["└─", ""]
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", "\n".join(out))


# ── enum4linux-ng ────────────────────────────────────────────────────────────

def enum4linux_events(path: Path, port: int = 445) -> list[dict]:
    """Eventi SMB dal JSON di enum4linux-ng (anche parziale)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    events = []

    def add(state: str, title: str, items: list[str], **details) -> None:
        if items:
            events.append({"scan_type": "smb", "proto": "tcp", "port": port, "state": state,
                           "title": title, "details": {"raw_file": "raw/enum4linux.json",
                                                       "items": items, **details}})

    def section(name: str) -> dict:
        value = data.get(name)
        return value if isinstance(value, dict) else {}

    def pairs(values: dict) -> list[str]:
        return [f"{k}: {v}" for k, v in values.items()
                if v not in (None, "", "not supported", "unknown")
                and not isinstance(v, (dict, list)) and not str(v).startswith("failed on")]

    domain = section("smb_domain_info")
    fqdn, dns = domain.get("FQDN"), domain.get("DNS domain")
    add("domain-info", f"Host {fqdn or domain.get('NetBIOS computer name')}", pairs(domain),
        summary=f"L'host si chiama {fqdn}" + (f", dominio {dns}." if dns and dns != fqdn else ".")
        if fqdn else "")
    system = section("os_info")
    add("os-info", str(system.get("OS") or "Sistema operativo"), pairs(system),
        summary=f"Il sistema dichiarato è {system['OS']}."
        if system.get("OS") not in (None, "", "unknown") else "")
    dialects = section("smb_dialects").get("Supported dialects")
    if isinstance(dialects, dict) and dialects.get("SMB 1.0"):
        add("smb1", "SMB 1.0 attivo", ["SMB 1.0 attivo"])
    users = []
    for rid, user in section("users").items():
        if isinstance(user, dict) and user.get("username"):
            note = user.get("description")
            users.append(f"{user['username']} (RID {rid})"
                         + (f" — {note}" if note and note != "(null)" else ""))
    add("users", f"{len(users)} utenti enumerati", users)
    groups = [f"{g.get('groupname')} ({g.get('type')})" for g in section("groups").values()
              if isinstance(g, dict) and g.get("groupname")]
    add("groups", f"{len(groups)} gruppi enumerati", groups)
    policy = [line for values in section("policy").values() if isinstance(values, dict)
              for line in pairs(values)]
    add("policy", "Criteri password e blocco account", policy)
    return events
