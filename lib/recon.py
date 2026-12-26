"""Comando `recon` e archivio delle scansioni in recon/<scan_id>/.

Il modulo è usato in tre modi:
  - dalla console (`cmd_recon`), che assegna il numero e lancia slrecon.sh;
  - da http_server.py, che legge meta.json / events.ndjson per SLWeb;
  - da slrecon.sh, come helper a riga di comando (`python3 lib/recon.py …`),
    per registrare step ed eventi mentre la scansione è in corso.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from shutil import which

if __package__ in (None, ""):
    # Eseguito come script: sys.path[0] sarebbe lib/, serve la root.
    sys.path[0] = str(Path(__file__).resolve().parent.parent)

from core.paths import PROJECT_ROOT, RECON_ROOT


SLRECON_SCRIPT = PROJECT_ROOT / "static" / "slrecon.sh"

SCAN_STEPS = (
    "host_discovery", "tcp_normal", "tcp_pn", "tcp_no_arp", "tcp_full",
    "service_version", "os_detect", "tcp_ack", "ipv6", "udp", "nse",
    "web", "mail", "smb", "wordlists",
)
SCAN_TYPES = SCAN_STEPS + ("warning",)
PORT_SCAN_TYPES = frozenset({
    "tcp_normal", "tcp_pn", "tcp_no_arp", "tcp_full", "service_version",
    "ipv6", "udp",
})
OUTPUT_LIMIT = 8192          # caratteri massimi per output/preview in un evento
STREAM_EVENT_LIMIT = 2000    # eventi massimi per singolo job wordlist
FILTERED_THRESHOLD = 0.80    # oltre questa quota parte lo scan ACK
_ID_WIDTH = 4


# ── Archivio scansioni ───────────────────────────────────────────────────────

def _now(timespec: str = "seconds") -> str:
    return datetime.now().astimezone().isoformat(timespec=timespec)


def resolve_scan_id(query: str) -> str | None:
    """Normalizza "1", "#1", "0001", "#0001" in "0001"; None se non è un ID.

    Accetta solo cifre ASCII: il risultato è sicuro come nome di cartella.
    """
    value = (query or "").strip()
    if value.startswith("#"):
        value = value[1:]
    if len(value) > 12 or not re.fullmatch(r"[0-9]+", value):
        return None
    return str(int(value)).zfill(_ID_WIDTH)


def scan_path(query: str) -> Path | None:
    """Cartella di una scansione esistente, o None."""
    scan_id = resolve_scan_id(query)
    if scan_id is None:
        return None
    path = RECON_ROOT / scan_id
    return path if (path / "meta.json").is_file() else None


def _resolve_ip(target: str) -> str:
    try:
        found = socket.getaddrinfo(target, None)
    except (OSError, UnicodeError):
        return ""
    found.sort(key=lambda item: item[0] != socket.AF_INET)  # IPv4 se disponibile
    return found[0][4][0] if found else ""


def _empty_step(status: str = "pending") -> dict:
    skipped = status == "skipped"
    return {"status": status, "started_at": None, "finished_at": None,
            "duration_s": 0 if skipped else None, "raw": None, "count": 0}


def _write_meta(scan_dir: Path, meta: dict) -> None:
    tmp = scan_dir / "meta.json.tmp"
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, scan_dir / "meta.json")


def read_meta(scan_dir: Path) -> dict | None:
    try:
        meta = json.loads((Path(scan_dir) / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) else None


def scan_url(scan_id: str) -> str:
    from http_server import get_default_ip, get_web_url
    return f"{get_web_url() or f'http://{get_default_ip()}:2727'}/recon/{scan_id}"


def allocate_scan_dir(target: str, mode: str, *, name: str | None = None,
                      out=None) -> tuple[str, Path]:
    """Assegna il prossimo numero e crea recon/<id>/ con meta ed eventi vuoti."""
    RECON_ROOT.mkdir(parents=True, exist_ok=True)
    with open(RECON_ROOT / "counter.txt", "a+", encoding="ascii") as counter:
        fcntl.flock(counter, fcntl.LOCK_EX)
        counter.seek(0)
        raw = counter.read().strip()
        num = int(raw) if re.fullmatch(r"[0-9]{1,12}", raw) else 0
        # Se counter.txt è stato perso o azzerato, non riusare ID esistenti.
        num = max([num, *(int(p.name) for p in _scan_dirs())]) + 1
        scan_id = str(num).zfill(_ID_WIDTH)
        scan_dir = RECON_ROOT / scan_id
        (scan_dir / "raw").mkdir(parents=True)
        counter.seek(0)
        counter.truncate()
        counter.write(f"{num}\n")
        counter.flush()

    (scan_dir / "events.ndjson").touch()
    meta = {
        "id": scan_id, "num": num, "target": target, "ip": _resolve_ip(target),
        "mode": mode, "status": "running", "started_at": _now(),
        "finished_at": None, "current_step": None,
        "steps": {step: _empty_step() for step in SCAN_STEPS},
    }
    if name:
        meta["name"] = name
    _write_meta(scan_dir, meta)

    stream = out or sys.stdout
    print(f"  Scansione \033[1m#{scan_id}\033[0m — {target} ({mode})", file=stream)
    print(f"  SLWeb: \033[96m{scan_url(scan_id)}\033[0m", file=stream)
    stream.flush()
    return scan_id, scan_dir


@contextlib.contextmanager
def _locked(scan_dir: Path):
    """Lock esclusivo della scansione (shell principale e worker wordlist)."""
    with open(Path(scan_dir) / "events.ndjson", "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield handle


def _event_seq(line: bytes) -> int | None:
    match = re.match(rb'\{"seq": ([0-9]+),', line)
    return int(match.group(1)) if match else None


def _last_seq(handle) -> int:
    """Ultimo seq valido, leggendo il file a ritroso."""
    pos = handle.seek(0, os.SEEK_END)
    tail = b""
    while pos > 0:
        size = min(65536, pos)
        pos -= size
        handle.seek(pos)
        tail = handle.read(size) + tail
        lines = tail.split(b"\n")
        # La prima riga può essere tronca finché non si arriva a inizio file.
        for line in reversed(lines if pos == 0 else lines[1:]):
            seq = _event_seq(line)
            if seq is not None:
                return seq
    return 0


def append_events(scan_dir: Path, events: list[dict]) -> int:
    """Aggiunge più eventi con un solo lock; ritorna l'ultimo seq scritto."""
    with _locked(scan_dir) as handle:
        seq = _last_seq(handle)
        chunks = []
        end = handle.seek(0, os.SEEK_END)
        if end:
            handle.seek(end - 1)
            if handle.read(1) != b"\n":  # scrittura precedente interrotta
                chunks.append(b"\n")
        for event in events:
            scan_type = event["scan_type"]
            if scan_type not in SCAN_TYPES:
                raise ValueError(f"scan_type non valido: {scan_type}")
            port = event.get("port")
            details = {"product": "", "version": "", "extrainfo": "",
                       "diff_only_in": None, "raw_file": None}
            details.update(event.get("details") or {})
            seq += 1
            row = {
                "seq": seq, "ts": _now(), "scan_type": scan_type,
                "proto": event.get("proto") or None,
                "port": int(port) if port not in (None, "") else None,
                "state": event.get("state") or "", "title": event.get("title") or "",
                "details": details,
            }
            chunks.append(json.dumps(row, ensure_ascii=False)
                          .encode("utf-8", errors="replace") + b"\n")
        handle.write(b"".join(chunks))
        handle.flush()
        return seq


def append_event(scan_dir: Path, scan_type: str, proto: str | None, port: int | None,
                 state: str, title: str, details: dict | None = None) -> int:
    return append_events(scan_dir, [{
        "scan_type": scan_type, "proto": proto, "port": port,
        "state": state, "title": title, "details": details}])


def _raw_events(scan_dir: Path) -> list[bytes]:
    try:
        data = (Path(scan_dir) / "events.ndjson").read_bytes()
    except OSError:
        return []
    # L'ultimo elemento è vuoto oppure una riga ancora in scrittura.
    return data.split(b"\n")[:-1]


def _event_matches(event: dict, scan_type: str, port: str, state: str, q: str) -> bool:
    if scan_type and event.get("scan_type") not in scan_type.split(","):
        return False
    if port and str(event.get("port")) not in port.split(","):
        return False
    if state:
        details = event.get("details") or {}
        if state == "diff":
            if not details.get("diff_only_in"):
                return False
        elif event.get("state") != state:
            return False
    if q:
        haystack = [event.get("title"), event.get("state"), event.get("port")]
        haystack += (event.get("details") or {}).values()
        if q.casefold() not in "\n".join(str(v) for v in haystack if v is not None).casefold():
            return False
    return True


def read_events(scan_dir: Path, after: int = 0, scan_type: str = "", port: str = "",
                state: str = "", q: str = "", limit: int = 2000) -> tuple[list[dict], int]:
    """Eventi con seq > after che soddisfano i filtri, e ultimo seq esaminato.

    last_seq avanza anche sulle righe scartate dai filtri, così il polling non
    le rilegge. Oltre `limit` risultati il client continua da last_seq.
    """
    scan_type = "warning" if scan_type == "warnings" else scan_type
    events: list[dict] = []
    last = after
    for line in _raw_events(scan_dir):
        seq = _event_seq(line)
        if seq is None or seq <= after:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        last = seq
        if _event_matches(event, scan_type, port, state, q):
            events.append(event)
            if len(events) >= limit:
                break
    return events, last


def _scan_dirs() -> list[Path]:
    if not RECON_ROOT.is_dir():
        return []
    return [p for p in RECON_ROOT.iterdir()
            if re.fullmatch(r"[0-9]+", p.name) and p.is_dir()]


_summary_cache: dict[Path, tuple[tuple[int, int], dict]] = {}


def scan_summary(scan_dir: Path) -> dict:
    """Porte aperte e warning; ricalcolato solo se events.ndjson è cambiato."""
    try:
        stat = (scan_dir / "events.ndjson").stat()
    except OSError:
        return {"open_ports": [], "warnings": 0}
    stamp = (stat.st_mtime_ns, stat.st_size)
    cached = _summary_cache.get(scan_dir)
    if cached and cached[0] == stamp:
        return cached[1]
    ports: set[tuple[int, str]] = set()
    warnings = 0
    for line in _raw_events(scan_dir):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("scan_type") == "warning":
            warnings += 1
        elif (event.get("state") == "open" and event.get("port")
              and event.get("scan_type") in PORT_SCAN_TYPES):
            ports.add((event["port"], event.get("proto") or "tcp"))
    result = {"open_ports": sorted(ports), "warnings": warnings}
    _summary_cache[scan_dir] = (stamp, result)
    return result


def list_scans(query: str = "") -> list[dict]:
    """Metadati delle scansioni, dalla più recente, filtrati per testo."""
    needle = query.strip().casefold()
    scans = []
    for path in _scan_dirs():
        meta = read_meta(path)
        if meta is None:
            continue
        text = " ".join(str(meta.get(k) or "") for k in ("target", "ip", "name"))
        if needle and needle not in text.casefold():
            continue
        scans.append({**meta, **scan_summary(path)})
    return sorted(scans, key=lambda m: m.get("num", 0), reverse=True)


def latest_scan(target: str, containing: str = "meta.json") -> Path | None:
    """Ultima scansione del target (o con quel nome) che contiene un file."""
    for meta in list_scans():
        path = RECON_ROOT / meta["id"]
        if target in (meta.get("target"), meta.get("name")) and (path / containing).is_file():
            return path
    return None


def _scan_in_use(scan_dir: Path) -> bool | None:
    """True se un processo sta scrivendo nella scansione; None se non si sa."""
    try:
        listing = subprocess.run(["ps", "-A", "-ww", "-o", "args="], capture_output=True,
                                 text=True, errors="replace", timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    wanted = f"--scan-dir {scan_dir} "
    return any(wanted in line + " " for line in listing.splitlines())


def delete_scan(query: str) -> tuple[bool, str]:
    """Elimina recon/<id>/. Il numero non viene riassegnato (counter.txt resta).

    Una scansione "running" senza più processi (PC spento, kill -9) si può
    eliminare; una davvero in corso no.
    """
    scan_dir = scan_path(query)
    if scan_dir is None:
        return False, "Scansione non trovata"
    in_use = _scan_in_use(scan_dir)
    if in_use is None:
        in_use = (read_meta(scan_dir) or {}).get("status") == "running"
    if in_use:
        return False, f"La scansione #{scan_dir.name} è in corso: fermala con Ctrl+C e riprova"
    # Prima il cambio di nome: se la rimozione si interrompe, nell'elenco non
    # resta una scansione a metà.
    trash = RECON_ROOT / f".deleted-{scan_dir.name}"
    try:
        os.rename(scan_dir, trash)
        shutil.rmtree(trash)
    except OSError as exc:
        return False, f"Eliminazione non completata: {exc}"
    _summary_cache.pop(scan_dir, None)
    return True, scan_dir.name


# ── Stato degli step ─────────────────────────────────────────────────────────

def _seconds_between(start: str | None, end: str) -> float:
    if not start:
        return 0.0
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    return round(max(delta.total_seconds(), 0.0), 1)


def _refresh_current(meta: dict, closed: str) -> None:
    if meta.get("current_step") == closed:
        running = [n for n, s in meta["steps"].items() if s["status"] == "running"]
        meta["current_step"] = running[-1] if running else None


def set_step(scan_dir: Path, name: str, status: str, raw: str | None = None,
             count: int | None = None) -> None:
    if name not in SCAN_STEPS:
        raise ValueError(f"step non valido: {name}")
    scan_dir = Path(scan_dir)
    with _locked(scan_dir):
        meta = read_meta(scan_dir)
        if meta is None or meta["status"] != "running":
            return  # scansione già chiusa: un worker in ritardo non la riapre
        step = meta["steps"].setdefault(name, _empty_step())
        now = _now("milliseconds")
        if status == "running":
            if step["status"] != "running":
                step.update(status="running", started_at=now, finished_at=None,
                            duration_s=None)
            step["raw"] = raw or step["raw"]
            meta["current_step"] = name
        elif status == "skipped":
            meta["steps"][name] = _empty_step("skipped")
            _refresh_current(meta, name)
        else:
            if count is None:
                count = sum(json.loads(line).get("scan_type") == name
                            for line in _raw_events(scan_dir) if _event_seq(line))
            step["started_at"] = step["started_at"] or now
            step.update(status=status, finished_at=now, count=count,
                        duration_s=_seconds_between(step["started_at"], now))
            step["raw"] = raw or step["raw"]
            _refresh_current(meta, name)
        _write_meta(scan_dir, meta)


def finish_scan(scan_dir: Path, status: str) -> None:
    """Chiude la scansione; gli step mai partiti risultano saltati."""
    scan_dir = Path(scan_dir)
    with _locked(scan_dir):
        meta = read_meta(scan_dir)
        if meta is None or meta["status"] != "running":
            return
        now = _now("milliseconds")
        for name, step in meta["steps"].items():
            if step["status"] == "pending":
                meta["steps"][name] = _empty_step("skipped")
            elif step["status"] == "running":
                step.update(status="error", finished_at=now,
                            duration_s=_seconds_between(step["started_at"], now))
        meta.update(status=status, finished_at=_now(), current_step=None)
        _write_meta(scan_dir, meta)


# ── Parser XML di nmap ───────────────────────────────────────────────────────

def _load_nmap_xml(path: Path) -> tuple[ET.Element | None, str]:
    """Ritorna (root, errore). Un XML troncato conserva quanto già scritto."""
    root = None
    try:
        for action, elem in ET.iterparse(path, events=("start", "end")):
            if root is None and action == "start":
                root = elem
    except (ET.ParseError, OSError) as exc:
        return root, str(exc)
    return root, ""


def _clip(text: str, limit: int = OUTPUT_LIMIT) -> dict:
    return {"output": text[:limit], "truncated": len(text) > limit}


def _service_text(service: ET.Element | None) -> tuple[str, dict]:
    if service is None:
        return "", {}
    name = service.get("name", "")
    if service.get("tunnel") == "ssl":
        name = f"ssl/{name}"
    return name, {k: service.get(k, "") for k in ("product", "version", "extrainfo")}


def _port_rows(root: ET.Element):
    for port in root.iter("port"):
        state = port.find("state")
        yield (int(port.get("portid", "0")), port.get("protocol", "tcp"),
               state.get("state", "") if state is not None else "", port)


def _extra_states(root: ET.Element) -> dict[str, int]:
    totals: dict[str, int] = {}
    for extra in root.iter("extraports"):
        state = extra.get("state", "")
        totals[state] = totals.get(state, 0) + int(extra.get("count", "0"))
    return totals


def nmap_services_text(xml_path: Path) -> str:
    """Tabella "porta/proto open servizio versione" ricavata dall'XML."""
    root, _ = _load_nmap_xml(Path(xml_path))
    rows = []
    for number, proto, state, port in _port_rows(root) if root is not None else ():
        if state != "open":
            continue
        name, info = _service_text(port.find("service"))
        extra = f"({info['extrainfo']})" if info.get("extrainfo") else ""
        rows.append(" ".join(filter(None, (
            f"{number}/{proto}", state, name or "unknown",
            info.get("product"), info.get("version"), extra))))
    return "\n".join(rows)


def ack_ports(xml_path: Path) -> str:
    """Porte da passare a -sA se oltre l'80% di quelle provate è filtered."""
    root, _ = _load_nmap_xml(Path(xml_path))
    if root is None:
        return ""
    totals = _extra_states(root)
    for _, _, state, _ in _port_rows(root):
        totals[state] = totals.get(state, 0) + 1
    total = sum(totals.values())
    if not total or totals.get("filtered", 0) / total <= FILTERED_THRESHOLD:
        return ""
    info = root.find("scaninfo")
    return info.get("services", "") if info is not None else ""


def parse_nmap_xml_to_events(scan_dir: Path, scan_type: str, xml_path: Path,
                             baseline_ports: set[int] | None = None,
                             port_hint: int | None = None) -> dict:
    """Converte un XML di nmap in eventi.

    baseline_ports sono le porte aperte di tcp_normal: quelle viste solo qui
    vengono marcate con diff_only_in. port_hint associa alla porta gli script
    a livello host (es. smb-os-discovery). Ritorna {"open", "up", "count"}.
    """
    scan_dir, xml_path = Path(scan_dir), Path(xml_path)
    raw_file = f"raw/{xml_path.name}"
    root, error = _load_nmap_xml(xml_path)
    events: list[dict] = []

    def add(state, title, port=None, proto=None, kind=scan_type, **details):
        events.append({"scan_type": kind, "proto": proto, "port": port, "state": state,
                       "title": title, "details": {"raw_file": raw_file, **details}})

    if error:
        add("error", f"XML di {scan_type} incompleto o non leggibile", kind="warning",
            command=f"parse {raw_file}", stderr=error)
    if root is None:
        append_events(scan_dir, events)
        return {"open": [], "up": False, "count": 0}

    hosts = root.findall("host")
    up = [h for h in hosts if (h.find("status") is not None
                               and h.find("status").get("state") == "up")]
    label = "[IPv6] " if scan_type == "ipv6" else ""
    open_ports: set[int] = set()
    seen_ports = 0
    scripts = 0

    if scan_type == "host_discovery":
        for host in up:
            address = host.find("address")
            addr = address.get("addr", "") if address is not None else ""
            times = host.find("times")
            latency = round(int(times.get("srtt", "0")) / 1000, 2) if times is not None else None
            reason = host.find("status").get("reason", "")
            add("up", f"Host {addr} attivo" + (f" ({latency} ms)" if latency is not None else ""),
                address=addr, latency_ms=latency, reason=reason)
        if not up and not error:
            add("down", "Nessuna risposta all'host discovery")

    for number, proto, state, port in _port_rows(root):
        if state == "closed":
            continue
        seen_ports += 1
        name, info = _service_text(port.find("service"))
        if state == "open":
            open_ports.add(number)
        elif scan_type == "udp":
            continue  # open|filtered: solo conteggio riepilogativo
        if scan_type not in ("nse", "os_detect"):
            only_here = (baseline_ports is not None and state == "open"
                         and number not in baseline_ports)
            text = " ".join(filter(None, (f"{number}/{proto}", state, name,
                                          info.get("product"), info.get("version"))))
            add(state, label + text, number, proto, service=name,
                diff_only_in=scan_type if only_here else None, **info)

    category = "verify" if xml_path.stem.endswith("_verify") else "safe"
    for holder, number, proto in (
            [(p, n, pr) for n, pr, _, p in _port_rows(root)]
            + [(h, port_hint, "tcp" if port_hint else None) for h in root.iter("hostscript")]):
        for script in holder.findall("script"):
            scripts += 1
            sid = script.get("id", "")
            where = f"{number}/{proto} " if number else ""
            add("script-output", f"{label}{where}{sid}", number, proto,
                script=sid, category=category, **_clip(script.get("output", "").strip("\n")))

    for state, count in _extra_states(root).items():
        if state in ("closed", "") or scan_type in ("nse", "os_detect", "udp"):
            continue
        add(state, f"{label}{count} porte {state}", count=count)

    if scan_type == "udp":
        maybe = _extra_states(root).get("open|filtered", 0) + sum(
            s == "open|filtered" for _, _, s, _ in _port_rows(root))
        if maybe:
            add("open|filtered", f"{maybe} porte UDP open|filtered", proto="udp", count=maybe)

    matches = 0
    if scan_type == "os_detect":
        for match in list(root.iter("osmatch"))[:5]:
            matches += 1
            add("os", f"{match.get('name')} ({match.get('accuracy')}%)",
                product=match.get("name", ""), accuracy=int(match.get("accuracy", "0")))

    if baseline_ports is not None:
        if scan_type == "tcp_no_arp":
            for number in sorted(baseline_ports - open_ports):
                add("open", f"{number}/tcp aperta in tcp_normal ma non senza ARP ping",
                    number, "tcp", diff_only_in="tcp_normal")
        base_root, _ = _load_nmap_xml(scan_dir / "raw" / "tcp_normal.xml")
        base_up = base_root is not None and any(
            s.get("state") == "up" for s in base_root.iter("status"))
        # Con -Pn nmap dichiara sempre "up": serve almeno una risposta reale.
        answered = open_ports or _extra_states(root).get("closed")
        if up and answered and not base_up:
            add("up", f"Host raggiungibile solo con {scan_type}", diff_only_in=scan_type)

    append_events(scan_dir, events)
    count = {"host_discovery": len(up), "os_detect": matches, "nse": scripts,
             "tcp_ack": seen_ports}.get(scan_type, len(open_ports))
    return {"open": sorted(open_ports), "up": bool(up), "count": count}


# ── Helper a riga di comando per slrecon.sh ──────────────────────────────────

def _csv_ports(text: str) -> set[int]:
    return {int(p) for p in text.split(",") if p.isdigit()}


def _stream_events(scan_dir: Path, scan_type: str, port: str, label: str) -> None:
    """Un evento per riga di stdin, con un solo processo per tutto il job."""
    raw_file = f"raw/{scan_type}.txt"
    total = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        total += 1
        if total <= STREAM_EVENT_LIMIT:
            append_event(scan_dir, scan_type, "tcp", port, "finding", f"[{label}] {line[:500]}",
                         {"raw_file": raw_file, "tool": label})
    if total > STREAM_EVENT_LIMIT:
        append_event(scan_dir, scan_type, "tcp", port, "finding",
                     f"[{label}] altri {total - STREAM_EVENT_LIMIT} risultati nel file grezzo",
                     {"raw_file": raw_file, "tool": label})


def _helper_main(argv: list[str]) -> int:
    action, *rest = argv
    if action == "alloc":
        _, scan_dir = allocate_scan_dir(rest[0], rest[1], name=(rest[2:] or [None])[0] or None,
                                        out=sys.stderr)
        print(scan_dir)
    elif action in ("latest", "latest-ports"):
        found = latest_scan(rest[0], "raw/open_ports.txt" if action == "latest-ports"
                            else "raw/report.txt")
        if found is None:
            return 1
        print(found)
    elif action == "step":
        scan_dir, name, status, *extra = rest
        set_step(scan_dir, name, status, raw=(extra or [None])[0] or None)
    elif action == "event":
        scan_dir, scan_type, proto, port, state, title, *pairs = rest
        details = dict(pair.split("=", 1) for pair in pairs)
        if "output" in details:
            details.update(_clip(details["output"]))
        append_event(scan_dir, scan_type, proto, port, state, title, details)
    elif action == "nmap":
        scan_dir, scan_type, xml_path, code, *base = rest
        result = parse_nmap_xml_to_events(
            scan_dir, scan_type, xml_path, _csv_ports(base[0]) if base else None)
        set_step(scan_dir, scan_type, "done" if code == "0" else "error",
                 count=result["count"])
    elif action == "nse":
        scan_dir, xml_path, *port = rest
        parse_nmap_xml_to_events(scan_dir, "nse", xml_path,
                                 port_hint=int(port[0]) if port else None)
    elif action == "ports":
        scan_dir, scan_type, ports, raw_file = rest
        found = sorted(_csv_ports(ports))
        append_events(scan_dir, [
            {"scan_type": scan_type, "proto": "tcp", "port": p, "state": "open",
             "title": f"{p}/tcp open", "details": {"raw_file": raw_file}} for p in found])
        set_step(scan_dir, scan_type, "done", raw=raw_file, count=len(found))
    elif action == "services":
        print(nmap_services_text(rest[0]))
    elif action == "ackports":
        print(ack_ports(rest[0]))
    elif action == "lines":
        _stream_events(*rest)
    elif action == "mail":
        from lib.recon_probes import probe_mail
        return probe_mail(Path(rest[0]), rest[1], int(rest[2]))
    elif action == "smb":
        from lib.recon_probes import probe_smb
        return probe_smb(Path(rest[0]), rest[1], Path(rest[2]))
    elif action == "enum4linux":
        from lib.recon_summary import enum4linux_events
        append_events(rest[0], enum4linux_events(Path(rest[1])))
    elif action == "summary":
        from lib.recon_summary import summary_text
        print(summary_text(Path(rest[0])))
    elif action == "finish":
        finish_scan(rest[0], rest[1])
    else:
        print(f"azione sconosciuta: {action}", file=sys.stderr)
        return 2
    return 0


# ── Comandi mostrati da `recon -i` ───────────────────────────────────────────


def _wl(path: str, *fallbacks: str) -> str:
    """Risolve il path di una wordlist; se manca, prova le alternative."""
    if os.path.isfile(path):
        return path
    try:
        from lib import wordlists as _wlsearch
        for cand in (path, *fallbacks):
            hit = _wlsearch.find_wordlist(cand)
            if hit:
                return hit
    except Exception:
        pass
    return path


def _is_ip(host: str | None) -> bool:
    if not host:
        return False
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# I comandi mostrati da 'recon -i' (senza -v): pochi ma essenziali
_RECON_ESSENTIAL = (
    "rustscan -a",             # port discovery TCP
    "-sV --version-intensity", # versioni dei servizi sulle porte trovate
    "-sU --top-ports",         # scan UDP (nmap: rustscan è TCP-only)
    "feroxbuster -u",          # directory scan (preferito)
    "gobuster dir",            # directory scan (fallback)
    "ffuf -u",                 # vhost fuzzing
    "wpscan",                  # se WordPress
    " --wordlists",            # worker wordlist in parallelo
)


def _print_recon_info(profile: str, target: str | None, phase: str | None = None,
                      verbose: bool = False) -> None:
    """Mostra i comandi per replicare la recon a mano (-v: tutti, spiegati)."""
    from lib.linseal import render_explained

    shown_target = shlex.quote(target) if target else "<target>"
    vhost_domain = "<dominio.htb>" if _is_ip(target) else shown_target
    selected_phase = phase or ("wordlists" if profile == "wordlists" else "all")

    if profile == "gentle":
        render_explained(
            "RECON GENTLE — replicare lo scan a mano" + (" (verbose)" if verbose else ""),
            [f"Target:  \033[96m{shown_target}\033[0m",
             "Profilo: 1000 porte TCP a ritmo lento, niente login, wordlist o script intrusivi",
             "Questa modalità è solo informativa: nessun comando viene eseguito."],
            [("PORTE", [
                ("Host attivo?", f"nmap -sn {shown_target}"),
                ("1000 porte, massimo 20 pacchetti al secondo",
                 f"nmap -Pn -sT --max-rate 20 --max-retries 1 {shown_target}"),
                ("Versioni con poche sonde, solo sulle porte aperte",
                 f"nmap -Pn -sV --version-intensity 2 -p <porte_tcp> {shown_target}"),
                ("Un solo script di lettura per servizio (es. http-title, smb2-security-mode)",
                 f"nmap -Pn --script <script> --script-timeout 30s -p <porta> {shown_target}"),
            ]), ("WEB", [
                ("Header, pagina iniziale, robots.txt, sitemap e file JS collegati",
                 "curl -sk -m 5 <base>/"),
            ])],
            verbose=verbose, essential=("nmap", "curl"))
        return

    if profile == "fast":
        summary = "top 1000 TCP, web base, niente UDP o service follow-up"
    elif profile == "medium":
        summary = "top 10000 TCP, top 20 UDP, wordlist complete in shell separata, follow-up servizi"
    elif profile == "wordlists":
        summary = "solo discovery web basata su wordlist"
    else:
        summary = "tutte le 65535 TCP, top 50 UDP, wordlist complete, follow-up servizi"

    sections: list[tuple[str, list[tuple[str, str | None]]]] = []

    if selected_phase == "all" and profile in {"medium", "full"}:
        sections.append(("AVVIO IMMEDIATO / SHELL SEPARATA", [
            ("Le scansioni con wordlist partono PRIMA di nmap, in parallelo:\n"
             "durano molto e non dipendono dalle porte. INVIO le ferma tutte;\n"
             "il report finale aspetta il worker e ne allega l'output",
             f"recon {shown_target} --wordlists"),
        ]))

    if selected_phase in {"all", "ports"} and profile != "wordlists":
        port_items: list[tuple[str, str | None]] = [
            ("Host attivo? Se non risponde, i passi successivi usano -Pn",
             f"nmap -sn {shown_target}"),
        ]
        if profile == "fast":
            port_items.append(("Le 1000 porte TCP predefinite (-sT senza root)",
                               f"nmap -Pn -sS {shown_target}"))
        if profile != "fast":
            ports_range = "-r 1-10000 " if profile == "medium" else ""
            nmap_range = "-p 1-10000" if profile == "medium" else "-p-"
            port_items.extend([
                ("Unica scoperta TCP: ogni porta del profilo viene provata una volta",
                 f"rustscan -a {shown_target} {ports_range}--ulimit 5000 -b 500 -t 1500 --greppable"),
                ("Fallback se rustscan non è installato",
                 f"nmap [-Pn] {nmap_range} --min-rate 300 --max-rate 1000 --max-retries 2 {shown_target}"),
                ("Solo con --compare: stesse porte senza ping, senza ARP e con ACK",
                 f"recon {shown_target} --compare"),
                ("Solo se il target ha un record AAAA", f"nmap -6 -sS {shown_target}"),
            ])
        port_items.extend([
            ("Versioni solo sulle porte già confermate",
             f"nmap [-Pn] -sV --version-intensity 5 -p <porte_tcp> {shown_target}"),
            ("Script NSE mirati (nmap-only) in base al servizio trovato:",
             f"nmap [-Pn] --script <script_mirati> --script-timeout 30s -p <porta> {shown_target}"),
            ("21: ftp-anon,ftp-syst", None),
            ("25/465/587: smtp-commands,smtp-enum-users,smtp-open-relay (+ssl-cert)", None),
            ("53: dns-zone-transfer,dns-nsid", None),
            ("web: http-title,http-headers,http-methods,http-robots.txt,http-enum (+ssl-cert,ssl-enum-ciphers)", None),
            ("110/995, 143/993: pop3-capabilities / imap-capabilities (+ssl-cert)", None),
            ("111/2049: rpcinfo,nfs-ls,nfs-showmount,nfs-statfs", None),
            ("139/445: smb-enum-shares,smb-enum-users,smb-os-discovery,smb-vuln-ms17-010", None),
            ("389/636: ldap-rootdse,ldap-search", None),
            ("3306: mysql-info,mysql-enum,mysql-empty-password", None),
            ("3389: rdp-enum-encryption,rdp-ntlm-info", None),
            ("5432: pgsql-brute", None),
            ("5900/5901: vnc-info", None),
            ("6379: redis-info", None),
            ("8009: ajp-methods", None),
            ("27017: mongodb-info,mongodb-databases", None),
        ])
        if profile != "fast":
            udp_count = 20 if profile == "medium" else 50
            port_items.insert(0, ("Lo scan UDP richiede root: prendi sudo una volta sola",
                                  "sudo -v"))
            port_items.insert(1, ("Rinnova sudo in automatico ogni 50s mentre scanni",
                                  "sudo -n -v"))
            port_items.append(
                (f"Top {udp_count} porte UDP (nmap: rustscan è TCP-only): DNS, SNMP, NTP... lenti ma spesso decisivi",
                 f"sudo -n nmap [-Pn] -sU --top-ports {udp_count} {shown_target}"))
        sections.append(("PORT DISCOVERY", port_items))

    if selected_phase in {"all", "web", "wordlists"}:
        web_items: list[tuple[str, str | None]] = []
        if _is_ip(target):
            web_items.append(
                ("Il target è un IP: il vhost fuzzing viene saltato —\n"
                 "esporta SLRECON_VHOST_DOMAIN=<dominio.htb> per abilitarlo", None))
        if selected_phase == "wordlists" or profile == "wordlists":
            web_items.extend([
                ("Trova su quali porte comuni risponde un servizio web",
                 f"nc -z -w 2 {shown_target} <80|443|8080|8443|8000|3000|8888>"),
                ("Rileva WordPress (poi lancia wpscan)", "curl -sk -m 5 <base>/"),
            ])
        else:
            web_items.extend([
                ("Trova le porte web anche se nmap non le ha identificate come HTTP",
                 f"nc -z -w 2 {shown_target} <porte_web_comuni>"),
                ("C'è un WAF davanti? Se sì, calibra wordlist e thread",
                 "timeout -k 5s 20s wafw00f <base>"),
                ("Header HTTP: server, tecnologie, cookie", "curl -skI -m 5 <base>/"),
                ("Cipher SSL/TLS deboli o scaduti", f"nmap --script ssl-enum-ciphers -p <porta_web> [-Pn] {shown_target}"),
                ("Path nascosti lasciati dai crawler", "curl -sk -m 5 <base>/robots.txt"),
                ("Sitemap: elenco delle pagine note", "curl -sk -m 5 <base>/sitemap.xml"),
                ("CMS, framework e commenti nel body", "curl -sk -m 5 <base>/"),
                ("Backup dimenticati dei file sensibili (.bak, .old, ~, .zip...)",
                 "curl -sk -m 3 <base>/<file><estensione_backup>"),
                ("Nei JS si nascondono endpoint API e segreti hardcoded",
                 "curl -sk -m 5 <file.js>"),
            ])

        if profile != "fast":
            if profile == "medium":
                directory_wordlist = _wl("/usr/share/seclists/Discovery/Web-Content/common.txt")
                vhost_wordlist = _wl("/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
                                     "/usr/share/seclists/Discovery/DNS/namelist.txt")
                wp_enum = "vp,u"
                arjun_limit = 15
                nikto_limit = 30
            else:
                directory_wordlist = _wl("/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
                                         "/usr/share/seclists/Discovery/Web-Content/common.txt")
                vhost_wordlist = _wl("/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
                                     "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
                                     "/usr/share/seclists/Discovery/DNS/namelist.txt")
                wp_enum = "vp,vt,u"
                arjun_limit = 30
                nikto_limit = 60
            if profile == "wordlists" or (
                selected_phase == "all" and profile in {"medium", "full"}
            ):
                directory_wordlist = _wl("/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
                                         "/usr/share/seclists/Discovery/Web-Content/common.txt")
                vhost_wordlist = _wl("/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
                                     "/usr/share/seclists/Discovery/DNS/namelist.txt")
                wp_enum = "vp,vt,u"
                arjun_limit = 30
                nikto_limit = 60
                web_items.extend([
                    ("Se è WordPress: plugin, temi e utenti enumerabili",
                     f"timeout -k 5s 60s wpscan --url <base> --enumerate {wp_enum} --no-banner"),
                    ("Directory/file nascosti, ricorsivo, si auto-calibra sugli errori:\n"
                     "è lo scanner principale. Output con prefisso [tool:porta],\n"
                     "INVIO ferma l'intero gruppo e la recon continua",
                     f"feroxbuster -u <base> -w {directory_wordlist} -t 15 -d 2 -k --auto-tune -C 404 [--filter-size <size>]"),
                    ("Alternativa a feroxbuster se non è installato",
                     f"gobuster dir -u <base> -w {directory_wordlist} -t 15 [--exclude-length <size>]"),
                    ("Sottodomini/virtual host sullo stesso IP: spesso rivela\n"
                     "applicazioni nascoste. Thread ridotti per non disturbare gli altri scan",
                     f"ffuf -u <base>/ -H 'Host: FUZZ.{vhost_domain}' -w {vhost_wordlist} -ac -mc 200,302,301,401,403 -t 15 -c -s"),
                    ("Scopre parametri GET/POST nascosti (?id=, ?file=...)",
                     f"timeout -k 5s {arjun_limit}s arjun -u <base>/ -q -t 10"),
                    ("Misconfigurazioni e file pericolosi noti sul server web",
                     f"timeout -k 5s {nikto_limit}s nikto -h <base> -nointeractive -maxtime {nikto_limit}s -Tuning 123bde"),
                    ("Mirror del sito per analisi offline:\n"
                     "grep password, commenti HTML, path interni",
                     "httrack <base> -O recon/<id>/mirror -r4 --quiet -%e0"),
                ])
            else:
                web_items.extend([
                    ("Se è WordPress: plugin, temi e utenti enumerabili",
                     f"timeout -k 5s 60s wpscan --url <base> --enumerate {wp_enum} --no-banner"),
                    ("Calibrazione: dimensione della risposta a una pagina inesistente,\n"
                     "serve per filtrare i falsi positivi",
                     "curl -sk -o /dev/null -w '%{size_download}' -m 2 <base>/slr_cal_<casuale>"),
                    ("Directory/file nascosti. Output live, INVIO ferma e continua",
                     f"gobuster dir -u <base> -w {directory_wordlist} -t 50 [--exclude-length <size>]"),
                    ("Baseline: dimensione risposta con Host inesistente",
                     "curl -sk -m 5 -H 'Host: nonexistent.xyz' <base>/"),
                    ("Virtual host nascosti, filtrando la dimensione della baseline.\n"
                     "Output live, INVIO ferma e continua",
                     f"ffuf -u <base>/ -H 'Host: FUZZ.{vhost_domain}' -w {vhost_wordlist} -fs <size> -mc 200,302,301,401,403 -t 50 -c -s"),
                    ("Scopre parametri GET/POST nascosti (?id=, ?file=...)",
                     f"timeout -k 5s {arjun_limit}s arjun -u <base>/ -q -t 10"),
                    ("Misconfigurazioni e file pericolosi noti sul server web",
                     f"timeout -k 5s {nikto_limit}s nikto -h <base> -nointeractive -maxtime {nikto_limit}s -Tuning 123bde"),
                ])
        sections.append(("WEB / WORDLIST", web_items))

    if selected_phase in {"all", "services"} and profile not in {"fast", "wordlists"}:
        kerberos_limit = 60 if profile == "medium" else 120
        snmp_wordlist = _wl("/usr/share/seclists/Discovery/SNMP/snmp-onesixtyone.txt")
        kerb_wordlist = _wl("/usr/share/seclists/Usernames/xato-net-10-million-usernames-nt.txt",
                            "/usr/share/seclists/Usernames/Names/names.txt")
        kerb_fallback = _wl("/usr/share/seclists/Usernames/Names/names.txt")
        service_items: list[tuple[str, str | None]] = [
            ("FTP anonimo: spesso contiene file dimenticati",
             f"curl -sS -m 10 ftp://{shown_target}/ --user anonymous:anonymous"),
            ("Configurazione SSH: algoritmi deboli, versione, banner",
             f"timeout -k 5s 60s ssh-audit {shown_target}"),
            ("SMTP VRFY: verifica se un utente esiste",
             f"printf 'VRFY root\\n' | nc -w 3 {shown_target} 25"),
            ("Se VRFY è attivo: enumera tutti gli utenti",
             f"timeout -k 5s 60s smtp-user-enum -M VRFY -U <names.txt> -t {shown_target}"),
            ("Zone transfer DNS: ti regala TUTTI i record del dominio",
             f"timeout -k 2s 15s dig @{shown_target} axfr {shown_target}"),
            ("Enum DNS completa: record, sottodomini, server",
             f"timeout -k 5s 60s dnsenum --dnsserver {shown_target} {shown_target} --noreverse"),
            ("Export NFS montabili", f"timeout -k 2s 15s showmount -e {shown_target}"),
            ("Enum SMB completa: share, utenti, policy, OS",
             f"timeout -k 5s 120s enum4linux-ng -A {shown_target}"),
            ("Share SMB con accesso anonimo, con permessi", f"smbmap -H {shown_target} --timeout 5 --no-banner --no-color"),
            ("Share SMB (alternativa veloce)", f"timeout -k 2s 30s smbclient -L //{shown_target} -N"),
            ("LDAP anonymous bind: rootDSE espone naming context e domino",
             f"timeout -k 2s 20s ldapsearch -x -H ldap://{shown_target} -b '' -s base '(objectclass=*)'"),
            ("Se il bind anonimo funziona: enumera gli utenti",
             f"timeout -k 5s 60s ldapsearch -x -H ldap://{shown_target} -b <baseDN> '(objectclass=person)' cn uid sAMAccountName description"),
            ("Sicurezza RDP: NLA, encryption, certificato", f"timeout -k 2s 30s rdp-sec-check {shown_target}"),
            ("RDP NTLM info: nome dominio e macchina", f"timeout -k 2s 30s nmap [-Pn] --script rdp-ntlm-info -p 3389 {shown_target}"),
            ("MySQL con credenziali deboli/vuote",
             f"timeout -k 2s 8s mysql --connect-timeout=5 -h {shown_target} -u <root|mysql|admin> --password=<vuota|root|mysql|password|toor> -e 'SELECT VERSION();'"),
            ("Dopo un login riuscito: elenca i database", "mysql ... -e 'SHOW DATABASES;'"),
            ("PostgreSQL con credenziali deboli",
             f"PGPASSWORD=<vuota|postgres|password|admin> timeout -k 2s 8s psql -w -h {shown_target} -U <postgres|admin> -c 'SELECT version();'"),
            ("Dopo un login riuscito: elenca i database", "psql ... -c '\\l'"),
            ("Redis senza autenticazione: info sul server",
             f"printf 'INFO server\\r\\nQUIT\\r\\n' | nc -w 5 {shown_target} 6379"),
            ("Se Redis è no-auth: puoi leggere TUTTE le chiavi",
             f"printf 'KEYS *\\r\\nQUIT\\r\\n' | nc -w 5 {shown_target} 6379"),
            ("MongoDB no-auth: elenca i database",
             f"timeout -k 2s 20s mongosh --host {shown_target} --eval \"db.adminCommand('listDatabases')\" --quiet"),
            ("Community string SNMP via wordlist (UDP 161)",
             f"timeout -k 5s 60s onesixtyone -c {snmp_wordlist} {shown_target}"),
            ("Fallback: solo le community più comuni",
             f"printf 'public\\nprivate\\ncommunity\\n' | timeout -k 5s 20s onesixtyone -c /dev/stdin {shown_target}"),
            ("Con la community trovata: info di sistema", f"timeout -k 5s 30s snmpwalk -v2c -c <community> {shown_target} 1.3.6.1.2.1.1"),
            ("Interfacce di rete (IP interni, altre reti)", f"timeout -k 5s 30s snmpwalk -v2c -c <community> {shown_target} 1.3.6.1.2.1.2.2.1.2"),
            ("Processi in esecuzione (a volte con credenziali nella cmdline)", f"timeout -k 5s 30s snmpwalk -v2c -c <community> {shown_target} 1.3.6.1.2.1.25.4.2.1"),
            ("Software installato → versioni → exploit", f"timeout -k 5s 30s snmpwalk -v2c -c <community> {shown_target} 1.3.6.1.2.1.25.6.3.1.2"),
            ("Utenti locali della macchina", f"timeout -k 5s 30s snmpwalk -v2c -c <community> {shown_target} 1.3.6.1.4.1.77.1.2.25"),
            ("Enum utenti Kerberos/AD via wordlist (utenti validi senza password)",
             f"timeout -k 5s {kerberos_limit}s kerbrute userenum -d {shown_target} --dc {shown_target} {kerb_wordlist}"),
            (f"fallback wordlist: {kerb_fallback}", None),
        ]
        sections.append(("SERVICE FOLLOW-UP (read-only)", service_items))

    if selected_phase in {"all", "report", "ports", "web", "services", "wordlists"}:
        report_items = [("Parsing porte TCP/UDP e versioni servizi", None)]
        if selected_phase == "all" and profile in {"medium", "full"}:
            report_items.append(("Attesa del worker wordlist e allegato al report", None))
        report_items.extend([
            ("Riepilogo finding, warning, timeout, tool mancanti e copertura incompleta", None),
            ("Timer totale T+hh:mm:ss e suggerimenti successivi", None),
        ])
        sections.append(("REPORT", report_items))

    render_explained(
        f"RECON {profile.upper()} — replicare lo scan a mano" + (" (verbose)" if verbose else ""),
        [f"Target:  \033[96m{shown_target}\033[0m",
         f"Fase:    \033[96m{selected_phase}\033[0m",
         f"Profilo: {summary}",
         "Questa modalità è solo informativa: nessun comando viene eseguito."],
        sections,
        verbose=verbose,
        essential=_RECON_ESSENTIAL,
    )


RECON_PHASES = ("ports", "web", "services", "wordlists", "report")


def _run_script(cmd: list[str], scan_dir: Path) -> int:
    """Esegue slrecon.sh; se muore senza chiudere la scansione, la chiude."""
    try:
        return subprocess.run(cmd).returncode
    finally:
        finish_scan(scan_dir, "error")  # nessun effetto se è già conclusa


def cmd_recon(args: argparse.Namespace, state=None) -> int:
    target = getattr(args, "target", None)

    if target in {"help", "-h", "--help"}:
        print(
            "\n  \033[1mrecon\033[0m — Reconnaissance automatica\n\n"
            "  \033[93mrecon <target>\033[0m              Scan completo\n"
            "  \033[93mrecon <target> -s\033[0m           Apri in nuova finestra del terminale\n"
            "  \033[93mrecon <target> -o\033[0m           Compatibilità: ogni scan è già salvato in recon/<id>/\n"
            "  \033[93mrecon <target> -lo\033[0m          Upload del report a loot\n"
            "  \033[93mrecon <target> -slo <name>\033[0m  Shell separata + nome della scansione\n"
            "  \033[93mrecon <target> --medium\033[0m     Bilanciata + wordlist completa in shell separata\n"
            "  \033[93mrecon <target> --wordlists\033[0m  Solo dir scan, VHost, wpscan, nikto, arjun\n"
            "  \033[93mrecon <target> --fast\033[0m       Solo top ports + web base\n"
            "  \033[93mrecon <target> --gentle\033[0m     Poco rumore: ritmo lento, niente login, wordlist o script intrusivi\n"
            "  \033[93mrecon <target> --phase web\033[0m  Solo una fase (ports/web/services/report)\n"
            "  \033[93mrecon <target> --no-ping\033[0m    Salta il ping check (-Pn sui passi nmap)\n"
            "  \033[93mrecon <target> --compare\033[0m    Ripete lo scan TCP con/senza ping e ARP (traffico x3)\n"
            "  \033[93mrecon medium -i\033[0m            I comandi essenziali di MEDIUM, pronti da copiare\n"
            "  \033[93mrecon <target> --medium -i\033[0m Essenziali già risolti per il target\n"
            "  \033[93mrecon <target> -vi\033[0m          TUTTI i comandi con spiegazioni (verbose)\n"
            "  \033[93mrecon status\033[0m                Elenca le scansioni salvate e il loro stato\n"
            "  \033[93mrecon report <id|target>\033[0m    Rimostra un report (1, #1, 0001 o target)\n\n"
            "  Le scansioni sono in \033[96mrecon/<id>/\033[0m e su SLWeb: http://<IP>:2727/recon\n"
        )
        return 0

    if getattr(args, "info", False):
        method = target.lower() if isinstance(target, str) else ""
        info_target = target
        phase = getattr(args, "phase", None)
        if method in {"gentle", "fast", "medium", "full", "wordlist", "wordlists"}:
            profile = "wordlists" if method == "wordlist" else method
            info_target = None
        elif method in {"ports", "web", "services", "report"}:
            profile = "full"
            phase = method
            info_target = None
        elif getattr(args, "gentle", False):
            profile = "gentle"
        elif getattr(args, "wordlists", False):
            profile = "wordlists"
            phase = "wordlists"
        elif getattr(args, "fast", False):
            profile = "fast"
        elif getattr(args, "medium", False):
            profile = "medium"
        else:
            profile = "full"
        _print_recon_info(profile, info_target, phase,
                          verbose=getattr(args, "verbose", False))
        return 0

    if target == "status":
        scans = list_scans()
        if not scans:
            print("  Nessuna scansione in recon/.")
        for scan in scans[:20]:
            step = f" → {scan['current_step']}" if scan.get("current_step") else ""
            print(f"  #{scan['id']}  {scan['status']:<8} {scan['mode']:<9} "
                  f"{scan['target']}  ({len(scan['open_ports'])} porte){step}")
        return 0

    if target == "report":
        wanted = getattr(args, "name", None)
        if not wanted:
            print("  Uso: recon report <id|target>")
            return 0
        scan_dir = scan_path(wanted) or latest_scan(wanted, "raw/report.txt")
        report_file = scan_dir / "raw" / "report.txt" if scan_dir else None
        if report_file and report_file.is_file():
            print(report_file.read_text(encoding="utf-8", errors="replace"))
        else:
            print(f"  Nessun report trovato per {wanted}")
        return 0

    if not target:
        print("  Uso: \033[93mrecon <target>\033[0m | \033[93mrecon help\033[0m")
        return 0

    if not SLRECON_SCRIPT.exists():
        print(f"  \033[91mScript non trovato: {SLRECON_SCRIPT}\033[0m")
        return 1

    phase = "wordlists" if getattr(args, "wordlists", False) else getattr(args, "phase", None)
    if phase and phase not in RECON_PHASES:
        print(f"  Fase non valida: {phase} (usa: {', '.join(RECON_PHASES)})")
        return 1
    gentle = getattr(args, "gentle", False)
    if gentle and phase in {"services", "wordlists"}:
        print(f"  --gentle non esegue la fase {phase}: usa login di prova o wordlist")
        return 1
    name = getattr(args, "name", None)

    if phase == "report":
        scan_dir = latest_scan(target, "raw/report.txt")
        if scan_dir is None:
            print(f"  Nessuna scansione salvata per {target}")
            return 1
    else:
        mode = (phase.upper() if phase else "GENTLE" if gentle else "FAST" if getattr(args, "fast", False)
                else "MEDIUM" if getattr(args, "medium", False) else "FULL")
        try:
            _, scan_dir = allocate_scan_dir(target, mode, name=name)
        except OSError as exc:
            print(f"  \033[91mImpossibile creare la scansione in {RECON_ROOT}: {exc}\033[0m")
            return 1
        from http_server import get_web_url
        if not get_web_url():
            print("  (SLWeb non è attivo: avvialo con \033[93mserve on\033[0m)")

    # Build command
    cmd_parts = ["sh", str(SLRECON_SCRIPT), target, "--scan-dir", str(scan_dir)]
    if getattr(args, "loot", False):
        cmd_parts.append("-l")
    if getattr(args, "fast", False):
        cmd_parts.append("--fast")
    if gentle:
        cmd_parts.append("--gentle")
    if getattr(args, "medium", False):
        cmd_parts.append("--medium")
    if getattr(args, "no_ping", False):
        cmd_parts.append("--no-ping")
    if getattr(args, "compare", False):
        cmd_parts.append("--compare")
    if phase:
        cmd_parts.extend(["--phase", phase])

    # Inject LHOST
    from http_server import get_web_url as _serve_get_url
    url = _serve_get_url()
    if url:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if parsed.hostname:
            cmd_parts.extend(["-L", parsed.hostname])

    # Quote only for terminal launch/display; direct execution uses argv so a
    # hostname can never be interpreted as shell syntax.
    recon_cmd = shlex.join(cmd_parts)
    separate = getattr(args, "separate", False)

    if separate and os.environ.get("TMUX"):
        subprocess.run(
            ["tmux", "split-window", "-h", "-l", "50%", recon_cmd],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        print(f"  Recon avviato su \033[1m{target}\033[0m in pane tmux")
        print(f"  \033[93m$ {recon_cmd}\033[0m")
    elif separate:
        title_esc = f"printf '\\033]0;SLRecon: %s\\007' {shlex.quote(target)}"
        shell_cmd = title_esc + '; ' + recon_cmd + '; echo; echo "\\033[92m[✓] Scan completato. Premi INVIO per chiudere.\\033[0m"; read _'
        launched = False
        if os.environ.get("WSL_DISTRO_NAME") or os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
            # Windows ri-parsa la command line e rompe i doppi apici annidati
            # (errore 0x80070002): verso wsl.exe passa solo il path di uno script.
            from lib import windows_terminal_argv
            argv = windows_terminal_argv(f"SLRecon: {target}", shell_cmd)
            if argv:
                subprocess.Popen(
                    argv,
                    start_new_session=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                launched = True
        if not launched:
            for term in ("x-terminal-emulator", "gnome-terminal", "konsole", "xfce4-terminal", "xterm"):
                term_path = which(term)
                if term_path:
                    if term == "gnome-terminal":
                        subprocess.Popen(
                            [term_path, "--title", f"SLRecon: {target}", "--", "sh", "-c", shell_cmd],
                            start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                    elif term == "konsole":
                        subprocess.Popen(
                            [term_path, "--title", f"SLRecon: {target}", "-e", "sh", "-c", shell_cmd],
                            start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                    else:
                        subprocess.Popen(
                            [term_path, "-e", "sh", "-c", shell_cmd],
                            start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                    launched = True
                    break
        if not launched:
            print("  \033[91mNessun terminale trovato.\033[0m Eseguo qui:")
            print(f"  \033[93m$ {recon_cmd}\033[0m\n")
            return _run_script(cmd_parts, scan_dir)
        print(f"  Recon avviato su \033[1m{target}\033[0m in nuova finestra")
        print(f"  \033[93m$ {recon_cmd}\033[0m")
        print(f"  Output in: \033[96mrecon/{scan_dir.name}/\033[0m")
    else:
        print(f"  Recon avviato su \033[1m{target}\033[0m")
        print(f"  \033[93m$ {recon_cmd}\033[0m\n")
        return _run_script(cmd_parts, scan_dir)

    return 0


if __name__ == "__main__":
    raise SystemExit(_helper_main(sys.argv[1:] or [""]))
