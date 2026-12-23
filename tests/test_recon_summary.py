"""Riepilogo per porta, enum4linux e comandi che restano appesi."""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib import recon, recon_probes, recon_summary


@pytest.fixture
def scan(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "RECON_ROOT", tmp_path / "recon")
    return recon.allocate_scan_dir("box.htb", "FULL")[1]


def opened(scan, port, service, **details):
    recon.append_event(scan, "service_version", "tcp", port, "open", f"{port}/tcp open",
                       {"service": service, **details})


def nse(scan, port, script, output):
    recon.append_event(scan, "nse", "tcp", port, "script-output", f"{port}/tcp {script}",
                       {"script": script, "output": output})


def card(scan, port):
    return next(p for p in recon_summary.port_summaries(scan)["ports"] if p["port"] == port)


def labels(p):
    return {f["label"]: f for f in p["findings"]}


def test_every_open_port_has_a_caption(scan):
    opened(scan, 22, "ssh", product="OpenSSH", version="9.6")
    opened(scan, 4711, "unknown")
    assert card(scan, 22)["caption"] == (
        "Qui risponde un server SSH (accesso remoto): OpenSSH 9.6. "
        "Oltre al servizio non è emerso altro.")
    assert "non identificato" in card(scan, 4711)["caption"]


def test_web_card_describes_findings_not_operations(scan):
    opened(scan, 80, "http", product="nginx")
    nse(scan, 80, "http-title", "Did not follow redirect to http://app.box.htb/")
    nse(scan, 80, "http-headers", "Server: nginx")
    nse(scan, 80, "http-csrf", "Couldn't find any CSRF vulnerabilities.")
    recon.append_event(scan, "wordlists", "tcp", 80, "finding",
                       "[ferox:80] 200 GET 1l 2w 3c http://box.htb/admin", {"tool": "ferox:80"})
    recon.append_event(scan, "web", "tcp", 80, "finding", "Web server on :80 → nginx — search for CVEs")
    recon.append_event(scan, "warning", None, 80, "error", "nikto missing")
    p = card(scan, 80)
    assert "Reindirizza a http://app.box.htb/" in p["caption"] and "/admin (HTTP 200)" in p["caption"]
    assert set(labels(p)) == {"Redirect", "Percorsi trovati"}
    assert p["failed_checks"] == 1 and any("app.box.htb" in n for n in p["next"])


def test_smb_card(scan):
    opened(scan, 445, "microsoft-ds")
    add = lambda state, title, **d: recon.append_event(scan, "smb", "tcp", 445, state, title, d)
    add("auth-status", "guest: ok", session="guest", result="ok")
    add("smb-signing", "SMB signing: enabled", signing="enabled")
    add("share", "DATA", share="DATA", permissions="READ, WRITE", comment="")
    add("file-preview", "DATA/a.ini", path="DATA/a.ini", preview="Password=x")
    p = card(scan, 445)
    assert p["level"] == "high"
    assert "scrivibili: DATA" in p["caption"] and "sembra contenere credenziali" in p["caption"]
    assert labels(p)["Firma SMB"]["level"] == "warn"


def test_smb_results_go_to_139_when_445_is_closed(scan):
    opened(scan, 139, "netbios-ssn")
    recon.append_event(scan, "smb", "tcp", 445, "smb-signing", "x", {"signing": "required"})
    assert [p["port"] for p in recon_summary.port_summaries(scan)["ports"]] == [139]


def test_vulnerable_script_is_high_and_not_vulnerable_is_silent(scan):
    opened(scan, 445, "microsoft-ds")
    nse(scan, 445, "smb-vuln-ms17-010", "\n  VULNERABLE:\n  Remote Code Execution in SMBv1\n"
        "    State: VULNERABLE\n    IDs:  CVE:CVE-2017-0143\n")
    nse(scan, 445, "smb-vuln-ms10-054", "false")
    nse(scan, 445, "other", "State: NOT VULNERABLE")
    p = card(scan, 445)
    assert set(labels(p)) == {"Vulnerabilità"} and "CVE-2017-0143" in p["caption"]


def test_enum4linux_json(scan, tmp_path):
    path = tmp_path / "e.json"
    path.write_text(json.dumps({
        "smb_domain_info": {"FQDN": "dc01.box.htb", "DNS domain": "box.htb", "X": None},
        "os_info": {"OS": "unknown", "OS build": "17763", "Server type string": "failed on x"},
        "smb_dialects": {"Supported dialects": {"SMB 1.0": True}}, "users": {"500": {"username": "Administrator",
                                                                     "description": "(null)"}},
        "groups": None, "policy": {"Domain lockout information": {"Lockout threshold": "None"}}}))
    opened(scan, 445, "microsoft-ds")
    recon.append_events(scan, recon_summary.enum4linux_events(path))
    p = card(scan, 445)
    assert "dc01.box.htb" in p["caption"] and "Administrator" in p["caption"]
    assert labels(p)["Criteri password"]["items"] == ["Lockout threshold: None"]
    assert labels(p)["Sistema operativo"]["items"] == ["OS build: 17763"]
    assert "unknown" not in p["caption"] and "SMB 1.0" in p["caption"]
    path.write_text("{tronco")
    assert recon_summary.enum4linux_events(path) == []


def test_text_summary_strips_control_characters(scan):
    opened(scan, 80, "http", product="a\x1b[31mb")
    assert "\x1b" not in recon_summary.summary_text(scan)


def test_smb_probe_does_not_wait_for_orphans(scan, tmp_path, monkeypatch):
    probe = recon_probes._SmbProbe(scan, "127.0.0.1", tmp_path / "recs")
    start = time.monotonic()
    assert probe.run(["sh", "-c", "(trap '' TERM; sleep 30) & sleep 30"], 1) is None
    probe.deadline = 0
    assert probe.run(["sleep", "30"], 30) is None and probe.expired
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("call", [
    '_run_logged x "" timeout -k 1s 1s "$T"', 'v=$(timeout -k 1s 1s "$T"); echo "$v"'])
def test_shell_runner_does_not_wait_for_orphans(tmp_path, call):
    source = (ROOT / "static" / "slrecon.sh").read_text()
    part = lambda a, b: source[source.index(a):source.index(b, source.index(a))]
    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n[ -n \"$1\" ] && { trap '' TERM; sleep 20; exit; }\n"
                    "echo trovato\n\"$0\" figlio &\nsleep 20\n")
    tool.chmod(0o755)
    script = (f'_SL_TMP="{tmp_path}"; T="{tool}"; PRIV_CMD=""\n'
              'emit() { echo "$1"; }; warn() { echo "$1"; }; _rec() { :; }\n'
              + part("timeout() {", "# ── Colors") + part("_save_stream() {", "_elapsed() {") + call)
    start = time.monotonic()
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=15)
    assert "trovato" in result.stdout and time.monotonic() - start < 6
    time.sleep(0.2)
    left = subprocess.run(["pgrep", "-f", str(tool)], capture_output=True, text=True).stdout
    assert left == ""  # nessun processo continua a parlare col target


def test_default_scan_probes_tcp_ports_once():
    source = (ROOT / "static" / "slrecon.sh").read_text()
    body = source[source.index("phase_ports() {"):source.index("# Un solo -sn")]
    assert '[ "$COMPARE" -eq 1 ]; then _scan_tcp_compare' in body
    assert body.count("_scan_tcp_full") == 1


def test_note_links_and_redirects():
    import http_server as web
    find = lambda name: web._find_md(web.NOTES_ROOT, name)
    assert find("AD/README/ad-basics.md") == find("ad/ad-basics") == "AD/ad-basics"
    assert find("AD/README/nope.md") is None and find("../README") is None
