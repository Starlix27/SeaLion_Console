"""Test dell'archivio recon/<id>, dei parser e delle route SLWeb."""
import json
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import http_server
from lib import recon, recon_probes


@pytest.fixture
def archive(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "RECON_ROOT", tmp_path / "recon")
    monkeypatch.setattr(recon, "_resolve_ip", lambda target: "10.0.0.1")
    monkeypatch.setattr(recon, "scan_url", lambda scan_id: f"http://test/recon/{scan_id}")
    return tmp_path / "recon"


@pytest.fixture
def scan(archive):
    return recon.allocate_scan_dir("mailing.htb", "FULL")[1]


def events(scan_dir):
    return recon.read_events(scan_dir)[0]


# ── ID e allocazione ──

@pytest.mark.parametrize("query,expected", [
    ("1", "0001"), ("#1", "0001"), ("0001", "0001"), ("#0001", "0001"), (" 12 ", "0012"),
    ("12345", "12345"), ("", None), ("#", None), ("../1", None), ("1/2", None), ("1\n2", None),
    ("-1", None), ("²", None), ("١", None), ("1" * 50, None), ("mailing", None),
])
def test_resolve_scan_id(query, expected):
    assert recon.resolve_scan_id(query) == expected


def test_allocate_layout(archive, capsys):
    scan_id, path = recon.allocate_scan_dir("mailing.htb", "FULL")
    assert (scan_id, path) == ("0001", archive / "0001")
    assert (path / "raw").is_dir() and (path / "events.ndjson").read_bytes() == b""
    meta = recon.read_meta(path)
    assert meta["num"] == 1 and meta["status"] == "running"
    assert tuple(meta["steps"]) == recon.SCAN_STEPS
    out = capsys.readouterr().out
    assert "#0001" in out and "http://test/recon/0001" in out


def test_allocate_concurrent_and_lost_counter(archive):
    with ThreadPoolExecutor(8) as pool:
        ids = list(pool.map(lambda _: recon.allocate_scan_dir("t", "FAST")[0], range(20)))
    assert sorted(ids) == [f"{n:04d}" for n in range(1, 21)]
    (archive / "counter.txt").unlink()
    assert recon.allocate_scan_dir("t", "FAST")[0] == "0021"


# ── Eventi ──

def test_events_concurrent_sequence(scan):
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: recon.append_event(scan, "web", "tcp", 80, "finding", f"e{n}"),
                      range(100)))
    assert [e["seq"] for e in events(scan)] == list(range(1, 101))


def test_append_after_truncated_line_and_large_event(scan):
    recon.append_event(scan, "smb", "tcp", 445, "file-preview", "big", {"preview": "é" * 90000})
    with open(scan / "events.ndjson", "ab") as handle:
        handle.write(b'{"seq": 2, "ts"')
    assert recon.append_event(scan, "smb", "tcp", 445, "share", "u2028 \u2028 \udcff") == 3
    assert [e["seq"] for e in events(scan)] == [1, 3]


def test_event_rejects_unknown_type(scan):
    with pytest.raises(ValueError):
        recon.append_event(scan, "bogus", None, None, "", "")


def test_filters_advance_last_seq(scan):
    recon.append_event(scan, "tcp_pn", "tcp", 445, "open", "445/tcp", {"diff_only_in": "tcp_pn"})
    recon.append_event(scan, "smb", "tcp", 445, "file-preview", "a.ini", {"preview": "PassWord=1"})
    recon.append_event(scan, "warning", None, None, "error", "x")
    read = lambda **kw: ([e["seq"] for e in recon.read_events(scan, **kw)[0]],
                         recon.read_events(scan, **kw)[1])
    assert read(state="diff") == ([1], 3)
    assert read(q="password") == ([2], 3)
    assert read(scan_type="warnings") == ([3], 3)
    assert read(port="445", after=1) == ([2], 3)
    assert read(limit=2) == ([1, 2], 2)
    assert read(after=3) == ([], 3)


# ── Step ──

def test_step_lifecycle(scan):
    recon.set_step(scan, "smb", "running", "raw/smb.txt")
    assert recon.read_meta(scan)["current_step"] == "smb"
    recon.append_event(scan, "smb", "tcp", 445, "share", "s")
    recon.set_step(scan, "smb", "done")
    step = recon.read_meta(scan)["steps"]["smb"]
    assert step["status"] == "done" and step["count"] == 1 and step["raw"] == "raw/smb.txt"
    recon.set_step(scan, "web", "running")
    recon.finish_scan(scan, "error")
    meta = recon.read_meta(scan)
    assert meta["status"] == "error" and meta["finished_at"]
    assert meta["steps"]["web"]["status"] == "error"
    assert meta["steps"]["udp"]["status"] == "skipped"
    recon.set_step(scan, "web", "done")       # worker in ritardo
    recon.finish_scan(scan, "done")
    assert recon.read_meta(scan) == meta


# ── nmap ──

def nmap_xml(ports="", extra="", status="up", services="1-1000", tail="</nmaprun>"):
    return (f'<nmaprun><scaninfo type="syn" protocol="tcp" services="{services}"/><host>'
            f'<status state="{status}" reason="syn-ack"/><address addr="10.0.0.1"/>'
            f'<ports>{extra}{ports}</ports></host>{tail}')


def port_xml(number, state="open", proto="tcp", service="", scripts=""):
    return (f'<port protocol="{proto}" portid="{number}"><state state="{state}"/>'
            f'{service}{scripts}</port>')


def parse(scan, kind, xml, *args, name=None, **kwargs):
    path = scan / "raw" / f"{name or kind}.xml"
    path.write_text(xml)
    return recon.parse_nmap_xml_to_events(scan, kind, path, *args, **kwargs)


def test_parse_ports_and_diff(scan):
    svc = '<service name="http" product="nginx" version="1.2" extrainfo="Ubuntu" tunnel="ssl"/>'
    assert parse(scan, "tcp_normal", nmap_xml(port_xml(80)))["open"] == [80]
    result = parse(scan, "tcp_pn", nmap_xml(port_xml(80) + port_xml(443, service=svc)
                                            + port_xml(9, "closed")), {80})
    assert result["count"] == 2
    found = {e["port"]: e for e in events(scan) if e["scan_type"] == "tcp_pn"}
    assert set(found) == {80, 443}
    assert found[80]["details"]["diff_only_in"] is None
    assert found[443]["details"]["diff_only_in"] == "tcp_pn"
    assert found[443]["title"] == "443/tcp open ssl/http nginx 1.2"
    assert found[443]["details"]["extrainfo"] == "Ubuntu"
    assert "443/tcp open ssl/http nginx 1.2 (Ubuntu)" in recon.nmap_services_text(
        scan / "raw" / "tcp_pn.xml")


def test_no_arp_reports_missing_ports_and_new_host(scan):
    parse(scan, "tcp_normal", nmap_xml(status="down"))
    parse(scan, "tcp_no_arp", nmap_xml(port_xml(22)), {80})
    diffs = [(e["port"], e["details"]["diff_only_in"]) for e in events(scan)
             if e["details"]["diff_only_in"]]
    assert diffs == [(22, "tcp_no_arp"), (80, "tcp_normal"), (None, "tcp_no_arp")]


def test_udp_open_filtered_is_summarised(scan):
    xml = nmap_xml(port_xml(53, proto="udp") + port_xml(161, "open|filtered", "udp"),
                   '<extraports state="open|filtered" count="40"/>')
    assert parse(scan, "udp", xml)["count"] == 1
    assert [(e["port"], e["state"]) for e in events(scan)] == [(53, "open"), (None, "open|filtered")]
    assert events(scan)[1]["details"]["count"] == 41


@pytest.mark.parametrize("filtered,expected", [(801, "1-1000"), (800, ""), (0, "")])
def test_ack_threshold(scan, filtered, expected):
    path = scan / "raw" / "tcp_normal.xml"
    path.write_text(nmap_xml(extra=f'<extraports state="filtered" count="{filtered}"/>'
                                   f'<extraports state="closed" count="{1000 - filtered}"/>'))
    assert recon.ack_ports(path) == expected


def test_truncated_xml_keeps_ports_and_warns(scan):
    result = parse(scan, "tcp_full", nmap_xml(port_xml(80), tail=""))
    assert result["open"] == [80]
    assert [e["scan_type"] for e in events(scan)] == ["warning", "tcp_full"]


def test_nse_scripts(scan):
    xml = nmap_xml(port_xml(445, scripts='<script id="a" output="x"/>')).replace(
        "</host>", '<hostscript><script id="smb-os-discovery" output="Win"/></hostscript></host>')
    assert parse(scan, "nse", xml, name="nse_445_verify", port_hint=445)["count"] == 2
    assert [(e["port"], e["details"]["script"], e["details"]["category"]) for e in events(scan)] \
        == [(445, "a", "verify"), (445, "smb-os-discovery", "verify")]


# ── Mail e SMB ──

def test_auth_methods():
    assert recon_probes.parse_auth_methods(
        "smtp", "250-x\n250-AUTH LOGIN PLAIN\n250-AUTH=LOGIN\n250 HELP") == ["LOGIN", "PLAIN"]
    assert recon_probes.parse_auth_methods("pop3", "+OK\nUSER\nSASL PLAIN\n.") == ["USER", "PLAIN"]
    assert recon_probes.parse_auth_methods(
        "imap", "* CAPABILITY AUTH=PLAIN AUTH=NTLM") == ["PLAIN", "NTLM"]


SHARES = ("[*] Established 1 SMB connections(s) and 1 authenticated session(s)\n"
          "\tDisk   \tPermissions\tComment\n\tADMIN$   \tNO ACCESS\tRemote Admin\n"
          "\tC$   \tREAD ONLY\t\n\tMy Docs   \tREAD, WRITE\thello\n\tIPC$  \tREAD ONLY")
EMPTY = "[*] Established 1 SMB connections(s) and 1 authenticated session(s)"


@pytest.fixture
def smb(scan, tmp_path, monkeypatch):
    for key in ("SLRECON_SMB_USER", "SLRECON_SMB_PASS", "SLRECON_SMB_DOMAIN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(recon_probes, "smb_signing", lambda target: "required")
    monkeypatch.setattr(recon_probes.shutil, "which", lambda name: name)

    def run(outputs):
        calls = []

        def fake(self, cmd, timeout, cwd=None):
            calls.append(cmd)
            return outputs(cmd)
        monkeypatch.setattr(recon_probes._SmbProbe, "run", fake)
        recon_probes.probe_smb(scan, "t", tmp_path / "recs")
        return calls, events(scan)
    return run


def test_smb_shares_and_admin_exclusion(smb):
    calls, found = smb(lambda cmd: SHARES)
    assert all(c[3:7] == ["--timeout", "5", "--no-banner", "--no-color"] for c in calls)
    assert [(e["details"]["share"], e["details"]["permissions"]) for e in found
            if e["state"] == "share"] == [("ADMIN$", "NO ACCESS"), ("C$", "READ ONLY"),
                                          ("My Docs", "READ, WRITE"), ("IPC$", "READ ONLY")]
    assert [c[c.index("-r") + 1] for c in calls if "-r" in c] == ["My Docs"]
    assert [e["title"] for e in found if e["state"] == "smb-signing"] == ["SMB signing: required"]


def test_smb_denied_differs_from_zero_shares(smb):
    def outputs(cmd):
        if cmd[0] == "smbclient":
            return "session setup failed: NT_STATUS_ACCESS_DENIED"
        return EMPTY
    _, found = smb(outputs)
    auth = [(e["details"]["session"], e["details"]["result"]) for e in found
            if e["state"] == "auth-status"]
    assert auth == [("null session", "denied"), ("guest", "no-shares")]


def test_smb_password_not_logged(scan, tmp_path, monkeypatch):
    monkeypatch.setenv("SLRECON_SMB_USER", "u")
    monkeypatch.setenv("SLRECON_SMB_PASS", "S3cret!")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(recon_probes, "smb_signing", lambda target: None)
    recon_probes.probe_smb(scan, "t", tmp_path / "recs")
    stored = (scan / "events.ndjson").read_text() + (scan / "raw" / "smb.txt").read_text()
    assert "command not found" in stored and "S3cret!" not in stored


# ── Script e route ──

def test_wordlist_job_calls_have_a_space():
    script = (ROOT / "static" / "slrecon.sh").read_text()
    assert not re.search(r'_start_parallel_wordlist_job"', script)
    assert "smbmap -H \"$TARGET\" --timeout 5 --no-banner --no-color" in script


@pytest.fixture
def web(scan):
    server = http_server._QuietTCPServer(("127.0.0.1", 0), http_server.SlRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    opener = urllib.request.build_opener(NoRedirect)

    def get(path):
        try:
            response = opener.open(f"http://127.0.0.1:{server.server_address[1]}{path}", timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        return response.status, response.headers, response.read().decode()
    get.port = server.server_address[1]
    yield get
    server.shutdown()
    server.server_close()


def test_routes(web, scan):
    (scan / "raw" / "smb.txt").write_text("<b>x</b>")
    recon.append_event(scan, "web", "tcp", 80, "finding", "one")
    for query in ("1", "%231", "0001"):
        status, headers, _ = web(f"/recon?q={query}")
        assert (status, headers["Location"]) == (302, "/recon/0001")
    assert "mailing.htb" in web("/recon?q=MAILING")[2]
    assert web("/recon/0001")[0] == 200
    status, headers, body = web("/recon/1/raw/smb.txt")
    assert (status, body) == (200, "<b>x</b>")
    assert headers["Content-Type"] == "text/plain; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    data = json.loads(web("/api/recon/1?after=0&type=web")[2])
    assert set(data) == {"meta", "events", "last_seq"} and data["last_seq"] == 1


@pytest.mark.parametrize("path", [
    "/recon/0001/raw/..%2fmeta.json", "/recon/0001/raw/%2e%2e", "/recon/..%2f..",
    "/recon/0001/raw/link.txt", "/api/recon/..%2f0001", "/recon/0002",
])
def test_routes_block_traversal(web, scan, path):
    (scan / "raw" / "link.txt").symlink_to("/etc/passwd")
    assert web(path)[0] in (403, 404)


def test_list_escapes_target(web, archive):
    recon.allocate_scan_dir("<script>x</script>", "FULL")
    body = web("/recon")[2]
    assert "<script>x</script>" not in body and "&lt;script&gt;x" in body


# ── Eliminazione e profilo gentle ──

def test_delete_scan_keeps_number_and_others(archive):
    first = recon.allocate_scan_dir("a", "FAST")[1]
    second = recon.allocate_scan_dir("b", "FAST")[1]
    outside = archive.parent / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    (second / "mirror").symlink_to(outside)
    assert recon.delete_scan("#2") == (True, "0002")
    assert first.is_dir() and not second.exists() and (outside / "keep").exists()
    assert not list(archive.glob(".deleted*"))
    assert recon.allocate_scan_dir("c", "FAST")[0] == "0003"


@pytest.mark.parametrize("query", ["", "..", "../0001", "0002", ".", "counter.txt"])
def test_delete_scan_rejects_other_paths(scan, query):
    assert not recon.delete_scan(query)[0]
    assert scan.is_dir()


def test_delete_scan_refuses_live_process(scan):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)",
                             "--scan-dir", str(scan)])
    try:
        ok, message = recon.delete_scan("1")
        assert not ok and "in corso" in message and scan.is_dir()
    finally:
        proc.kill()
        proc.wait()
    assert recon.delete_scan("1")[0]  # "running" ma senza processi


def test_delete_scan_unknown_processes(scan, monkeypatch):
    monkeypatch.setattr(recon, "_scan_in_use", lambda path: None)
    assert not recon.delete_scan("1")[0]
    recon.finish_scan(scan, "done")
    assert recon.delete_scan("1")[0]


def test_delete_route(web, scan):
    port = web.port

    def post(body, kind="application/json"):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/recon/delete",
                                     data=body.encode(), headers={"Content-Type": kind})
        try:
            return urllib.request.urlopen(req, timeout=15).status
        except urllib.error.HTTPError as exc:
            return exc.code
    assert post('{"id":"0001"}', "text/plain") == 415
    for bad in ("x", "[]", "{}"):
        assert post(bad) == 400
    for bad in ('{"id":"../0001"}', '{"id":1}', '{"id":"0009"}'):
        assert post(bad) == 404
    assert scan.is_dir()
    assert 'data-id="0001"' in web("/recon")[2] and 'data-next="/recon"' in web("/recon/0001")[2]
    assert post('{"id":"0001"}') == 200 and not scan.exists()


def test_gentle_rejects_noisy_phases():
    for phase in ("services", "wordlists"):
        done = subprocess.run(["sh", str(ROOT / "static" / "slrecon.sh"), "127.0.0.1",
                               "--gentle", "--phase", phase], capture_output=True, text=True)
        assert done.returncode == 1 and "gentle" in done.stdout
