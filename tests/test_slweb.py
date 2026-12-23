"""Regressioni di SLWeb: upload, nomi file, log live, script serviti."""
import json
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import http_server as web


@pytest.fixture
def request_(tmp_path, monkeypatch):
    for name in ("LOOT_ROOT", "STATIC_ROOT"):
        (tmp_path / name).mkdir()
        monkeypatch.setattr(web, name, tmp_path / name)
    monkeypatch.setattr(web, "_log_entries", [])
    server = web._QuietTCPServer(("127.0.0.1", 0), web.SlRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def send(path, data=None, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}",
                                     data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()
    yield send
    server.shutdown()
    server.server_close()


def multipart(filename, content, field="file"):
    body = (f'--XX\r\nContent-Disposition: form-data; name="other"\r\n\r\nv\r\n'
            f'--XX\r\nContent-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n').encode() + content + b"\r\n--XX--\r\n"
    return body, {"Content-Type": "multipart/form-data; boundary=XX"}


def test_multipart_upload_is_binary_safe(request_):
    content = b"\r\n--X\r\n\0\xff--\r\n"
    status, _, body = request_("/upload", *multipart("a b#1.bin", content))
    assert status == 200
    saved = web.LOOT_ROOT / json.loads(body)["name"]
    assert saved.name.endswith("a b#1.bin") and saved.read_bytes() == content
    assert request_("/api/static/upload", *multipart("p.sh", b"x"))[0] == 200
    assert (web.STATIC_ROOT / "p.sh").read_bytes() == b"x"


def test_multipart_rejects_missing_file_and_strips_path(request_):
    assert request_("/upload", *multipart("a", b"x", field="wrong"))[0] == 400
    body = request_("/upload", *multipart("../../etc/x", b"x"))[2]
    assert json.loads(body)["name"].endswith("_x")
    assert request_("/upload/..%2fx", b"x")[0] == 400


@pytest.mark.parametrize("name", ["sp ace#?.txt", "x');alert(1);('.txt", 'q"uote.txt', "però€.txt"])
def test_special_names_are_linked_and_served(request_, name):
    (web.LOOT_ROOT / name).write_text("hello")
    page = request_("/loot")[2].decode()
    assert "deleteLoot('" not in page
    raw = re.search(r'href="(/loot/raw/[^"]+)"', page).group(1)
    status, headers, body = request_(raw)
    assert (status, body) == (200, b"hello")
    assert "filename*=UTF-8''" in headers["Content-Disposition"]
    assert b"hello" in request_(raw.replace("/raw/", "/view/"))[2]


def test_control_characters_never_reach_headers(request_):
    saved = json.loads(request_("/upload/a%0d%0aX-Evil:1.txt", b"x")[2])["name"]
    assert "\r" not in saved and "\n" not in saved
    status, headers, _ = request_("/loot/raw/a%0d%0aX-Evil:%201")
    assert status == 404 and "X-Evil" not in headers


def test_encoded_traversal_is_blocked(request_):
    for path in ("/loot/raw/..%2f..%2fetc%2fpasswd", "/loot/view/..%2fx", "/static/..%2fx",
                 "/..%2fhttp_server.py", "/static/edit/..%2fx"):
        assert request_(path)[0] == 403, path


def test_live_log_continues_after_limit():
    entries, since, seen = [], 0, 0
    for n in range(1, 1301):
        entries.append({"n": n})
        del entries[:-web._LOG_MAX]
        if n % 100 == 0:
            new, since = web._entries_since(entries, since)
            seen += len(new)
    assert seen == 1300
    assert web._entries_since([{"n": 1}], 900) == ([{"n": 1}], 1)  # server riavviato


def test_log_api_tolerates_bad_since(request_):
    assert request_("/api/logs?since=x")[0] == 200
    assert request_("/api/catch/logs?since=x")[0] == 200


@pytest.mark.parametrize("query", ["", "?ol"])
def test_served_slrecon_runs_from_a_file(request_, query):
    web.STATIC_ROOT.joinpath("slrecon.sh").write_text("#!/bin/sh\necho hi\n")
    script = request_("/slrecon" + query)[2].decode()
    assert 'sh "$_SLRECON_SELF"' in script and "echo hi" in script
