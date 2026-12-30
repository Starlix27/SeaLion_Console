"""Import delle raccolte BloodHound, percorsi e pagine SLWeb."""
import io
import json
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import http_server
from lib import bloodhound as bh

DOM = "S-1-5-21-1-2-3"
AGILA, WINRM, CA, ADMIN = (f"{DOM}-{rid}" for rid in (1601, 1103, 1104, 500))
MANAGERS, SERVICES, SPLIT_A, SPLIT_B = (f"{DOM}-{rid}" for rid in (1604, 1605, 1700, 1701))
REMOTE = "LAB.HTB-S-1-5-32-580"


def ace(sid, right, kind="Group", inherited=False):
    return {"PrincipalSID": sid, "PrincipalType": kind, "RightName": right, "IsInherited": inherited}


def user(sid, name, aces=(), **props):
    return {"ObjectIdentifier": sid, "PrimaryGroupSID": f"{DOM}-513", "AllowedToDelegate": [],
            "Properties": {"name": f"{name}@LAB.HTB", "domain": "LAB.HTB", "enabled": True,
                           "samaccountname": name.lower(), **props},
            "Aces": list(aces), "SPNTargets": [], "HasSIDHistory": [], "IsDeleted": False}


def group(sid, name, members=(), aces=(), **props):
    return {"ObjectIdentifier": sid, "Aces": list(aces), "IsDeleted": False,
            "Properties": {"name": f"{name}@LAB.HTB", "domain": "LAB.HTB", "samaccountname": name, **props},
            "Members": [{"ObjectIdentifier": m, "ObjectType": "User"} for m in members]}


def lab():
    """Formato di bloodhound-python 1.9 (versione 5, senza ContainedBy)."""
    data = {
        "users": [
            user(AGILA, "P.AGILA"),
            user(WINRM, "WINRM_SVC", [ace(SERVICES, "GenericWrite")], hasspn=True,
                 serviceprincipalnames=["WINRM/winrm.lab.htb"]),
            user(CA, "CA_SVC", [ace(SERVICES, "GenericWrite")], description="pw: <b>x</b>"),
            user(ADMIN, "ADMINISTRATOR", admincount=True),
        ],
        "groups": [
            group(f"{DOM}-512", "DOMAIN ADMINS", [ADMIN], admincount=True),
            group(f"{DOM}-513", "DOMAIN USERS"),
            group(MANAGERS, "SERVICE ACCOUNT MANAGERS", [AGILA]),
            group(SERVICES, "SERVICE ACCOUNTS", aces=[ace(MANAGERS, "GenericAll")]),
            group(REMOTE, "REMOTE MANAGEMENT USERS", [WINRM]),
            group(SPLIT_A, "SPLIT A", [CA]), group(SPLIT_B, "SPLIT B", [CA]),
            group("LAB.HTB-S-1-5-11", "AUTHENTICATED USERS"),
        ],
        "domains": [{
            "ObjectIdentifier": DOM, "Properties": {"name": "LAB.HTB", "domain": "LAB.HTB"},
            "Trusts": [], "Links": [], "ChildObjects": [{"ObjectIdentifier": "ou-1", "ObjectType": "OU"}],
            "Aces": [ace(SPLIT_A, "GetChanges"), ace(SPLIT_B, "GetChangesAll")]}],
        "ous": [{"ObjectIdentifier": "OU-1", "Properties": {"name": "STAFF@LAB.HTB"}, "Links": [],
                 "Aces": [ace(WINRM, "GenericAll", "User")],
                 "ChildObjects": [{"ObjectIdentifier": ADMIN, "ObjectType": "User"},
                                  {"ObjectIdentifier": AGILA, "ObjectType": "User"}]}],
    }
    return [(f"20260101_{kind}.json", json.dumps(
        {"data": items, "meta": {"type": kind, "count": len(items), "version": 5}}).encode())
        for kind, items in data.items()]


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return out.getvalue()


@pytest.fixture
def graph():
    return bh.Graph(json.loads(json.dumps(bh.build_graph(lab())[0])))


def steps(result):
    return {(e["from"], e["to"]): e["rights"] for e in result["edges"]}


def test_reach_shows_chain_and_drops_useless_groups(graph):
    result = graph.reach(AGILA)
    links = steps(result)
    assert links[(AGILA, MANAGERS)] == ["MemberOf"]
    assert links[(MANAGERS, SERVICES)] == ["GenericAll"]
    assert links[(SERVICES, WINRM)] == ["GenericWrite"]
    ids = {n["id"] for n in result["nodes"]}
    assert REMOTE in ids                      # utile: dà WinRM
    assert f"{DOM}-513" not in ids            # Domain Users non porta a nulla
    assert result["critical"]                 # CA_SVC ha DCSync da due gruppi


def test_dcsync_from_two_groups_and_paths(graph):
    assert graph.usable(CA, DOM) == ["DCSync"]
    assert graph.usable(SPLIT_A, DOM) == []   # GetChanges da solo non basta
    result = graph.paths(AGILA)
    assert result["length"] == 4 and [n["layer"] for n in result["nodes"]] == [0, 1, 2, 3, 4]
    assert graph.paths(AGILA, WINRM)["length"] == 3
    assert graph.paths(f"{DOM}-513")["length"] is None
    assert graph.paths(ADMIN, ADMIN)["already"]


def test_protected_objects_do_not_inherit_from_ou(graph):
    assert graph.usable("OU-1", AGILA) == ["Contains"]
    assert graph.usable("OU-1", ADMIN) == []
    assert ADMIN in {n["id"] for n in graph.direct("OU-1")["nodes"]}


def test_inbound_and_implicit_groups(graph):
    assert AGILA in {n["id"] for n in graph.inbound(CA)["nodes"]}
    assert graph.usable(f"{DOM}-513", "LAB.HTB-S-1-5-11") == ["MemberOf"]


def test_findings_and_search(graph):
    found = {f["label"]: [i["id"] for i in f["items"]] for f in graph.findings()}
    assert found["Kerberoastable"] == [WINRM]
    assert found["Membri di Domain/Enterprise Admins"] == [ADMIN]
    assert found["Utenti con una descrizione"] == [CA]
    assert graph.search("p.ag")[0]["id"] == AGILA and graph.search("") == []


def test_cut_graph_keeps_way_to_critical(graph, monkeypatch):
    monkeypatch.setattr(bh, "MAX_NODES", 2)
    result = graph.reach(AGILA)
    ids = {n["id"] for n in result["nodes"]}
    assert DOM in ids and result["hidden"] > 0
    reached = {AGILA}
    for edge in result["edges"]:
        if edge["from"] in reached:
            reached.add(edge["to"])
    assert reached == ids


def test_commands_quote_hostile_names():
    evil = "x';touch /tmp/pwn;'"
    files = [("u.json", json.dumps({"meta": {"type": "users"}, "data": [
        user(AGILA, "A"), user(CA, "B", [ace(AGILA, "GenericAll", "User")], samaccountname=evil)]}).encode())]
    graph = bh.Graph(bh.build_graph(files)[0])
    commands = [c["command"] for r in bh.explain(graph, AGILA, CA) for c in r["commands"]]
    assert commands
    import shlex
    for command in commands:
        assert evil in shlex.split(command)


def test_every_command_template_is_valid(graph):
    for text, options in bh._RIGHTS.values():
        for group_ in options.values() if isinstance(options, dict) else [options]:
            for _, command in group_:
                command.format(user="u", target="t", dc="d", domain="x", host="h", gpo="g")


@pytest.mark.parametrize("files", [
    [("a.txt", b"hello")], [("a.zip", b"PK\x03\x04broken")], [("a.json", b"[]")],
    [("a.json", b'{"meta":{"type":"users"},"data":[]}')], [("a.json", b"[" * 100000)],
])
def test_bad_files(files):
    with pytest.raises(bh.ImportFailed):
        bh.build_graph(files)


def test_odd_values_do_not_break_import():
    objects = [None, 3, {}, {"ObjectIdentifier": None}, {"ObjectIdentifier": "A", "Aces": None, "Properties": None,
               "Members": [None, {"ObjectIdentifier": None}], "Sessions": {"Results": None}, "ContainedBy": None,
               "AllowedToDelegate": [{"ObjectIdentifier": None}], "Trusts": [1], "Links": [None]}]
    body = json.dumps({"meta": {"type": "computers"}, "data": objects}).encode()
    graph, meta = bh.build_graph([("c.json", b"\xef\xbb\xbf" + body), ("x.json", b"{")])
    assert list(graph["nodes"]) == ["A"] and meta["skipped"] == ["x.json"]


def test_zip_bomb_limit(monkeypatch):
    monkeypatch.setattr(bh, "MAX_UNPACKED", 1000)
    with pytest.raises(bh.ImportFailed, match="troppo grande"):
        bh.build_graph([("a.zip", zipped([("a.json", b" " * 5000)]))])


@pytest.fixture
def web(tmp_path, monkeypatch):
    monkeypatch.setattr(bh, "BLOODHOUND_ROOT", tmp_path / "bloodhound")
    server = http_server._QuietTCPServer(("127.0.0.1", 0), http_server.SlRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def send(path, body=None, kind="application/json"):
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}", data=body,
                                     headers={"Content-Type": kind} if body is not None else {})
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()
    yield send
    server.shutdown()
    server.server_close()


def form(files):
    body = b"".join(b'--XX\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n\r\n%s\r\n'
                    % (name.encode(), data) for name, data in files) + b"--XX--\r\n"
    return body, "multipart/form-data; boundary=XX"


def test_upload_view_delete(web):
    for number, files in enumerate((lab(), [("x_bloodhound.zip", zipped(lab()))]), 1):
        status, text = web("/api/bloodhound/upload", *form(files))
        assert status == 200 and json.loads(text)["id"] == f"000{number}"
    assert "LAB.HTB" in web("/bloodhound")[1]
    status, page = web("/bloodhound/0001")
    assert status == 200 and 'data-id="0001"' in page
    api = "/api/bloodhound/0002"
    assert not json.loads(web(api)[1])["adcs"]
    assert json.loads(web(f"{api}/graph?mode=path&node={AGILA}")[1])["length"] == 4
    assert json.loads(web(f"{api}/edge?from={SERVICES}&to={WINRM}")[1])["rights"][0]["commands"]
    assert json.loads(web(f"{api}/node?node={CA}")[1])["props"]["description"] == "pw: <b>x</b>"
    for bad in ("/graph?node=nope", "/node", f"/graph?mode=path&node={AGILA}&to=x", "/boh", "/edge"):
        assert web(api + bad)[0] == 404
    for bad in ("/bloodhound/9999", "/bloodhound/..%2f0001", "/api/bloodhound/../graph.json"):
        assert web(bad)[0] in (403, 404)
    delete = "/api/bloodhound/delete"
    assert web(delete, b'{"id":"0001"}', "text/plain")[0] == 415
    assert web(delete, b'{"id":"../bloodhound"}')[0] == 404 and web(delete, b"[]")[0] == 400
    assert web(delete, b'{"id":"0001"}')[0] == 200 and web("/bloodhound/0001")[0] == 404
    assert web(api)[0] == 200


def test_upload_errors(web):
    assert web("/api/bloodhound/upload", *form([("a.txt", b"x")]))[0] == 400
    assert web("/api/bloodhound/upload", b"x", "text/plain")[0] == 400
    assert not bh.BLOODHOUND_ROOT.exists()


def test_page_escapes_domain_name(web):
    data = {"meta": {"type": "domains"}, "data": [
        {"ObjectIdentifier": DOM, "Properties": {"name": "<img src=x onerror=alert(1)>"}}]}
    web("/api/bloodhound/upload", *form([("d.json", json.dumps(data).encode())]))
    for path in ("/bloodhound", "/bloodhound/0001"):
        assert "<img src=x" not in web(path)[1]
