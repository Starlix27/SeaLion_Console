"""Test per i fix di installers, deps e wizard wordlist."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.models import ToolEntry, ConsoleState
import plugins.tools as pt
import core.deps as deps


def _tool(name="ffuf"):
    return ToolEntry(name=name, path=Path("/tmp/x"),
                     install_file=Path("/tmp/x/install.py"),
                     help_file=Path("/tmp/x/help.md"))


class TestPublishLauncher:
    def test_apt_binary_no_launcher(self, tmp_path, monkeypatch):
        """Tool apt (ENTRY_POINT nudo): nessun wrapper, il binario è nel PATH."""
        monkeypatch.setattr(pt, "USER_BIN", tmp_path)
        monkeypatch.setattr(pt.shutil, "which", lambda c: f"/usr/bin/{c}")
        pt.publish_launcher(_tool(), tmp_path / "dest", "ffuf")
        assert not (tmp_path / "ffuf").exists()

    def test_apt_binary_removes_stale_recursive_launcher(self, tmp_path, monkeypatch):
        """Un launcher ricorsivo esistente (exec ffuf) viene rimosso."""
        monkeypatch.setattr(pt, "USER_BIN", tmp_path)
        monkeypatch.setattr(pt.shutil, "which", lambda c: f"/usr/bin/{c}")
        stale = tmp_path / "ffuf"
        stale.write_text('#!/usr/bin/env bash\nset -euo pipefail\nexec ffuf "$@"\n')
        pt.publish_launcher(_tool(), tmp_path / "dest", "ffuf")
        assert not stale.exists()

    def test_git_tool_gets_launcher(self, tmp_path, monkeypatch):
        """Tool git-based (ENTRY_POINT con {dest}): il launcher viene creato."""
        monkeypatch.setattr(pt, "USER_BIN", tmp_path)
        pt.publish_launcher(_tool("enum4linux-ng"), tmp_path / "dest",
                            'python3 "{dest}/enum4linux-ng/enum4linux-ng.py"')
        launcher = tmp_path / "enum4linux-ng"
        assert launcher.exists()
        body = launcher.read_text()
        assert "exec python3" in body
        assert str(tmp_path / "dest") in body


class TestToolInstalled:
    def test_dir_alone_not_enough(self, tmp_path, monkeypatch):
        """La sola directory di installazione NON conta (falso positivo)."""
        monkeypatch.setattr(deps, "INSTALL_ROOT", tmp_path)
        monkeypatch.setattr(deps, "USER_BIN", tmp_path / "bin")
        (tmp_path / "sometool").mkdir()
        monkeypatch.setattr(deps.shutil, "which", lambda c: None)
        assert not deps._tool_installed(_tool("sometool"))

    def test_marker_counts(self, tmp_path, monkeypatch):
        monkeypatch.setattr(deps, "INSTALL_ROOT", tmp_path)
        monkeypatch.setattr(deps, "USER_BIN", tmp_path / "bin")
        d = tmp_path / "sometool"
        d.mkdir()
        (d / ".sealion-installed").write_text("ok\n")
        monkeypatch.setattr(deps.shutil, "which", lambda c: None)
        assert deps._tool_installed(_tool("sometool"))

    def test_binary_in_path_counts(self, tmp_path, monkeypatch):
        monkeypatch.setattr(deps, "INSTALL_ROOT", tmp_path)
        monkeypatch.setattr(deps, "USER_BIN", tmp_path / "bin")
        assert deps._tool_installed(_tool("sh"))  # /usr/bin/sh esiste


class TestWizardQuoting:
    def test_url_with_spaces_is_quoted(self):
        from lib import wizards
        target = wizards._parse_target("http://10.0.0.1/some path/x")
        result = wizards._build_dir_result(target, "generic", [], "fast")
        for _name, cmd in result["commands"]:
            if "gobuster" in cmd:
                assert "'" in cmd  # URL quotato con shlex.quote

    def test_username_is_quoted(self):
        from lib import wizards
        target = wizards._parse_target("http://10.0.0.1")
        result = wizards._build_pass_result(target, "web", "en",
                                            'evil"; rm -rf /; "', "fast")
        joined = "\n".join(c for _n, c in result["commands"])
        # lo username compare solo dentro apici singoli (shlex.quote):
        # la shell non può più interpretare `"; rm -rf ..."`
        assert "'evil\"; rm -rf /; \"'" in joined
        assert "user=evil" not in joined or "'user=evil" in joined

    def test_hydra_uses_target_path_not_hardcoded_login(self):
        from lib import wizards
        target = wizards._parse_target("http://10.0.0.1/wp-login.php")
        result = wizards._build_pass_result(target, "web", "en", "admin", "fast")
        hydra = [c for n, c in result["commands"] if n == "hydra"][0]
        assert "/wp-login.php" in hydra
        assert '"/login:' not in hydra

    def test_apply_wl_fixes(self):
        from lib import wizards
        result = {"commands": [("t", "ffuf -w /old/path.txt -u x")]}
        wizards._apply_wl_fixes(result, {"/old/path.txt": "/new/path.txt"})
        assert result["commands"][0][1] == "ffuf -w /new/path.txt -u x"
