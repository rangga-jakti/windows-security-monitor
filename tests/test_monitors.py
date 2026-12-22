"""Platform-independent monitor logic. The Windows-only parts are
guarded, so importing every monitor must work on any OS."""

import hashlib
import os
import sys

import pytest

psutil = pytest.importorskip("psutil")

import file_monitor
import login_monitor
import network_monitor
import process_monitor
import registry_monitor
import service_monitor
import settings
import startup_monitor
import usb_monitor


def test_all_monitors_import_on_this_platform():
    # Reaching this line means the imports above did not explode.
    assert registry_monitor.WINREG_AVAILABLE == (sys.platform == "win32")
    if sys.platform != "win32":
        assert registry_monitor.WATCHED_KEYS == []
        assert login_monitor.PYWIN32_AVAILABLE is False


def test_windows_only_monitors_exit_cleanly_off_windows():
    if sys.platform == "win32":
        pytest.skip("Windows-only guard path")
    registry_monitor.run()
    login_monitor.run()
    service_monitor.run()
    assert service_monitor.get_service_snapshot() == {}
    assert usb_monitor.get_removable_drives() == set()


# --- process heuristics -------------------------------------------------

def _proc(name, ppid=1, cmdline=None):
    return {"name": name, "ppid": ppid, "cmdline": cmdline or []}


def test_watched_process_name_is_flagged():
    reasons = process_monitor.is_suspicious(_proc("mimikatz.exe"), {})
    assert reasons


def test_office_spawning_powershell_is_flagged():
    snapshot = {1: {"name": "WINWORD.EXE"}}
    reasons = process_monitor.is_suspicious(_proc("powershell.exe"), snapshot)
    assert any("winword.exe" in r for r in reasons)


def test_encoded_command_line_is_flagged():
    reasons = process_monitor.is_suspicious(
        _proc("powershell.exe", cmdline=["powershell", "-enc", "aQBmAA=="]), {})
    assert reasons


def test_ordinary_process_is_clean():
    snapshot = {1: {"name": "explorer.exe"}}
    assert process_monitor.is_suspicious(
        _proc("notepad.exe", cmdline=["notepad.exe", "notes.txt"]), snapshot) == []


def test_parent_name_from_snapshot_is_lowercased():
    assert process_monitor.get_parent_name(1, {1: {"name": "Explorer.EXE"}}) == "explorer.exe"


# --- file integrity -----------------------------------------------------

def test_hash_file_matches_sha256(tmp_path):
    target = tmp_path / "a.bin"
    target.write_bytes(b"hello")
    assert file_monitor.hash_file(str(target)) == hashlib.sha256(b"hello").hexdigest()


def test_hash_missing_file_returns_none(tmp_path):
    assert file_monitor.hash_file(str(tmp_path / "nope.bin")) is None


def test_scan_folder_recurses_and_honours_exclusions(tmp_path, monkeypatch):
    (tmp_path / "keep.txt").write_text("a", encoding="utf-8")
    (tmp_path / "skip.log").write_text("b", encoding="utf-8")
    nested = tmp_path / "sub"
    nested.mkdir()
    (nested / "deep.txt").write_text("c", encoding="utf-8")
    monkeypatch.setattr(settings, "EXCLUDED_FILES", {"skip.log"})

    snapshot = file_monitor.scan_folder(str(tmp_path))
    names = {os.path.basename(p) for p in snapshot}
    assert names == {"keep.txt", "deep.txt"}


def test_scan_missing_folder_returns_empty(tmp_path):
    assert file_monitor.scan_folder(str(tmp_path / "missing")) == {}


# --- network ------------------------------------------------------------

def test_process_name_for_missing_pid_is_unknown_not_self():
    assert network_monitor.get_process_name(None) == "unknown"
    assert network_monitor.get_process_name(0) == "unknown"


def test_suspicious_and_whitelisted_ports_do_not_overlap():
    assert not (network_monitor.SUSPICIOUS_PORTS
                & network_monitor.WHITELISTED_PORTS)
    assert 4444 in network_monitor.SUSPICIOUS_PORTS


# --- startup folder -----------------------------------------------------

def test_scan_startup_folders_skips_desktop_ini(tmp_path, monkeypatch):
    (tmp_path / "updater.lnk").write_text("x", encoding="utf-8")
    (tmp_path / "desktop.ini").write_text("x", encoding="utf-8")
    monkeypatch.setattr(startup_monitor, "STARTUP_FOLDERS", [str(tmp_path)])
    snapshot = startup_monitor.scan_startup_folders()
    assert [os.path.basename(p) for p in snapshot] == ["updater.lnk"]


# --- login event parsing ------------------------------------------------

class _FakeEvent:
    def __init__(self, inserts):
        self.StringInserts = inserts


def test_parse_failed_login_extracts_user_and_ip():
    inserts = [""] * 20
    inserts[5] = "administrator"
    inserts[19] = "203.0.113.44"
    assert login_monitor.parse_failed_login(_FakeEvent(inserts)) == (
        "administrator", "203.0.113.44")


def test_parse_failed_login_with_short_inserts():
    assert login_monitor.parse_failed_login(_FakeEvent([])) == (
        "unknown", "unknown")
