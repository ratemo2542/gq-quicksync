"""Basic checks for gq.

The full git integration suite is embedded in gq.py and runs from
``test_selftest``. The other cases cover pure helpers without a repository.
"""
from __future__ import annotations

from pathlib import Path

import gq

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_package_metadata():
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{gq.__version__}"' in metadata


def test_parse_status_rename_keeps_both_paths():
    (change,) = gq.parse_status("R  new name.txt\0old name.txt\0")
    assert change.kind == "Rename"
    assert change.path == "new name.txt"
    assert change.orig_path == "old name.txt"
    assert change.all_paths == ["new name.txt", "old name.txt"]


def test_sensitive_names_and_templates():
    assert gq.check_path_name(".env") is not None
    assert gq.check_path_name("secrets.yml") is not None
    assert gq.check_path_name(".env.example") is None
    assert gq.check_path_name("README.md") is None


def test_placeholders_are_not_treated_as_secrets():
    assert gq.scan_text('api_key = "your-api-key-here"') == []
    assert gq.scan_text('password = "${DB_PASSWORD}"') == []
    assert gq.scan_text('token = "abc"') == []


def test_tracker_waits_for_a_quiet_period():
    tracker = gq.ChangeTracker(settle=10)
    assert tracker.update("a", 0) is False
    assert tracker.update("a", 9) is False
    assert tracker.update("a", 10) is True
    tracker.mark_handled("a")
    assert tracker.update("a", 100) is False


def test_selftest():
    assert gq.run_selftest() == gq.EXIT_OK
