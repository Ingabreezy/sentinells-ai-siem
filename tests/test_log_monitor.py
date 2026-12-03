
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from agent.log_monitor import (
    process_log_line,
    monitor_log_file,
    LogFileWatcher
)


def test_process_failed_login(capsys):

    log = (
        "Dec  3 14:30:00 ubuntu sshd[2001]: "
        "Failed password for invalid user attacker "
        "from 192.168.1.200 port 55001 ssh2"
    )

    event = process_log_line(log)

    assert event["outcome"] == "failure"
    assert event["username"] == "attacker"
    assert event["source_ip"] == "192.168.1.200"

    output = capsys.readouterr()
    assert "NEW SECURITY EVENT" in output.out


def test_process_successful_login():

    log = (
        "Dec  3 14:31:00 ubuntu sshd[2002]: "
        "Accepted password for admin "
        "from 192.168.1.50 port 55002 ssh2"
    )

    event = process_log_line(log)

    assert event["outcome"] == "success"
    assert event["username"] == "admin"


def test_process_empty_line():

    event = process_log_line("")

    assert event is None


def test_missing_log_file(tmp_path):

    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        monitor_log_file(missing_file)


def test_invalid_poll_interval(tmp_path):

    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        monitor_log_file(log_file, poll_interval=0)


def test_negative_poll_interval(tmp_path):

    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        monitor_log_file(log_file, poll_interval=-1)


def test_watcher_detects_new_entries(tmp_path):

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Old historical entry\n",
        encoding="utf-8"
    )

    watcher = LogFileWatcher(log_file)

    try:
        # Simulate another process appending to the log.
        with log_file.open("a", encoding="utf-8") as external_file:
            external_file.write("New SSH login entry\n")

        new_lines = watcher.read_new_lines()

        assert new_lines == ["New SSH login entry\n"]

    finally:
        watcher.close()


def test_watcher_detects_truncation(tmp_path):

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "A historical log entry that is much longer\n",
        encoding="utf-8"
    )

    watcher = LogFileWatcher(log_file)

    try:
        # Simulate another process clearing and rewriting the log.
        log_file.write_text(
            "New entry\n",
            encoding="utf-8"
        )

        new_lines = watcher.read_new_lines()

        assert new_lines == ["New entry\n"]

    finally:
        watcher.close()


def test_watcher_detects_file_rotation(tmp_path, monkeypatch):

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Old log entry\n",
        encoding="utf-8"
    )

    watcher = LogFileWatcher(log_file)

    try:
        # Simulate the active log file being replaced.
        log_file.write_text(
            "Rotated log entry\n",
            encoding="utf-8"
        )

        # Simulate a changed filesystem identity.
        monkeypatch.setattr(
            watcher,
            "_get_identity",
            lambda: ("new-device", "new-file")
        )

        new_lines = watcher.read_new_lines()

        assert new_lines == ["Rotated log entry\n"]

    finally:
        watcher.close()
