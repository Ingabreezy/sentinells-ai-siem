
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from agent.log_monitor import (
    process_log_line,
    monitor_log_file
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
