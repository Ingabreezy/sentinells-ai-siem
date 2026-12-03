
import sys
from pathlib import Path

# Add the project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from agent.log_collector import (
    parse_log_line,
    collect_logs
)


def test_failed_login():
    log = (
        "Dec  3 10:42:15 ubuntu sshd[1234]: "
        "Failed password for invalid user admin "
        "from 192.168.1.105 port 54321 ssh2"
    )

    event = parse_log_line(log)

    assert event["event_type"] == "ssh_authentication"
    assert event["outcome"] == "failure"
    assert event["username"] == "admin"
    assert event["source_ip"] == "192.168.1.105"
    assert event["source_port"] == 54321


def test_successful_login():
    log = (
        "Dec  3 10:45:10 ubuntu sshd[1240]: "
        "Accepted password for shalom "
        "from 192.168.1.20 port 54324 ssh2"
    )

    event = parse_log_line(log)

    assert event["outcome"] == "success"
    assert event["username"] == "shalom"
    assert event["source_ip"] == "192.168.1.20"


def test_empty_log():
    event = parse_log_line("")
    assert event is None


def test_unclassified_log():
    log = "Dec  3 10:50:00 ubuntu sshd[1250]: Server listening"

    event = parse_log_line(log)

    assert event["event_type"] == "unclassified"
    assert event["outcome"] == "unknown"


def test_collect_logs(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "Dec  3 10:42:15 ubuntu sshd[1234]: "
        "Failed password for invalid user admin "
        "from 192.168.1.105 port 54321 ssh2\n"
        "Dec  3 10:45:10 ubuntu sshd[1240]: "
        "Accepted password for shalom "
        "from 192.168.1.20 port 54324 ssh2\n",
        encoding="utf-8"
    )

    events = collect_logs(log_file)

    assert len(events) == 2
    assert events[0]["outcome"] == "failure"
    assert events[1]["outcome"] == "success"


def test_missing_log_file(tmp_path):
    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        collect_logs(missing_file)
