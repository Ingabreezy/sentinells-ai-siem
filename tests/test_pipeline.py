
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from controller.normalization.pipeline import process_log_file


def test_pipeline_processes_log_file(tmp_path):

    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "Dec  3 10:42:15 ubuntu sshd[1234]: "
        "Failed password for invalid user admin "
        "from 192.168.1.105 port 54321 ssh2\n",
        encoding="utf-8"
    )

    events = process_log_file(log_file)

    assert len(events) == 1
    assert events[0]["event_category"] == "authentication"
    assert events[0]["event_action"] == "login"
    assert events[0]["outcome"] == "failure"
    assert events[0]["username"] == "admin"
    assert events[0]["source_ip"] == "192.168.1.105"


def test_pipeline_processes_multiple_events(tmp_path):

    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "Dec  3 10:42:15 ubuntu sshd[1234]: "
        "Failed password for admin from 192.168.1.105 "
        "port 54321 ssh2\n"
        "Dec  3 10:45:10 ubuntu sshd[1240]: "
        "Accepted password for shalom from 192.168.1.20 "
        "port 54324 ssh2\n",
        encoding="utf-8"
    )

    events = process_log_file(log_file)

    assert len(events) == 2
    assert events[0]["outcome"] == "failure"
    assert events[1]["outcome"] == "success"


def test_pipeline_handles_empty_log_file(tmp_path):

    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    events = process_log_file(log_file)

    assert events == []


def test_pipeline_handles_missing_file(tmp_path):

    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        process_log_file(missing_file)
