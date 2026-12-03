
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from controller.normalization.normalizer import normalize_event


def test_normalize_failed_login():

    event = {
        "event_type": "ssh_authentication",
        "outcome": "failure",
        "severity": "medium",
        "username": "attacker",
        "source_ip": "192.168.1.200",
        "source_port": 55001
    }

    result = normalize_event(event)

    assert result["event_category"] == "authentication"
    assert result["event_action"] == "login"
    assert result["outcome"] == "failure"
    assert result["severity"] == "medium"
    assert result["username"] == "attacker"
    assert result["source_ip"] == "192.168.1.200"


def test_normalize_successful_login():

    event = {
        "event_type": "ssh_authentication",
        "outcome": "success",
        "severity": "info",
        "username": "shalom",
        "source_ip": "192.168.1.20",
        "source_port": 54324
    }

    result = normalize_event(event)

    assert result["event_category"] == "authentication"
    assert result["event_action"] == "login"
    assert result["outcome"] == "success"
    assert result["username"] == "shalom"


def test_normalize_unclassified_event():

    event = {
        "event_type": "unclassified",
        "outcome": "unknown",
        "severity": "info",
        "message": "Unrecognised system event"
    }

    result = normalize_event(event)

    assert result["event_category"] == "system"
    assert result["event_action"] == "unknown"
    assert result["outcome"] == "unknown"


def test_normalize_preserves_original_log():

    raw_log = (
        "Dec  3 14:30:00 ubuntu sshd[2001]: "
        "Failed password for attacker from "
        "192.168.1.200 port 55001 ssh2"
    )

    event = {
        "event_type": "ssh_authentication",
        "outcome": "failure",
        "severity": "medium",
        "raw_log": raw_log,
        "timestamp": "Dec  3 14:30:00",
        "hostname": "ubuntu",
        "process": "sshd",
        "process_id": "2001"
    }

    result = normalize_event(event)

    assert result["raw_log"] == raw_log
    assert result["timestamp"] == "Dec  3 14:30:00"
    assert result["hostname"] == "ubuntu"
    assert result["process"] == "sshd"
    assert result["process_id"] == "2001"


def test_normalize_rejects_invalid_input():

    with pytest.raises(TypeError):
        normalize_event("this is not a dictionary")


def test_normalize_handles_missing_fields():

    result = normalize_event({})

    assert result["schema_version"] == "1.0"
    assert result["event_category"] == "system"
    assert result["event_action"] == "unknown"
    assert result["outcome"] == "unknown"
    assert result["severity"] == "info"
    assert result["source_ip"] is None
