
import sys
from pathlib import Path

import pytest
from flask import Flask

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from controller.database.db import db, init_db
from controller.database.models import SecurityEvent
from controller.normalization.pipeline import (
    process_log_file,
    process_and_store_log_file
)


# -----------------------------------------
# Original pipeline tests
# -----------------------------------------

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


# -----------------------------------------
# Temporary database fixture
# -----------------------------------------

@pytest.fixture
def database_app():
    test_app = Flask(__name__)

    test_app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    test_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    init_db(test_app)

    with test_app.app_context():
        db.create_all()
        yield test_app

        db.session.remove()
        db.drop_all()


# -----------------------------------------
# Database integration tests
# -----------------------------------------

def test_pipeline_stores_events_in_database(database_app, tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "Dec  3 14:30:00 ubuntu sshd[2001]: "
        "Failed password for invalid user attacker "
        "from 192.168.1.200 port 55001 ssh2\n"
        "Dec  3 14:31:00 ubuntu sshd[2002]: "
        "Accepted password for admin "
        "from 192.168.1.50 port 55002 ssh2\n",
        encoding="utf-8"
    )

    with database_app.app_context():
        saved_events = process_and_store_log_file(log_file)

        assert len(saved_events) == 2
        assert SecurityEvent.query.count() == 2

        failed_event = SecurityEvent.query.filter_by(
            outcome="failure"
        ).first()

        assert failed_event.username == "attacker"
        assert failed_event.source_ip == "192.168.1.200"


def test_pipeline_stores_no_events_for_empty_file(database_app, tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    with database_app.app_context():
        saved_events = process_and_store_log_file(log_file)

        assert saved_events == []
        assert SecurityEvent.query.count() == 0


def test_pipeline_storage_handles_missing_file(database_app, tmp_path):
    missing_file = tmp_path / "missing.log"

    with database_app.app_context():
        with pytest.raises(FileNotFoundError):
            process_and_store_log_file(missing_file)
