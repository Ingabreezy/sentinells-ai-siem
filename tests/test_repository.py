
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from flask import Flask

from controller.database.db import db, init_db
from controller.database.models import SecurityEvent
from controller.database.repository import (
    save_event,
    save_events,
    get_events
)


@pytest.fixture
def app():

    test_app = Flask(__name__)

    # Use a temporary in-memory database for testing.
    test_app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    test_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    init_db(test_app)

    with test_app.app_context():
        db.create_all()

        yield test_app

        db.session.remove()
        db.drop_all()


@pytest.fixture
def sample_event():

    return {
        "schema_version": "1.0",
        "event_category": "authentication",
        "event_action": "login",
        "outcome": "failure",
        "severity": "medium",
        "timestamp": "Dec 3 14:30:00",
        "hostname": "ubuntu",
        "process": "sshd",
        "process_id": "2001",
        "username": "attacker",
        "source_ip": "192.168.1.200",
        "source_port": 55001,
        "source_file": "auth.log",
        "message": "Failed SSH login",
        "raw_log": "Failed password for attacker"
    }


def test_save_single_event(app, sample_event):

    with app.app_context():

        saved_event = save_event(sample_event)

        assert saved_event.id is not None
        assert saved_event.username == "attacker"
        assert saved_event.source_ip == "192.168.1.200"
        assert saved_event.outcome == "failure"


def test_save_multiple_events(app, sample_event):

    with app.app_context():

        second_event = sample_event.copy()
        second_event["username"] = "admin"
        second_event["source_ip"] = "10.0.0.15"

        saved_events = save_events([
            sample_event,
            second_event
        ])

        assert len(saved_events) == 2

        total_events = SecurityEvent.query.count()

        assert total_events == 2


def test_retrieve_events(app, sample_event):

    with app.app_context():

        save_event(sample_event)

        events = get_events()

        assert len(events) == 1
        assert events[0].username == "attacker"


def test_filter_events_by_severity(app, sample_event):

    with app.app_context():

        save_event(sample_event)

        high_event = sample_event.copy()
        high_event["severity"] = "high"
        high_event["username"] = "admin"

        save_event(high_event)

        events = get_events(severity="high")

        assert len(events) == 1
        assert events[0].username == "admin"


def test_filter_events_by_ip_address(app, sample_event):

    with app.app_context():

        save_event(sample_event)

        events = get_events(
            source_ip="192.168.1.200"
        )

        assert len(events) == 1
        assert events[0].source_ip == "192.168.1.200"


def test_reject_invalid_event_input(app):

    with app.app_context():

        with pytest.raises(TypeError):
            save_event("invalid event")


def test_reject_invalid_event_list(app, sample_event):

    with app.app_context():

        with pytest.raises(TypeError):
            save_events([
                sample_event,
                "invalid event"
            ])

        assert SecurityEvent.query.count() == 0


def test_save_empty_event_list(app):

    with app.app_context():

        result = save_events([])

        assert result == []
        assert SecurityEvent.query.count() == 0


def test_reject_invalid_limit(app):

    with app.app_context():

        with pytest.raises(ValueError):
            get_events(limit=0)
