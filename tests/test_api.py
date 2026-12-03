
import sys
from pathlib import Path

import pytest

# Add the project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from controller.ingestion.api import create_app


@pytest.fixture
def client():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"
    })

    with app.test_client() as test_client:
        yield test_client


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "online"
    assert data["service"] == "Sentinells Ingestion API"
    assert data["message"] == "API is running successfully"




def test_ingest_security_events(client):
    event = {
        "event_type": "ssh_authentication",
        "outcome": "failure",
        "severity": "medium",
        "username": "attacker",
        "source_ip": "192.168.1.200",
        "source_port": 55001,
        "message": "Failed password for attacker",
        "raw_log": (
            "Dec  3 14:30:00 ubuntu sshd[2001]: "
            "Failed password for attacker "
            "from 192.168.1.200 port 55001 ssh2"
        )
    }

    response = client.post(
        "/api/events",
        json={"events": [event]}
    )

    assert response.status_code == 201

    data = response.get_json()

    assert data["status"] == "success"
    assert data["received"] == 1
    assert data["stored"] == 1
    assert len(data["event_ids"]) == 1


def test_ingest_multiple_events(client):
    events = [
        {
            "event_type": "ssh_authentication",
            "outcome": "failure",
            "severity": "medium",
            "username": "admin",
            "source_ip": "192.168.1.100",
            "raw_log": "Failed password for admin"
        },
        {
            "event_type": "ssh_authentication",
            "outcome": "success",
            "severity": "info",
            "username": "shalom",
            "source_ip": "192.168.1.20",
            "raw_log": "Accepted password for shalom"
        }
    ]

    response = client.post(
        "/api/events",
        json={"events": events}
    )

    assert response.status_code == 201

    data = response.get_json()

    assert data["received"] == 2
    assert data["stored"] == 2


def test_ingest_rejects_missing_events(client):
    response = client.post(
        "/api/events",
        json={}
    )

    assert response.status_code == 400


def test_ingest_rejects_missing_raw_log(client):
    response = client.post(
        "/api/events",
        json={
            "events": [
                {
                    "event_type": "ssh_authentication",
                    "outcome": "failure"
                }
            ]
        }
    )

    assert response.status_code == 400


def test_ingest_accepts_empty_event_list(client):
    response = client.post(
        "/api/events",
        json={"events": []}
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["stored"] == 0


def test_retrieve_security_events(client):
    event = {
        "event_type": "ssh_authentication",
        "outcome": "failure",
        "severity": "medium",
        "username": "attacker",
        "source_ip": "192.168.1.200",
        "raw_log": "Failed password for attacker"
    }

    client.post("/api/events", json={"events": [event]})

    response = client.get("/api/events")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "success"
    assert data["count"] == 1
    assert data["events"][0]["username"] == "attacker"


def test_filter_security_events_by_outcome(client):
    events = [
        {
            "event_type": "ssh_authentication",
            "outcome": "failure",
            "severity": "medium",
            "username": "attacker",
            "source_ip": "192.168.1.200",
            "raw_log": "Failed password for attacker"
        },
        {
            "event_type": "ssh_authentication",
            "outcome": "success",
            "severity": "info",
            "username": "admin",
            "source_ip": "192.168.1.50",
            "raw_log": "Accepted password for admin"
        }
    ]

    client.post("/api/events", json={"events": events})

    response = client.get("/api/events?outcome=failure")

    data = response.get_json()

    assert response.status_code == 200
    assert data["count"] == 1
    assert data["events"][0]["outcome"] == "failure"


def test_reject_invalid_event_limit(client):
    response = client.get("/api/events?limit=invalid")

    assert response.status_code == 400
