
from controller.database.db import db
from controller.database.models import SecurityEvent


def save_event(event_data):
    """
    Save one normalised security event to the database.
    """

    if not isinstance(event_data, dict):
        raise TypeError("Event data must be a dictionary.")

    event = SecurityEvent(
        schema_version=event_data.get("schema_version", "1.0"),
        event_category=event_data.get("event_category", "system"),
        event_action=event_data.get("event_action", "unknown"),
        outcome=event_data.get("outcome", "unknown"),
        severity=event_data.get("severity", "info"),
        timestamp=event_data.get("timestamp"),
        hostname=event_data.get("hostname"),
        process=event_data.get("process"),
        process_id=event_data.get("process_id"),
        username=event_data.get("username"),
        source_ip=event_data.get("source_ip"),
        source_port=event_data.get("source_port"),
        source_file=event_data.get("source_file"),
        message=event_data.get("message"),
        raw_log=event_data.get("raw_log")
    )

    try:
        db.session.add(event)
        db.session.commit()
        return event

    except Exception:
        db.session.rollback()
        raise


def save_events(events):
    """
    Save multiple normalised security events.
    """

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    if not events:
        return []

    records = [
        SecurityEvent(
            schema_version=event.get("schema_version", "1.0"),
            event_category=event.get("event_category", "system"),
            event_action=event.get("event_action", "unknown"),
            outcome=event.get("outcome", "unknown"),
            severity=event.get("severity", "info"),
            timestamp=event.get("timestamp"),
            hostname=event.get("hostname"),
            process=event.get("process"),
            process_id=event.get("process_id"),
            username=event.get("username"),
            source_ip=event.get("source_ip"),
            source_port=event.get("source_port"),
            source_file=event.get("source_file"),
            message=event.get("message"),
            raw_log=event.get("raw_log")
        )
        for event in events
        if isinstance(event, dict)
    ]

    if len(records) != len(events):
        raise TypeError("Every event must be a dictionary.")

    try:
        db.session.add_all(records)
        db.session.commit()
        return records

    except Exception:
        db.session.rollback()
        raise


def get_events(
    severity=None,
    outcome=None,
    source_ip=None,
    username=None,
    limit=100
):
    """
    Retrieve security events with optional filters.
    """

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("Limit must be a positive integer.")

    query = SecurityEvent.query

    if severity:
        query = query.filter_by(severity=severity)

    if outcome:
        query = query.filter_by(outcome=outcome)

    if source_ip:
        query = query.filter_by(source_ip=source_ip)

    if username:
        query = query.filter_by(username=username)

    return (
        query
        .order_by(SecurityEvent.id.desc())
        .limit(limit)
        .all()
    )
