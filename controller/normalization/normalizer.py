
def normalize_event(event):
    """
    Convert a collected security event into Sentinells'
    standard event format.
    """

    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")

    event_type = event.get("event_type", "unclassified")
    outcome = event.get("outcome", "unknown")

    # Convert collector event types into standard categories.
    category_mapping = {
        "ssh_authentication": "authentication",
        "unclassified": "system"
    }

    category = category_mapping.get(event_type, "other")

    # Determine the action represented by the event.
    action_mapping = {
        "authentication": "login"
    }

    action = action_mapping.get(category, "unknown")

    normalized_event = {
        "schema_version": "1.0",
        "event_category": category,
        "event_action": action,
        "outcome": outcome,
        "severity": event.get("severity", "info"),
        "timestamp": event.get("timestamp"),
        "hostname": event.get("hostname"),
        "process": event.get("process"),
        "process_id": event.get("process_id"),
        "username": event.get("username"),
        "source_ip": event.get("source_ip"),
        "source_port": event.get("source_port"),
        "source_file": event.get("source_file"),
        "message": event.get("message"),
        "raw_log": event.get("raw_log")
    }

    return normalized_event
