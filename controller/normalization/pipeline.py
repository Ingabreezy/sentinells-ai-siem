
from agent.log_collector import collect_logs

from controller.normalization.normalizer import normalize_event
from controller.database.repository import save_events


def process_log_file(file_path):
    """
    Collect raw log events and normalise them.
    """

    collected_events = collect_logs(file_path)

    normalized_events = []

    for event in collected_events:
        normalized_event = normalize_event(event)
        normalized_events.append(normalized_event)

    return normalized_events


def process_and_store_log_file(file_path):
    """
    Collect, normalise and store security events in SQLite.

    This function must be called inside a Flask application context.
    """

    normalized_events = process_log_file(file_path)

    saved_events = save_events(normalized_events)

    return saved_events
