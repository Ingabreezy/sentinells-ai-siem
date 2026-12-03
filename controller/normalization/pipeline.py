
from agent.log_collector import collect_logs
from controller.normalization.normalizer import normalize_event


def process_log_file(file_path):
    """
    Collect raw log events and convert them
    into Sentinells' standard event format.
    """

    collected_events = collect_logs(file_path)

    normalized_events = []

    for event in collected_events:
        normalized_event = normalize_event(event)
        normalized_events.append(normalized_event)

    return normalized_events
