
import time
import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.log_collector import parse_log_line, DEFAULT_LOG_FILE


def process_log_line(line):
    """
    Parse and display one new log entry.
    Returns the structured event, or None for an empty line.
    """

    event = parse_log_line(line)

    if event is None:
        return None

    print("\nNEW SECURITY EVENT")
    print("------------------")
    print(f"Timestamp: {event['timestamp']}")
    print(f"Event type: {event['event_type']}")
    print(f"Severity: {event['severity']}")
    print(f"Outcome: {event['outcome']}")
    print(f"Username: {event['username']}")
    print(f"Source IP: {event['source_ip']}")
    print(f"Raw log: {event['raw_log']}")

    return event


def monitor_log_file(file_path, poll_interval=1):

    if poll_interval <= 0:
        raise ValueError("Poll interval must be greater than zero.")

    log_path = Path(file_path)

    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    print("\nSENTINELLS CONTINUOUS LOG MONITOR")
    print("--------------------------------")
    print(f"Monitoring: {log_path}")
    print("Waiting for new log entries...")
    print("Press CTRL+C to stop.\n")

    with log_path.open("r", encoding="utf-8") as log_file:

        log_file.seek(0, 2)

        try:
            while True:

                line = log_file.readline()

                if not line:
                    time.sleep(poll_interval)
                    continue

                process_log_line(line)

        except KeyboardInterrupt:
            print("\nLog monitoring stopped.")


def main():

    parser = argparse.ArgumentParser(
        description="Sentinells Continuous Log Monitor"
    )

    parser.add_argument(
        "--file",
        default=str(DEFAULT_LOG_FILE),
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=1,
        help="Time between file checks in seconds"
    )

    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("--interval must be greater than zero")

    try:
        monitor_log_file(args.file, args.interval)

    except (FileNotFoundError, PermissionError, ValueError) as error:
        print(f"Monitoring error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
