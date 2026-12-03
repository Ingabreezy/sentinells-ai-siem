
import time
import argparse
import sys
from pathlib import Path

# Locate the main Sentinells project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Add the project directory to Python's import path
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Import the log collector functions
from agent.log_collector import (
    parse_log_line,
    DEFAULT_LOG_FILE
)


def monitor_log_file(file_path, poll_interval=1):

    log_path = Path(file_path)

    if not log_path.exists():
        raise FileNotFoundError(
            f"Log file not found: {log_path}"
        )

    print("\nSENTINELLS CONTINUOUS LOG MONITOR")
    print("--------------------------------")
    print(f"Monitoring: {log_path}")
    print("Waiting for new log entries...")
    print("Press CTRL+C to stop.\n")

    with log_path.open("r", encoding="utf-8") as log_file:

        # Start monitoring from the end of the file
        log_file.seek(0, 2)

        try:
            while True:

                line = log_file.readline()

                if not line:
                    time.sleep(poll_interval)
                    continue

                event = parse_log_line(line)

                if event is None:
                    continue

                print("\nNEW SECURITY EVENT")
                print("------------------")
                print(f"Event type: {event['event_type']}")
                print(f"Outcome: {event['outcome']}")
                print(f"Username: {event['username']}")
                print(f"Source IP: {event['source_ip']}")
                print(f"Raw log: {event['raw_log']}")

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
        monitor_log_file(
            args.file,
            args.interval
        )

    except (FileNotFoundError, PermissionError) as error:
        print(f"Monitoring error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
