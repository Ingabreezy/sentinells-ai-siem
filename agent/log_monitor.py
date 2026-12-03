
import time
import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.log_collector import parse_log_line, DEFAULT_LOG_FILE


def process_log_line(line):
    """Parse and display one new log entry."""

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


class LogFileWatcher:
    """Watch a log file for new entries, rotation and truncation."""

    def __init__(self, file_path):
        self.path = Path(file_path)

        if not self.path.exists():
            raise FileNotFoundError(
                f"Log file not found: {self.path}"
            )

        self.file = self.path.open("r", encoding="utf-8")
        self.file.seek(0, 2)

        self.identity = self._get_identity()

    def _get_identity(self):
        """Identify the current file using its filesystem metadata."""

        stat = self.path.stat()
        return stat.st_dev, stat.st_ino

    def read_new_lines(self):
        """Return new lines and handle file changes."""

        if not self.path.exists():
            return []

        current_identity = self._get_identity()

        # Detect log rotation or replacement.
        if current_identity != self.identity:
            self.file.close()
            self.file = self.path.open("r", encoding="utf-8")
            self.identity = current_identity

        else:
            # Detect file truncation.
            current_size = self.path.stat().st_size

            if current_size < self.file.tell():
                self.file.seek(0)

        return self.file.readlines()

    def close(self):
        """Close the monitored file."""

        if not self.file.closed:
            self.file.close()


def monitor_log_file(file_path, poll_interval=1):

    if poll_interval <= 0:
        raise ValueError(
            "Poll interval must be greater than zero."
        )

    watcher = LogFileWatcher(file_path)

    print("\nSENTINELLS CONTINUOUS LOG MONITOR")
    print("--------------------------------")
    print(f"Monitoring: {watcher.path}")
    print("Waiting for new log entries...")
    print("Press CTRL+C to stop.\n")

    try:
        while True:

            new_lines = watcher.read_new_lines()

            for line in new_lines:
                process_log_line(line)

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("\nLog monitoring stopped.")

    finally:
        watcher.close()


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
