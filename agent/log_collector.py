
import re
import json
import argparse
from pathlib import Path


# Locate the project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_LOG_FILE = (
    PROJECT_ROOT / "data" / "sample_logs" / "auth.log"
)


# Patterns used to identify SSH authentication events
FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+)"
)

SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(?P<username>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+)"
)

SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>sshd)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)


def parse_log_line(line):
    """
    Convert a raw SSH authentication log into
    a structured security event.
    """

    line = line.strip()

    if not line:
        return None

    syslog_match = SYSLOG_PATTERN.match(line)

    if syslog_match:
        log_data = syslog_match.groupdict()
    else:
        log_data = {
            "timestamp": None,
            "hostname": None,
            "process": None,
            "pid": None,
            "message": line
        }

    message = log_data["message"]

    event = {
        "timestamp": log_data["timestamp"],
        "hostname": log_data["hostname"],
        "process": log_data["process"],
        "process_id": log_data["pid"],
        "source_file": "auth.log",
        "event_type": "unclassified",
        "outcome": "unknown",
        "severity": "info",
        "username": None,
        "source_ip": None,
        "source_port": None,
        "message": message,
        "raw_log": line
    }

    # Check for failed authentication
    failed_match = FAILED_LOGIN_PATTERN.search(message)

    if failed_match:
        event.update({
            "event_type": "ssh_authentication",
            "outcome": "failure",
            "severity": "medium",
            "username": failed_match.group("username"),
            "source_ip": failed_match.group("ip"),
            "source_port": int(failed_match.group("port"))
        })

        return event

    # Check for successful authentication
    success_match = SUCCESSFUL_LOGIN_PATTERN.search(message)

    if success_match:
        event.update({
            "event_type": "ssh_authentication",
            "outcome": "success",
            "severity": "info",
            "username": success_match.group("username"),
            "source_ip": success_match.group("ip"),
            "source_port": int(success_match.group("port"))
        })

        return event

    return event


def collect_logs(file_path):
    """
    Read a log file and return structured events.
    """

    log_path = Path(file_path)

    if not log_path.exists():
        raise FileNotFoundError(
            f"Log file not found: {log_path}"
        )

    events = []

    with log_path.open("r", encoding="utf-8") as log_file:

        for line in log_file:

            event = parse_log_line(line)

            if event is not None:
                events.append(event)

    return events


def main():

    parser = argparse.ArgumentParser(
        description="Sentinells Python Log Collection Agent"
    )

    parser.add_argument(
        "--file",
        default=str(DEFAULT_LOG_FILE),
        help="Path to the authentication log file"
    )

    args = parser.parse_args()

    print("\nSENTINELLS LOG COLLECTION AGENT")
    print("--------------------------------")

    try:
        events = collect_logs(args.file)

        print(f"Log file: {args.file}")
        print(f"Events collected: {len(events)}")

        print("\nCOLLECTED SECURITY EVENTS")
        print("--------------------------------")

        for event in events:
            print(json.dumps(event, indent=4))

        print("\nLog collection completed successfully.")

    except (FileNotFoundError, PermissionError) as error:
        print(f"Collection error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
