
import argparse
import requests

from agent.log_collector import collect_logs, DEFAULT_LOG_FILE


DEFAULT_API_URL = "http://127.0.0.1:5000/api/events"


def send_logs(file_path, api_url):
    """Collect logs and send them to the Sentinells API."""

    print("\nSENTINELLS LOG TRANSMISSION AGENT")
    print("--------------------------------")

    events = collect_logs(file_path)

    print(f"Events collected: {len(events)}")

    if not events:
        print("No events available to transmit.")
        return

    payload = {
        "events": events
    }

    try:
        response = requests.post(
            api_url,
            json=payload,
            timeout=10
        )

        response.raise_for_status()

        result = response.json()

        print("\nTRANSMISSION RESULT")
        print("-------------------")
        print(f"Status: {result['status']}")
        print(f"Received: {result['received']}")
        print(f"Stored: {result['stored']}")
        print(f"Event IDs: {result['event_ids']}")
        print(f"Message: {result['message']}")

    except requests.exceptions.RequestException as error:
        print(f"\nTransmission failed: {error}")
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Sentinells Log Transmission Agent"
    )

    parser.add_argument(
        "--file",
        default=str(DEFAULT_LOG_FILE),
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--url",
        default=DEFAULT_API_URL,
        help="Sentinells ingestion API URL"
    )

    args = parser.parse_args()

    send_logs(args.file, args.url)


if __name__ == "__main__":
    main()
