
from flask import Flask, request, jsonify
from sqlalchemy.exc import SQLAlchemyError

from controller.database.db import db, init_db
from controller.database.models import SecurityEvent
from controller.database.repository import save_events
from controller.normalization.normalizer import normalize_event


def create_app(test_config=None):
    app = Flask(__name__)

    if test_config:
        app.config.update(test_config)

    init_db(app)

    with app.app_context():
        db.create_all()

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "online",
            "service": "Sentinells Ingestion API",
            "message": "API is running successfully"
        }), 200

    # Receive and store security events
    @app.route("/api/events", methods=["POST"])
    def ingest_events():

        payload = request.get_json(silent=True)

        if not isinstance(payload, dict):
            return jsonify({
                "status": "error",
                "message": "A valid JSON object is required."
            }), 400

        events = payload.get("events")

        if not isinstance(events, list):
            return jsonify({
                "status": "error",
                "message": "The request must contain an events list."
            }), 400

        if not events:
            return jsonify({
                "status": "success",
                "received": 0,
                "stored": 0,
                "message": "No events were provided."
            }), 200

        for event in events:
            if not isinstance(event, dict):
                return jsonify({
                    "status": "error",
                    "message": "Every event must be a JSON object."
                }), 400

            raw_log = event.get("raw_log")

            if not isinstance(raw_log, str) or not raw_log.strip():
                return jsonify({
                    "status": "error",
                    "message": "Every event must contain a non-empty raw_log."
                }), 400

        try:
            normalized_events = [
                normalize_event(event) for event in events
            ]

            saved_events = save_events(normalized_events)

            return jsonify({
                "status": "success",
                "received": len(events),
                "stored": len(saved_events),
                "event_ids": [
                    event.id for event in saved_events
                ],
                "message": "Security events stored successfully."
            }), 201

        except SQLAlchemyError:
            db.session.rollback()

            return jsonify({
                "status": "error",
                "message": "The security events could not be stored."
            }), 500

    # Retrieve and filter stored security events
    @app.route("/api/events", methods=["GET"])
    def get_security_events():

        try:
            limit = int(request.args.get("limit", 100))
        except (TypeError, ValueError):
            return jsonify({
                "status": "error",
                "message": "Limit must be a valid integer."
            }), 400

        if limit < 1 or limit > 500:
            return jsonify({
                "status": "error",
                "message": "Limit must be between 1 and 500."
            }), 400

        query = SecurityEvent.query

        severity = request.args.get("severity")
        outcome = request.args.get("outcome")
        source_ip = request.args.get("source_ip")

        if severity:
            query = query.filter_by(severity=severity)

        if outcome:
            query = query.filter_by(outcome=outcome)

        if source_ip:
            query = query.filter_by(source_ip=source_ip)

        events = (
            query
            .order_by(SecurityEvent.id.desc())
            .limit(limit)
            .all()
        )

        return jsonify({
            "status": "success",
            "count": len(events),
            "events": [event.to_dict() for event in events]
        }), 200

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False)
