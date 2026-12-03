
from datetime import datetime, timezone

from controller.database.db import db


class SecurityEvent(db.Model):
    """
    Database model for storing Sentinells security events.
    """

    __tablename__ = "security_events"

    # Primary key
    id = db.Column(db.Integer, primary_key=True)

    # Event identification
    schema_version = db.Column(
        db.String(20),
        nullable=False,
        default="1.0"
    )

    event_category = db.Column(
        db.String(50),
        nullable=False,
        index=True
    )

    event_action = db.Column(
        db.String(50),
        nullable=False
    )

    # Security classification
    outcome = db.Column(
        db.String(30),
        nullable=False,
        index=True
    )

    severity = db.Column(
        db.String(20),
        nullable=False,
        index=True
    )

    # Event information
    timestamp = db.Column(db.String(50))

    hostname = db.Column(db.String(255))

    process = db.Column(db.String(100))

    process_id = db.Column(db.String(50))

    username = db.Column(db.String(100))

    source_ip = db.Column(
        db.String(45),
        index=True
    )

    source_port = db.Column(db.Integer)

    source_file = db.Column(db.String(255))

    message = db.Column(db.Text)

    raw_log = db.Column(db.Text, nullable=False)

    # Database insertion timestamp
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self):
        """Convert a database record into a dictionary."""

        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "event_category": self.event_category,
            "event_action": self.event_action,
            "outcome": self.outcome,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "process": self.process,
            "process_id": self.process_id,
            "username": self.username,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "source_file": self.source_file,
            "message": self.message,
            "raw_log": self.raw_log,
            "created_at": (
                self.created_at.isoformat()
                if self.created_at else None
            )
        }
