
from flask import Flask, render_template

from controller.database.db import db, init_db
from controller.database.models import SecurityEvent


def create_dashboard_app(test_config=None):
    app = Flask(__name__)

    if test_config:
        app.config.update(test_config)

    init_db(app)

    with app.app_context():
        db.create_all()

    @app.route("/")
    def dashboard():

        total_events = SecurityEvent.query.count()

        failed_logins = SecurityEvent.query.filter_by(
            outcome="failure"
        ).count()

        successful_logins = SecurityEvent.query.filter_by(
            outcome="success"
        ).count()

        high_severity = SecurityEvent.query.filter_by(
            severity="high"
        ).count()

        recent_events = (
            SecurityEvent.query
            .order_by(SecurityEvent.id.desc())
            .limit(10)
            .all()
        )

        return render_template(
            "dashboard.html",
            total_events=total_events,
            failed_logins=failed_logins,
            successful_logins=successful_logins,
            high_severity=high_severity,
            recent_events=recent_events
        )

    return app


if __name__ == "__main__":
    app = create_dashboard_app()
    app.run(host="127.0.0.1", port=5001, debug=False)
