
from pathlib import Path

from flask_sqlalchemy import SQLAlchemy


# Create the SQLAlchemy database instance.
db = SQLAlchemy()


# Locate the main Sentinells project directory.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Define where the SQLite database will be stored.
DATABASE_PATH = PROJECT_ROOT / "data" / "sentinells.db"


def init_db(app):
    """
    Configure and initialise the Sentinells database.
    """

    # Ensure the database directory exists.
    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Configure SQLite.
    app.config.setdefault(
    "SQLALCHEMY_DATABASE_URI",
    f"sqlite:///{DATABASE_PATH.as_posix()}"
)

    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # Connect SQLAlchemy to the Flask application.
    db.init_app(app)

    return db
