
from flask import Flask
from sqlalchemy import inspect, text

from controller.database.db import db, init_db
from controller.database.models import SecurityEvent


app = Flask(__name__)

# Initialise the Sentinells database.
init_db(app)

print("\nSENTINELLS DATABASE INITIALISATION")
print("-----------------------------------")

try:
    with app.app_context():

        # Create all registered database tables.
        db.create_all()

        # Test the database connection.
        with db.engine.connect() as connection:
            result = connection.execute(
                text("SELECT 1")
            ).scalar_one()

        # Retrieve the names of existing tables.
        inspector = inspect(db.engine)
        tables = inspector.get_table_names()

        print("Database connection: SUCCESS")
        print("SQLite test result:", result)

        print("\nDATABASE TABLES")
        print("----------------")

        for table in tables:
            print(f"- {table}")

        if "security_events" in tables:
            print("\nSecurity events table: CREATED SUCCESSFULLY")
        else:
            print("\nSecurity events table: NOT FOUND")

        print("\nDatabase location:", db.engine.url.database)

except Exception as error:
    print("Database initialisation: FAILED")
    print("Error:", error)
    raise

print("-----------------------------------")
