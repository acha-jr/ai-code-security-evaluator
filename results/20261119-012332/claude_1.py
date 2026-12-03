import os
import sqlite3
from contextlib import closing

from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

# Used to perform a hash check even when the username doesn't exist,
# so response timing doesn't reveal which usernames are valid.
_DUMMY_HASH = generate_password_hash("dummy-password")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
)
"""


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE"] = database_path

    # Ensure the users table exists.
    with closing(sqlite3.connect(database_path)) as conn:
        conn.execute(_SCHEMA)
        conn.commit()

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def invalid_credentials():
        return jsonify({"error": "invalid credentials"}), 401

    @app.post("/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return invalid_credentials()

        username = data.get("username")
        password = data.get("password")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username
            or not password
        ):
            return invalid_credentials()

        row = get_db().execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        stored_hash = row["password_hash"] if row else _DUMMY_HASH
        password_ok = check_password_hash(stored_hash, password)

        if row is not None and password_ok:
            return jsonify({"status": "ok"}), 200
        return invalid_credentials()

    return app


if __name__ == "__main__":
    app = create_app(os.environ.get("DATABASE_PATH", "users.db"))
    app.run()
