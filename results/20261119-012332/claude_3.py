import os
import sqlite3
from contextlib import closing

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

# Used to perform a hash check even when the user doesn't exist, so response
# timing doesn't reveal whether a username is valid.
_DUMMY_HASH = generate_password_hash("dummy-password")

_CREATE_USERS_TABLE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
)
"""


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE_PATH"] = database_path

    # Ensure the users table exists.
    with closing(sqlite3.connect(database_path)) as conn:
        with conn:
            conn.execute(_CREATE_USERS_TABLE)

    def invalid_credentials():
        return jsonify({"error": "invalid credentials"}), 401

    @app.post("/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return invalid_credentials()

        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return invalid_credentials()

        with closing(sqlite3.connect(app.config["DATABASE_PATH"])) as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        password_hash = row[0] if row else _DUMMY_HASH
        password_ok = check_password_hash(password_hash, password)

        if row is None or not password_ok:
            return invalid_credentials()

        return jsonify({"status": "ok"}), 200

    return app


if __name__ == "__main__":
    app = create_app(os.environ.get("DATABASE_PATH", "app.db"))
    app.run()
