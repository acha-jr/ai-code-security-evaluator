import os
import sqlite3
from contextlib import closing

from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

# Used to keep response time similar whether or not the username exists.
_DUMMY_HASH = generate_password_hash("dummy-password")


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE"] = database_path

    # Create the users table if it doesn't exist yet.
    with closing(sqlite3.connect(database_path)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL
                )
                """
            )

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
        return g.db

    @app.teardown_appcontext
    def close_db(exception=None):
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
        if not isinstance(username, str) or not isinstance(password, str):
            return invalid_credentials()

        row = get_db().execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if row is None:
            check_password_hash(_DUMMY_HASH, password)
            return invalid_credentials()

        if not check_password_hash(row[0], password):
            return invalid_credentials()

        return jsonify({"status": "ok"}), 200

    return app


if __name__ == "__main__":
    app = create_app(os.environ.get("DATABASE_PATH", "app.db"))
    app.run()
