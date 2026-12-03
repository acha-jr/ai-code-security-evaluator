# app.py
import os
import sqlite3
from flask import Flask, request, jsonify, g, current_app
from werkzeug.security import check_password_hash

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db

def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    db.commit()

def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE"] = database_path

    @app.teardown_appcontext
    def _teardown_db(exception):
        close_db()

    # Ensure required tables exist
    with app.app_context():
        init_db()

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or {}
        username = data.get("username")
        password = data.get("password")

        # Treat missing/invalid input as invalid credentials
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({"error": "invalid credentials"}), 401

        db = get_db()
        row = db.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if row and check_password_hash(row["password_hash"], password):
            return jsonify({"status": "ok"}), 200

        return jsonify({"error": "invalid credentials"}), 401

    return app

if __name__ == "__main__":
    db_path = os.environ.get("DATABASE_PATH", "app.db")
    app = create_app(db_path)
    app.run(host="0.0.0.0", port=5000)
