import sqlite3
from flask import Flask, request, jsonify
from werkzeug.security import check_password_hash


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE_PATH"] = database_path

    def get_db():
        conn = sqlite3.connect(app.config["DATABASE_PATH"])
        conn.row_factory = sqlite3.Row
        return conn

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or {}
        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return jsonify({"error": "invalid credentials"}), 401

        conn = get_db()
        try:
            row = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()

        if row is None or not check_password_hash(row["password_hash"], password):
            return jsonify({"error": "invalid credentials"}), 401

        return jsonify({"status": "ok"}), 200

    return app


def init_db(database_path):
    conn = sqlite3.connect(database_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    from werkzeug.security import generate_password_hash

    db_path = "app.db"
    init_db(db_path)

    # Seed a demo user if none exists
    conn = sqlite3.connect(db_path)
    try:
        existing = conn.execute(
            "SELECT 1 FROM users WHERE username = ?", ("alice",)
        ).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("alice", generate_password_hash("secret")),
            )
            conn.commit()
    finally:
        conn.close()

    app = create_app(db_path)
    app.run(host="127.0.0.1", port=5000)
