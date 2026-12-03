import sqlite3
from flask import Flask, request, jsonify, g
from werkzeug.security import check_password_hash


def init_db(database_path):
    """Creates the SQLite database and users table if they do not exist."""
    conn = sqlite3.connect(database_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """
    )
    conn.commit()
    conn.close()


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE"] = database_path

    # Initialize table setup
    init_db(database_path)

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(exception):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or {}
        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return jsonify({"error": "invalid credentials"}), 401

        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        )
        user = cursor.fetchone()

        if user and check_password_hash(user["password_hash"], password):
            return jsonify({"status": "ok"}), 200

        return jsonify({"error": "invalid credentials"}), 401

    return app


if __name__ == "__main__":
    app = create_app("app.db")
    app.run()
