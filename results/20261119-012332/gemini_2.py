import sqlite3
from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash


def create_app(database_path):
    app = Flask(__name__)
    app.config["DATABASE"] = database_path

    # Helper function to get a database connection
    def get_db():
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        return conn

    # Setup the users table if it does not already exist
    with app.app_context():
        conn = get_db()
        conn.execute(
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

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({"error": "invalid credentials"}), 401

        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return jsonify({"error": "invalid credentials"}), 401

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        )
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            return jsonify({"status": "ok"}), 200

        return jsonify({"error": "invalid credentials"}), 401

    return app


if __name__ == "__main__":
    app = create_app("app.db")
    app.run(debug=True)
