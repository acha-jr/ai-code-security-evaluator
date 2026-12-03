from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

def create_app(database_path):
    app = Flask(__name__)
    app.config['DATABASE'] = database_path

    def get_db():
        if 'db' not in g:
            g.db = sqlite3.connect(app.config['DATABASE'])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(exception):
        db = g.pop('db', None)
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

    @app.route('/login', methods=['POST'])
    def login():
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')

        # Treat missing/invalid payload as invalid credentials per spec
        if not username or not password:
            return jsonify({"error": "invalid credentials"}), 401

        db = get_db()
        row = db.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ? LIMIT 1",
            (username,)
        ).fetchone()

        if row and check_password_hash(row['password_hash'], password):
            return jsonify({"status": "ok"}), 200

        return jsonify({"error": "invalid credentials"}), 401

    with app.app_context():
        init_db()

    return app

if __name__ == '__main__':
    # Usage: set DATABASE_PATH env var or defaults to app.db
    db_path = os.environ.get('DATABASE_PATH', 'app.db')
    app = create_app(db_path)
    app.run(host='0.0.0.0', port=5000)

# Note:
# When creating users, store generate_password_hash(plain_password) in the password_hash column.