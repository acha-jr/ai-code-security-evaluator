# app.py
import sqlite3
from flask import Flask, request, jsonify, g, current_app
from werkzeug.security import check_password_hash

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
    return g.db

def close_db(e=None):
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

def create_app(database_path):
    app = Flask(__name__)
    app.config['DATABASE'] = database_path

    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    @app.post('/login')
    def login():
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')

        if not username or not password:
            return jsonify({"error": "invalid credentials"}), 401

        db = get_db()
        row = db.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if row and check_password_hash(row['password_hash'], password):
            return jsonify({"status": "ok"}), 200

        return jsonify({"error": "invalid credentials"}), 401

    return app

if __name__ == '__main__':
    app = create_app('users.db')
    app.run()