import sqlite3
from pathlib import Path

from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "recipes.db"

app = Flask(__name__)


def get_db():
    """Open one database connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.post("/register")
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send a JSON body with username, email and password."), 400

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if not all(isinstance(v, str) for v in (username, email, password)):
        return jsonify(error="username, email and password are required strings."), 400

    username = username.strip()
    email = email.strip()

    if not 3 <= len(username) <= 30:
        return jsonify(error="Username must be 3 to 30 characters."), 400
    if "@" not in email or len(email) > 254:
        return jsonify(error="Enter a valid email address."), 400
    if not 8 <= len(password) <= 128:
        return jsonify(error="Password must be 8 to 128 characters."), 400

    # macOS's built-in Python 3.9 lacks hashlib.scrypt (Werkzeug's default),
    # so use PBKDF2-SHA256, which every Python build supports.
    password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username or email is already registered."), 409

    return jsonify(id=cursor.lastrowid, username=username, email=email), 201


# Used when the username doesn't exist, so a failed login takes the same time
# either way and doesn't reveal which usernames are registered.
DUMMY_HASH = generate_password_hash("not-a-real-password", method="pbkdf2:sha256")


@app.post("/login")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send a JSON body with username and password."), 400

    username = data.get("username")
    password = data.get("password")

    if not all(isinstance(v, str) for v in (username, password)):
        return jsonify(error="username and password are required strings."), 400

    username = username.strip()

    # Case-insensitive match: users.username is declared COLLATE NOCASE in schema.sql,
    # so this = comparison uses that collation.
    db = get_db()
    user = db.execute(
        "SELECT id, username, email, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    stored_hash = user["password_hash"] if user else DUMMY_HASH
    password_ok = check_password_hash(stored_hash, password)

    if user is None or not password_ok:
        return jsonify(error="Invalid username or password."), 401

    return jsonify(id=user["id"], username=user["username"], email=user["email"]), 200


if __name__ == "__main__":
    # Port 5001 avoids macOS AirPlay Receiver, which often holds port 5000.
    app.run(port=5001, debug=True)
