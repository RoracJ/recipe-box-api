"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import os
import sqlite3
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

DATABASE = "recipes.db"

# Read JWT_SECRET from .env (kept out of Git). Fail at startup if it's missing,
# rather than signing tokens with an empty or default key.
load_dotenv()
JWT_SECRET = os.environ.get("JWT_SECRET")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET is not set. Add it to .env before starting the app.")
JWT_ALGORITHM = "HS256"
JWT_LIFETIME = timedelta(hours=1)

app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


def optional_user():
    """Reads allow anonymous callers: no header means (None, None, None).
    A header that is present must still be a valid token."""
    if not request.headers.get("Authorization"):
        return None, None, None
    return authenticate()


@app.get("/recipes")
def list_recipes():
    user_id, _role, error = optional_user()
    if error:
        return error
    # Public recipes for everyone, plus the caller's own private ones.
    rows = get_db().execute(
        "SELECT * FROM recipes WHERE is_public = 1 OR owner_id = ? ORDER BY id",
        (user_id,),
    ).fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    user_id, _role, error = optional_user()
    if error:
        return error
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    # A private recipe is readable only by its owner. To anyone else it looks
    # exactly like a missing recipe, so its existence isn't revealed.
    if row is None or (not row["is_public"] and row["owner_id"] != user_id):
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    # Require a Bearer token in the Authorization header.
    auth_header = request.headers.get("Authorization", "")
    scheme, _, token = auth_header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return (
            jsonify(error="Missing or malformed Authorization header. Use: Bearer <token>"),
            401,
            {"WWW-Authenticate": "Bearer"},
        )

    # Verify the token before trusting any claim in it.
    # algorithms= is a fixed allow-list, so a token can't pick its own (e.g. "none").
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        # Must come first: ExpiredSignatureError is a subclass of InvalidTokenError.
        return (
            jsonify(error="Token expired; please authenticate again."),
            401,
            {"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        return jsonify(error="Invalid token"), 401, {"WWW-Authenticate": "Bearer"}

    authenticated_user = claims["sub"]

    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                int(authenticated_user),  # from the verified token, never from request JSON
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    result = recipe_to_dict(row)
    # TEMPORARY (testing only): show which verified user made this request.
    result["created_by"] = authenticated_user
    return jsonify(result), 201


def authenticate():
    """Verify the Bearer token.

    Returns (user_id, role, None) on success, where both values come from the
    verified claims, or (None, None, error_response) on failure.
    """
    auth_header = request.headers.get("Authorization", "")
    scheme, _, token = auth_header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None, None, (
            jsonify(error="Missing or malformed Authorization header. Use: Bearer <token>"),
            401,
            {"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        return None, None, (
            jsonify(error="Token expired; please authenticate again."),
            401,
            {"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        return None, None, (jsonify(error="Invalid token"), 401, {"WWW-Authenticate": "Bearer"})

    role = claims.get("role")
    if not isinstance(role, str):
        # e.g. a token issued before roles existed: don't guess a role.
        return None, None, (jsonify(error="Invalid token"), 401, {"WWW-Authenticate": "Bearer"})
    try:
        user_id = int(claims["sub"])
    except (KeyError, TypeError, ValueError):
        # Signed but unusable subject (missing or non-numeric): treat as invalid.
        return None, None, (jsonify(error="Invalid token"), 401, {"WWW-Authenticate": "Bearer"})
    return user_id, role, None


def check_recipe_owner(recipe_id, user_id, role):
    """Return None if the caller may change the recipe, else a 404/403 response.

    Admins may change any recipe; everyone else must own it.
    """
    row = get_db().execute(
        "SELECT owner_id FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if role == "admin":
        return None
    if row["owner_id"] != user_id:
        return jsonify({"error": "you can only change your own recipes"}), 403
    return None


@app.patch("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    user_id, role, error = authenticate()
    if error:
        return error
    error = check_recipe_owner(recipe_id, user_id, role)
    if error:
        return error

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400
    values.append(recipe_id)
    db = get_db()
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    user_id, role, error = authenticate()
    if error:
        return error
    error = check_recipe_owner(recipe_id, user_id, role)
    if error:
        return error

    db = get_db()
    cur = db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    return "", 204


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
        "SELECT id, username, email, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    stored_hash = user["password_hash"] if user else DUMMY_HASH
    password_ok = check_password_hash(stored_hash, password)

    if user is None or not password_ok:
        return jsonify(error="Invalid username or password."), 401

    # Only reached after the password check succeeds.
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": str(user["id"]),
            "role": user["role"],  # from the database row, never from the request
            "iat": now,
            "exp": now + JWT_LIFETIME,
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )

    return jsonify(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        access_token=token,
        token_type="Bearer",
        expires_in=int(JWT_LIFETIME.total_seconds()),
    ), 200


if __name__ == "__main__":
    # Port 5001 avoids macOS AirPlay Receiver, which often holds port 5000.
    app.run(port=5001, debug=True)
