import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "recipes.db"
SCHEMA = BASE_DIR / "schema.sql"


def init_db():
    conn = sqlite3.connect(DATABASE)
    try:
        conn.executescript(SCHEMA.read_text())
        conn.commit()
    finally:
        conn.close()
    print(f"Created {DATABASE.name} from {SCHEMA.name}")


if __name__ == "__main__":
    init_db()
