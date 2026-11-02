
import sqlite3
from werkzeug.security import generate_password_hash
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone


# Database location
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "fim.db"


# Severity assigned to each event
SEVERITY_LEVELS = {
    "FILE DELETED": "CRITICAL",
    "FILE MODIFIED": "HIGH",
    "FILE RECREATED": "HIGH",
    "NEW FILE CREATED": "MEDIUM",
    "UNTRACKED FILE MODIFIED": "MEDIUM",
    "FILE MOVED / RENAMED": "MEDIUM"
}


@contextmanager
def get_connection():
    """Create and safely manage a database connection."""

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_database():
    """Create database tables if they do not exist."""

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS monitored_files (

                file_path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER,
                modified_time TEXT,
                baseline_created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                old_hash TEXT,
                new_hash TEXT,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'NEW',
                details TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_security_events_timestamp
            ON security_events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_security_events_status
            ON security_events(status)
        """)

        
        # Create users table for authentication
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                username TEXT NOT NULL UNIQUE COLLATE NOCASE,

                password_hash TEXT NOT NULL,

                role TEXT NOT NULL
                    CHECK(role IN ('admin', 'analyst')),

                is_active INTEGER NOT NULL DEFAULT 1,

                created_at TEXT NOT NULL
            )
        """)


    print("Database initialized successfully.")


def store_baseline(baseline):
    """Store the trusted baseline in SQLite."""

    created_at = baseline["created_at"]

    records = []

    for file_path, info in baseline["files"].items():

        records.append((
            file_path,
            info["sha256"],
            info.get("size_bytes"),
            info.get("modified_time"),
            created_at
        ))

    with get_connection() as connection:

        # Replace database baseline with current trusted baseline
        connection.execute("DELETE FROM monitored_files")

        connection.executemany("""
            INSERT INTO monitored_files (
                file_path,
                sha256,
                size_bytes,
                modified_time,
                baseline_created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, records)

    print(f"Stored {len(records)} baseline records.")


def save_event(
    event_type,
    file_path,
    old_hash=None,
    new_hash=None,
    details=""
):
    """Save a detected security event."""

    severity = SEVERITY_LEVELS.get(event_type, "LOW")

    timestamp = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO security_events (
                event_type,
                file_path,
                old_hash,
                new_hash,
                severity,
                details,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_type,
            file_path,
            old_hash,
            new_hash,
            severity,
            details,
            timestamp
        ))

        event_id = cursor.lastrowid

    return {
        "id": event_id,
        "severity": severity
    }


def get_recent_events(limit=100):
    """Retrieve the latest security events."""

    limit = max(1, min(int(limit), 1000))

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def update_event_status(event_id, status):
    """Update the investigation status of an event."""

    allowed_statuses = {
        "NEW",
        "INVESTIGATING",
        "RESOLVED"
    }

    status = status.upper()

    if status not in allowed_statuses:
        raise ValueError("Invalid event status.")

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE security_events
            SET status = ?
            WHERE id = ?
        """, (status, event_id))

        return cursor.rowcount > 0


def get_dashboard_stats():
    """Get basic event statistics for the dashboard."""

    with get_connection() as connection:

        total = connection.execute("""
            SELECT COUNT(*) FROM security_events
        """).fetchone()[0]

        critical = connection.execute("""
            SELECT COUNT(*) FROM security_events
            WHERE severity = 'CRITICAL'
        """).fetchone()[0]

        high = connection.execute("""
            SELECT COUNT(*) FROM security_events
            WHERE severity = 'HIGH'
        """).fetchone()[0]

        new_alerts = connection.execute("""
            SELECT COUNT(*) FROM security_events
            WHERE status = 'NEW'
        """).fetchone()[0]

        monitored = connection.execute("""
            SELECT COUNT(*) FROM monitored_files
        """).fetchone()[0]

    return {
        "total_events": total,
        "critical_alerts": critical,
        "high_alerts": high,
        "new_alerts": new_alerts,
        "monitored_files": monitored
    }

def get_monitored_files():
    """Retrieve all files stored in the trusted baseline."""

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM monitored_files
            ORDER BY file_path
        """).fetchall()

        return [dict(row) for row in rows]

def get_event_by_id(event_id):
    """Retrieve a security event using its ID."""

    with get_connection() as connection:

        row = connection.execute("""
            SELECT *
            FROM security_events
            WHERE id = ?
        """, (event_id,)).fetchone()

        return dict(row) if row else None


def create_user(username, password, role="analyst"):
    """Create a new user with a hashed password."""

    username = username.strip()
    role = role.lower().strip()

    if len(username) < 3 or len(username) > 50:
        raise ValueError("Username must be 3-50 characters.")

    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")

    if role not in ("admin", "analyst"):
        raise ValueError("Invalid user role.")

    password_hash = generate_password_hash(password)

    created_at = datetime.now(timezone.utc).isoformat()

    try:
        with get_connection() as connection:

            cursor = connection.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    role,
                    created_at
                )
                VALUES (?, ?, ?, ?)
            """, (
                username,
                password_hash,
                role,
                created_at
            ))

            return cursor.lastrowid

    except sqlite3.IntegrityError:
        raise ValueError("Username already exists.") from None


def get_user_by_username(username):
    """Find a user by username."""

    with get_connection() as connection:

        row = connection.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username.strip(),)).fetchone()

        return dict(row) if row else None


def get_user_by_id(user_id):
    """Find a user by their ID."""

    with get_connection() as connection:

        row = connection.execute("""
            SELECT *
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        return dict(row) if row else None


def count_admin_users():
    """Count active administrator accounts."""

    with get_connection() as connection:

        count = connection.execute("""
            SELECT COUNT(*)
            FROM users
            WHERE role = 'admin'
        """).fetchone()[0]

        return count
