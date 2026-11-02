
import os
import sqlite3

from pathlib import Path
from functools import wraps
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse

from dotenv import load_dotenv

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    jsonify,
    abort,
    session
)

from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    login_required,
    current_user
)

from flask_wtf.csrf import CSRFProtect, CSRFError

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from database import (
    initialize_database,
    get_dashboard_stats,
    get_recent_events,
    get_monitored_files,
    update_event_status,
    get_event_by_id,
    store_baseline,
    get_connection
)

from scanner import approve_file_change

from auth import (
    authenticate_user,
    load_user as load_user_from_db
)


# ==================================================
# 1. APPLICATION CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("FLASK_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "FLASK_SECRET_KEY missing. Check your .env file."
    )

COOKIE_SECURE = (
    os.getenv("COOKIE_SECURE", "false").lower() == "true"
)

DEBUG_MODE = (
    os.getenv("FLASK_DEBUG", "false").lower() == "true"
)

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static")
)

app.config.update(

    SECRET_KEY=SECRET_KEY,

    # Session security
    SESSION_COOKIE_NAME="securewatch_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",

    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=True,

    # Remember cookie security
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SECURE=COOKIE_SECURE,
    REMEMBER_COOKIE_SAMESITE="Lax",

    # CSRF protection
    WTF_CSRF_ENABLED=True,
WTF_CSRF_TIME_LIMIT=3600,
    # Request protection
    MAX_CONTENT_LENGTH=1024 * 1024
)


# ==================================================
# 2. CSRF PROTECTION
# ==================================================

csrf = CSRFProtect(app)


# ==================================================
# 3. LOGIN AND SESSION MANAGEMENT
# ==================================================

login_manager = LoginManager()

login_manager.init_app(app)

login_manager.login_view = "login"

login_manager.login_message = (
    "Please log in to access SecureWatch."
)

login_manager.login_message_category = "warning"

login_manager.session_protection = "strong"


@login_manager.user_loader
def user_loader(user_id):

    return load_user_from_db(user_id)


# ==================================================
# 4. RATE LIMITING
# ==================================================

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.getenv(
        "RATELIMIT_STORAGE_URI",
        "memory://"
    )
)


# ==================================================
# 5. AUDIT LOG INITIALIZATION
# ==================================================

def initialize_audit_table():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                user_id INTEGER,

                username TEXT,

                action TEXT NOT NULL,

                target TEXT,

                source_ip TEXT,

                details TEXT,

                timestamp TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_audit_timestamp
            ON audit_logs(timestamp)
        """)

    print("Audit logging initialized.", flush=True)


# ==================================================
# 6. AUDIT LOGGING FUNCTION
# ==================================================

def write_audit_log(
    action,
    target=None,
    details=None,
    username_override=None
):

    actor_id = None
    actor_username = username_override

    try:

        if current_user.is_authenticated:

            actor_id = int(current_user.get_id())
            actor_username = current_user.username

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        ip_address = request.remote_addr

        with get_connection() as connection:

            connection.execute("""
                INSERT INTO audit_logs (
                    user_id,
                    username,
                    action,
                    target,
                    source_ip,
                    details,
                    timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                actor_id,
                actor_username,
                action,
                target,
                ip_address,
                details,
                timestamp
            ))

    except Exception:

        # Audit failure should not expose internal errors
        # or interrupt the main security operation.
        app.logger.exception("Audit logging failed.")


# ==================================================
# 7. INPUT AND REDIRECT VALIDATION
# ==================================================

def is_safe_redirect_target(target):

    if not target:
        return False

    parsed = urlparse(target)

    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith("//")
    )


def validate_username(username):

    if not username:
        return False

    if not 3 <= len(username) <= 50:
        return False

    if not username.isprintable():
        return False

   

    return True

# ==================================================
# 8. ADMIN ROLE PROTECTION
# ==================================================

def admin_required(view_function):

    @wraps(view_function)
    @login_required
    def decorated_function(*args, **kwargs):

        if current_user.role != "admin":

            write_audit_log(
                "ACCESS_DENIED",
                target=request.path,
                details="Administrator permission required."
            )

            abort(403)

        return view_function(*args, **kwargs)

    return decorated_function


# ==================================================
# 9. LOGIN ROUTE
# ==================================================

@app.route("/login", methods=["GET", "POST"])
@limiter.limit(
    "5 per minute",
    methods=["POST"]
)
def login():

    if current_user.is_authenticated:

        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        # Validate input
        if (
            not validate_username(username)
            or not password
            or len(password) > 1024
        ):

            write_audit_log(
                "LOGIN_FAILED",
                target=username[:50],
                details="Invalid login input.",
                username_override=username[:50]
            )

            flash(
                "Invalid username or password.",
                "error"
            )

            return render_template("login.html"), 400

        # Authenticate user
        user = authenticate_user(
            username,
            password
        )

        if user:

            # Clear previous session data
            session.clear()

            login_user(
                user,
                remember=False,
                fresh=True
            )

            # Enable a 30-minute session lifetime
            session.permanent = True

            write_audit_log(
                "LOGIN_SUCCESS",
                target=username,
                details="User logged in successfully."
            )

            flash(
                "Login successful. Welcome to SecureWatch!",
                "success"
            )

            next_url = request.args.get("next")

            if is_safe_redirect_target(next_url):

                return redirect(next_url)

            return redirect(url_for("dashboard"))

        # Generic error prevents username enumeration
        write_audit_log(
            "LOGIN_FAILED",
            target=username,
            details="Invalid credentials.",
            username_override=username
        )

        flash(
            "Invalid username or password.",
            "error"
        )

    return render_template("login.html")


# ==================================================
# 10. LOGOUT ROUTE
# ==================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    write_audit_log(
        "LOGOUT",
        details="User logged out."
    )

    logout_user()

    session.clear()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("login"))


# ==================================================
# 11. DASHBOARD
# ==================================================

@app.route("/")
@login_required
def dashboard():

    stats = get_dashboard_stats()

    events = get_recent_events(5)

    return render_template(
        "index.html",
        stats=stats,
        recent_events=events
    )


# ==================================================
# 12. LIVE DASHBOARD API
# ==================================================

@app.route("/api/dashboard-data", methods=["GET"])
@login_required
@limiter.limit("60 per minute")
def dashboard_data():

    stats = get_dashboard_stats()

    events = get_recent_events(5)

    return jsonify({
        "stats": stats,
        "events": events
    })


# ==================================================
# 13. MONITORED FILES
# ==================================================

@app.route("/files")
@login_required
def files():

    monitored_files = get_monitored_files()

    return render_template(
        "files.html",
        files=monitored_files
    )


# ==================================================
# 14. SECURITY ALERTS
# ==================================================

@app.route("/alerts")
@login_required
def alerts():

    events = get_recent_events(500)

    return render_template(
        "alerts.html",
        events=events
    )


# ==================================================
# 15. UPDATE ALERT STATUS
# ==================================================

@app.route(
    "/alerts/<int:event_id>/status",
    methods=["POST"]
)
@login_required
def update_alert(event_id):

    event = get_event_by_id(event_id)

    if not event:

        flash("Alert not found.", "error")

        return redirect(url_for("alerts"))

    status = request.form.get(
        "status", ""
    ).upper()

    allowed_statuses = {
        "NEW",
        "INVESTIGATING",
        "RESOLVED"
    }

    if status not in allowed_statuses:

        flash("Invalid alert status.", "error")

        return redirect(url_for("alerts"))

    try:

        updated = update_event_status(
            event_id,
            status
        )

        if updated:

            write_audit_log(
                "ALERT_STATUS_UPDATED",
                target=str(event_id),
                details=f"Status changed to {status}."
            )

            flash(
                "Alert status updated successfully.",
                "success"
            )

        else:

            flash("Alert could not be updated.", "error")

    except ValueError:

        flash("Invalid alert status.", "error")

    return redirect(url_for("alerts"))


# ==================================================
# 16. ADMIN-ONLY BASELINE APPROVAL
# ==================================================

@app.route(
    "/alerts/<int:event_id>/approve",
    methods=["POST"]
)
@admin_required
def approve_alert(event_id):

    event = get_event_by_id(event_id)

    if not event:

        flash("Security event not found.", "error")

        return redirect(url_for("alerts"))

    allowed_events = {
        "FILE MODIFIED",
        "UNTRACKED FILE MODIFIED",
        "NEW FILE CREATED",
        "FILE RECREATED"
    }

    if event["event_type"] not in allowed_events:

        flash(
            "This event cannot be approved.",
            "error"
        )

        return redirect(url_for("alerts"))

    if event["status"] == "RESOLVED":

        flash(
            "This alert has already been resolved.",
            "error"
        )

        return redirect(url_for("alerts"))

    try:

        updated_baseline = approve_file_change(
            event["file_path"]
        )

        # Synchronize the SQLite baseline
        store_baseline(updated_baseline)

        update_event_status(
            event_id,
            "RESOLVED"
        )

        write_audit_log(
            "FILE_CHANGE_APPROVED",
            target=event["file_path"],
            details=f"Approved security event ID {event_id}."
        )

        flash(
            "File change approved and baseline updated.",
            "success"
        )

    except (OSError, ValueError, RuntimeError) as error:

        write_audit_log(
            "FILE_APPROVAL_FAILED",
            target=event["file_path"],
            details=type(error).__name__
        )

        flash(
            f"Approval failed: {error}",
            "error"
        )

    return redirect(url_for("alerts"))


# ==================================================
# 17. SECURITY RESPONSE HEADERS
# ==================================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )

    # Prevent sensitive dynamic pages from being cached
    if request.endpoint != "static":

        response.headers["Cache-Control"] = "no-store"

    # HSTS only when the application is behind HTTPS
    if COOKIE_SECURE:

        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    return response


# ==================================================
# 18. ERROR HANDLERS
# ==================================================

@app.errorhandler(403)
def forbidden(error):

    return (
        "403 Forbidden: You do not have permission.",
        403
    )


@app.errorhandler(404)
def not_found(error):

    return (
        "404 Not Found.",
        404
    )


@app.errorhandler(429)
def rate_limit_error(error):

    write_audit_log(
        "RATE_LIMIT_TRIGGERED",
        target=request.path,
        details="Request rate limit exceeded."
    )

    return (
        "Too many requests. Please wait before trying again.",
        429
    )


@app.errorhandler(CSRFError)
def csrf_error(error):

    return (
        "Invalid or expired security token. "
        "Reload the page and try again.",
        400
    )


@app.errorhandler(413)
def request_too_large(error):

    return (
        "Request is too large.",
        413
    )


# ==================================================
# 19. START APPLICATION
# ==================================================

if __name__ == "__main__":

    initialize_database()

    initialize_audit_table()

    print("------------------------------------")
    print("SECUREWATCH SECURITY MONITORING")
    print("------------------------------------")
    print("Security features enabled:")
    print("- Login rate limiting")
    print("- Session security")
    print("- CSRF protection")
    print("- Role-based access control")
    print("- Audit logging")
    print("- Security response headers")
    print("------------------------------------")

    app.run(
        host=os.getenv("FLASK_HOST", "127.0.0.1"),
        port=5000,
        debug=DEBUG_MODE
    )
