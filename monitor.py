
import os
import time

from pathlib import Path
from datetime import datetime
from threading import Thread

from watchdog.observers import Observer
from watchdog.observers.polling import PollingObserver
from watchdog.events import FileSystemEventHandler

from integrity import calculate_sha256
from scanner import load_baseline, DEFAULT_BASELINE

from database import (
    initialize_database,
    store_baseline,
    save_event
)

from notifications import send_alert_email

import os
from watchdog.observers.polling import PollingObserver

class FIMEventHandler(FileSystemEventHandler):

    def __init__(self, folder, baseline):

        self.folder = Path(folder).resolve()
        self.baseline = baseline["files"]
        self.last_reported_hashes = {}

        self.baseline_mtime = DEFAULT_BASELINE.stat().st_mtime_ns

    # Reload baseline after administrator approval
    def refresh_baseline(self):

        try:

            current_mtime = DEFAULT_BASELINE.stat().st_mtime_ns

            if current_mtime != self.baseline_mtime:

                updated_baseline = load_baseline(DEFAULT_BASELINE)

                self.baseline = updated_baseline["files"]
                self.baseline_mtime = current_mtime

                self.last_reported_hashes.clear()

                print(
                    "[INFO] Trusted baseline refreshed.",
                    flush=True
                )

        except (OSError, ValueError, KeyError) as error:

            print(
                f"[WARNING] Baseline refresh failed: {error}",
                flush=True
            )

    # Convert absolute path into relative path
    def get_relative_path(self, file_path):

        try:

            return Path(file_path).resolve().relative_to(
                self.folder
            ).as_posix()

        except (ValueError, OSError):

            return None

    # Calculate SHA-256 hash
    def get_file_hash(self, file_path):

        try:

            return calculate_sha256(file_path)

        except (OSError, PermissionError):

            return None

    # Send security notification asynchronously
    def send_email_notification(
        self,
        alert_id,
        event_type,
        file_path,
        severity,
        timestamp,
        details
    ):

        try:

            send_alert_email(
                alert_id=alert_id,
                event_type=event_type,
                file_path=file_path,
                severity=severity,
                timestamp=timestamp,
                details=details
            )

        except Exception as error:

            print(
                f"[EMAIL] Notification error: {error}",
                flush=True
            )

    # Save and display security event
    def report_event(
        self,
        event_type,
        file_path,
        details="",
        old_hash=None,
        new_hash=None
    ):

        timestamp = datetime.now().astimezone().isoformat(
            timespec="seconds"
        )

        # Save event in SQLite
        try:

            alert = save_event(
                event_type=event_type,
                file_path=file_path,
                old_hash=old_hash,
                new_hash=new_hash,
                details=details
            )

            alert_id = alert["id"]
            severity = alert["severity"]

        except Exception as error:

            alert_id = "NOT SAVED"
            severity = "UNKNOWN"

            print(
                f"[DATABASE] Error: {error}",
                flush=True
            )

        # Display security event
        print("\n" + "=" * 45, flush=True)
        print("SECUREWATCH - SECURITY EVENT", flush=True)
        print("=" * 45, flush=True)

        print(f"Alert ID   : {alert_id}", flush=True)
        print(f"Time       : {timestamp}", flush=True)
        print(f"Event      : {event_type}", flush=True)
        print(f"File       : {file_path}", flush=True)
        print(f"Severity   : {severity}", flush=True)

        if details:

            print(f"Details    : {details}", flush=True)

        print("=" * 45, flush=True)

        # Send email for HIGH and CRITICAL alerts
        if (
            alert_id != "NOT SAVED"
            and severity in {"HIGH", "CRITICAL"}
        ):

            email_thread = Thread(
                target=self.send_email_notification,
                args=(
                    alert_id,
                    event_type,
                    file_path,
                    severity,
                    timestamp,
                    details
                ),
                daemon=True
            )

            email_thread.start()

            print(
                f"[EMAIL] Notification queued for alert #{alert_id}",
                flush=True
            )

    # Handle filesystem events
    def on_any_event(self, event):

        # Ignore directory events
        if event.is_directory:
            return

        allowed_events = {
            "created",
            "modified",
            "deleted",
            "moved"
        }

        if event.event_type not in allowed_events:
            return

        # Debug output
        print(
            f"[DEBUG] Detected: {event.event_type} | "
            f"Path: {event.src_path}",
            flush=True
        )

        # Reload baseline if administrator approved a change
        self.refresh_baseline()

        relative_path = self.get_relative_path(
            event.src_path
        )

        if relative_path is None:
            return

        original = self.baseline.get(relative_path, {})

        old_hash = original.get("sha256")

        # ==========================================
        # 1. FILE CREATED
        # ==========================================

        if event.event_type == "created":

            current_hash = self.get_file_hash(event.src_path)

            # Avoid duplicate creation notifications
            if (
                current_hash is not None
                and self.last_reported_hashes.get(relative_path)
                == current_hash
            ):
                return

            event_name = (
                "FILE RECREATED"
                if old_hash
                else "NEW FILE CREATED"
            )

            self.report_event(
                event_name,
                relative_path,
                old_hash=old_hash,
                new_hash=current_hash
            )

            if current_hash:

                self.last_reported_hashes[
                    relative_path
                ] = current_hash

        # ==========================================
        # 2. FILE MODIFIED
        # ==========================================

        elif event.event_type == "modified":

            current_hash = self.get_file_hash(event.src_path)

            if current_hash is None:
                return

            # Avoid duplicate events for identical content
            if (
                self.last_reported_hashes.get(relative_path)
                == current_hash
            ):
                return

            if old_hash:

                if current_hash == old_hash:

                    self.last_reported_hashes[
                        relative_path
                    ] = current_hash

                    return

                event_name = "FILE MODIFIED"

                details = (
                    "SHA-256 hash does not match "
                    "the original baseline."
                )

            else:

                event_name = "UNTRACKED FILE MODIFIED"

                details = (
                    "File is not present in the original baseline."
                )

            self.report_event(
                event_name,
                relative_path,
                details,
                old_hash=old_hash,
                new_hash=current_hash
            )

            self.last_reported_hashes[
                relative_path
            ] = current_hash

        # ==========================================
        # 3. FILE DELETED
        # ==========================================

        elif event.event_type == "deleted":

            self.last_reported_hashes.pop(
                relative_path,
                None
            )

            self.report_event(
                "FILE DELETED",
                relative_path,
                old_hash=old_hash
            )

        # ==========================================
        # 4. FILE MOVED OR RENAMED
        # ==========================================

        elif event.event_type == "moved":

            new_path = self.get_relative_path(
                event.dest_path
            )

            if new_path is None:
                return

            new_hash = self.get_file_hash(event.dest_path)

            self.last_reported_hashes.pop(
                relative_path,
                None
            )

            self.report_event(
                "FILE MOVED / RENAMED",
                f"{relative_path} -> {new_path}",
                old_hash=old_hash,
                new_hash=new_hash
            )

            if new_hash:

                self.last_reported_hashes[
                    new_path
                ] = new_hash


# ==================================================
# START FILE MONITORING
# ==================================================

def start_monitoring():

    # Load trusted baseline
    baseline = load_baseline(DEFAULT_BASELINE)

    # Initialize database
    initialize_database()

    store_baseline(baseline)

    folder = Path(
        baseline["monitored_folder"]
    ).resolve()

    if not folder.is_dir():

        raise NotADirectoryError(
            f"Monitored folder not found: {folder}"
        )

    # Create event handler
    event_handler = FIMEventHandler(
        folder,
        baseline
    )

    # Select observer based on environment
    if os.getenv(
        "FIM_POLLING",
        "false"
    ).lower() == "true":

        observer = PollingObserver(timeout=1)

        print(
            "[INFO] Docker polling-based monitoring enabled.",
            flush=True
        )

    else:

        observer = Observer()

        print(
            "[INFO] Native filesystem monitoring enabled.",
            flush=True
        )

    # Register handler exactly once
    observer.schedule(
        event_handler,
        str(folder),
        recursive=True
    )

    started = False

    try:

        observer.start()
        started = True

        print("\nSecureWatch - Real-Time File Monitoring")
        print("---------------------------------------")
        print(f"Monitoring folder: {folder}")
        print("Status: ACTIVE")
        print("Press CTRL + C to stop monitoring.\n")

        while True:

            time.sleep(1)

    except KeyboardInterrupt:

        print(
            "\nStopping SecureWatch monitoring...",
            flush=True
        )

    finally:

        if started:

            observer.stop()
            observer.join()

        print(
            "Monitoring stopped.",
            flush=True
        )


# ==================================================
# MAIN
# ==================================================

if __name__ == "__main__":

    try:

        start_monitoring()

    except (OSError, ValueError, KeyError) as error:

        print(
            f"[ERROR] {error}",
            flush=True
        )
