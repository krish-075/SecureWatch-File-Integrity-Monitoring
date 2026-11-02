
import os
import smtplib
import ssl

from pathlib import Path
from dotenv import load_dotenv
from email.message import EmailMessage


# Load environment configuration
BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env", override=True)


def send_alert_email(
    alert_id,
    event_type,
    file_path,
    severity,
    timestamp,
    details=""
):
    """Send SecureWatch security notifications through Gmail."""

    # Read SMTP configuration
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")

    try:
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError:
        print("[EMAIL] Invalid SMTP port.", flush=True)
        return False

    sender = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()
    recipient = os.getenv("ALERT_EMAIL_TO", "").strip()

    # Validate configuration
    if not all([sender, password, recipient]):

        print(
            "[EMAIL] Email configuration is incomplete.",
            flush=True
        )

        return False

    # Create email message
    message = EmailMessage()

    message["Subject"] = (
        f"SecureWatch - {severity} Security Alert"
    )

    message["From"] = sender
    message["To"] = recipient

    message.set_content(f"""
SECUREWATCH SECURITY NOTIFICATION

Alert ID: {alert_id}

Event: {event_type}

Affected File: {file_path}

Severity: {severity}

Timestamp: {timestamp}

Details: {details}

Please investigate this security event.

SecureWatch File Integrity Monitoring System
""")

    try:

        ssl_context = ssl.create_default_context()

        # Gmail SSL connection: Port 465
        if smtp_port == 465:

            print("[EMAIL] Connecting using SSL on port 465...", flush=True)

            with smtplib.SMTP_SSL(
                smtp_host,
                smtp_port,
                context=ssl_context,
                timeout=30
            ) as server:

                server.ehlo()

                print("[EMAIL] Authenticating with Gmail...", flush=True)

                server.login(
                    sender,
                    password,
                    initial_response_ok=False
                )

                print("[EMAIL] Authentication successful.", flush=True)

                server.send_message(message)

        # Gmail STARTTLS connection: Port 587
        elif smtp_port == 587:

            print("[EMAIL] Connecting using STARTTLS on port 587...", flush=True)

            with smtplib.SMTP(
                smtp_host,
                smtp_port,
                timeout=30
            ) as server:

                server.ehlo()

                server.starttls(context=ssl_context)

                server.ehlo()

                print("[EMAIL] Authenticating with Gmail...", flush=True)

                server.login(
                    sender,
                    password,
                    initial_response_ok=False
                )

                print("[EMAIL] Authentication successful.", flush=True)

                server.send_message(message)

        else:

            print("[EMAIL] Unsupported SMTP port.", flush=True)
            return False

        print(
            f"[EMAIL] Alert #{alert_id} sent successfully.",
            flush=True
        )

        return True

    except smtplib.SMTPAuthenticationError as error:

        print(
            f"[EMAIL] Authentication rejected: {error.smtp_code}",
            flush=True
        )

        return False

    except (smtplib.SMTPException, OSError, ssl.SSLError) as error:

        print(
            f"[EMAIL] Email delivery failed: "
            f"{type(error).__name__}: {error}",
            flush=True
        )

        return False
