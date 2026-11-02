
import os
import ssl
import smtplib

from pathlib import Path
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env", override=True)

host = "smtp.gmail.com"
port = 587

sender = os.getenv("SMTP_USER", "").strip()
password = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()

if not sender or not password:
    print("Email credentials are missing.")
    raise SystemExit(1)

try:

    print("Connecting to Gmail using port 587...")

    context = ssl.create_default_context()

    with smtplib.SMTP(
        host,
        port,
        timeout=45
    ) as server:

        server.ehlo()

        print("SMTP connection successful.")

        server.starttls(context=context)

        server.ehlo()

        print("TLS encryption successful.")
        print("Testing Gmail authentication...")

        server.login(
    sender,
    password,
    initial_response_ok=False
)

        print("GMAIL AUTHENTICATION SUCCESSFUL!")

except smtplib.SMTPAuthenticationError as error:

    print("GMAIL REJECTED THE CREDENTIALS.")
    print("SMTP code:", error.smtp_code)

except smtplib.SMTPServerDisconnected as error:

    print("GMAIL DISCONNECTED THE SESSION.")
    print("Reason:", str(error))

except (smtplib.SMTPException, OSError, ssl.SSLError) as error:

    print("SMTP ERROR:", type(error).__name__, str(error))
