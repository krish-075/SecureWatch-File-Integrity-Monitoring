
import smtplib
import ssl


HOST = "smtp.gmail.com"
TIMEOUT = 20


def test_ssl_465():

    print("\n========== TESTING PORT 465 ==========")

    server = smtplib.SMTP_SSL(
        timeout=TIMEOUT,
        context=ssl.create_default_context()
    )

    server.set_debuglevel(1)

    try:

        code, message = server.connect(HOST, 465)

        print("SMTP greeting:", code, message)

        code, message = server.ehlo()

        print("EHLO result:", code, message)

        print("PORT 465: SUCCESS")

    except Exception as error:

        print(
            "PORT 465 FAILED:",
            type(error).__name__,
            str(error)
        )

    finally:
        server.close()


def test_starttls_587():

    print("\n========== TESTING PORT 587 ==========")

    server = smtplib.SMTP(timeout=TIMEOUT)

    server.set_debuglevel(1)

    try:

        code, message = server.connect(HOST, 587)

        print("SMTP greeting:", code, message)

        code, message = server.ehlo()

        print("EHLO result:", code, message)

        code, message = server.starttls(
            context=ssl.create_default_context()
        )

        print("STARTTLS result:", code, message)

        code, message = server.ehlo()

        print("Secure EHLO result:", code, message)

        print("PORT 587: SUCCESS")

    except Exception as error:

        print(
            "PORT 587 FAILED:",
            type(error).__name__,
            str(error)
        )

    finally:
        server.close()


if __name__ == "__main__":

    test_ssl_465()

    test_starttls_587()
