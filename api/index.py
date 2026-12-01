
import os
import re
import ssl
import json
import time
import secrets
import smtplib
import logging

from pathlib import Path
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from flask import (
    Flask,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    render_template,
    render_template_string,
    Response,
    stream_with_context,
)

from werkzeug.exceptions import HTTPException


# =========================================================
# APPLICATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)

handler = app

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure_mail_console")


# =========================================================
# SECURITY CONFIGURATION
# =========================================================

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append(
        "SESSION_SECRET must contain at least 32 characters."
    )

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append(
        "LOGIN_PASSWORD is missing."
    )

app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else "invalid-secret-configure-session-secret"
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=1024 * 1024,
)


# =========================================================
# SMTP CONFIGURATION
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25

# Conservative sequential sending.
MAX_PARALLEL_SENDS = 1

try:
    SEND_DELAY_SECONDS = float(
        os.getenv("SEND_DELAY_SECONDS", "3.0")
    )
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 3.0

SEND_DELAY_SECONDS = max(
    1.0,
    min(SEND_DELAY_SECONDS, 30.0)
)


# =========================================================
# RECIPIENT PROTECTION
# =========================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)

SUPPRESSED_EMAILS = {
    address.strip().lower()
    for address in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if address.strip()
}


# =========================================================
# HELPERS
# =========================================================

def configuration_error():
    if CONFIG_ERRORS:
        return "; ".join(CONFIG_ERRORS)
    return None


def is_authenticated():
    return session.get("authenticated") is True


def get_csrf_token():
    token = session.get("csrf_token")

    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token

    return token


def verify_csrf(token):
    expected = session.get("csrf_token", "")

    if not token or not expected:
        return False

    return secrets.compare_digest(
        str(token),
        str(expected)
    )


def clean_header(value, maximum=200):
    value = str(value or "")
    value = value.replace("\r", " ")
    value = value.replace("\n", " ")

    return value.strip()[:maximum]


def valid_email(address):
    if not isinstance(address, str):
        return False

    address = address.strip()

    return (
        len(address) <= 254
        and bool(EMAIL_RE.fullmatch(address))
    )


def parse_recipients(raw):
    results = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if not address or address in seen:
            continue

        seen.add(address)
        results.append(address)

    return results


def json_error(message, status=400):
    return jsonify({
        "ok": False,
        "error": str(message),
    }), status


def stream_event(event_type, **values):
    data = {
        "type": event_type,
        **values,
    }

    return json.dumps(
        data,
        ensure_ascii=False
    ) + "\n"


def smtp_error_message(exc):
    message = getattr(exc, "smtp_error", None)

    if isinstance(message, bytes):
        message = message.decode(
            "utf-8",
            errors="replace"
        )

    return str(
        message or exc
    )[:250]


# =========================================================
# PERSONALIZATION
# =========================================================

def personalize(value, recipient):

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": "there",
        "{{email}}": recipient,
        "{{ref_code}}": "",
    }

    result = str(value or "")

    for placeholder, replacement in replacements.items():
        result = result.replace(
            placeholder,
            replacement
        )

    return result


# =========================================================
# EMAIL MESSAGE
# =========================================================

def build_message(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
):
    message = EmailMessage()

    message["From"] = formataddr(
        (sender_name, sender_email)
    )

    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    message.set_content(
        body,
        subtype="plain",
        charset="utf-8"
    )

    return message


# =========================================================
# LOGIN PAGE
# =========================================================

LOGIN_HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Mail Console</title>
<style>
*{box-sizing:border-box}
body{
    margin:0;
    min-height:100vh;
    display:flex;
    align-items:center;
    justify-content:center;
    padding:20px;
    background:#f1f4fb;
    font-family:Arial,sans-serif
}
.card{
    width:100%;
    max-width:390px;
    background:white;
    padding:30px;
    border:1px solid #e1e7f1;
    border-radius:15px;
    box-shadow:0 10px 30px rgba(20,40,80,.07)
}
h2{margin:0 0 8px;color:#102044}
p{font-size:13px;color:#7483a1}
input{
    width:100%;
    padding:13px;
    margin-top:14px;
    border:1px solid #dce4f2;
    border-radius:8px
}
button{
    width:100%;
    padding:13px;
    margin-top:15px;
    border:0;
    border-radius:8px;
    background:#3457e5;
    color:white;
    font-weight:bold;
    cursor:pointer
}
.error{
    padding:11px;
    margin-top:12px;
    border-radius:8px;
    background:#fff0f0;
    color:#b42318;
    font-size:12px
}
</style>
</head>
<body>
<div class="card">
    <h2>Secure Mail Console</h2>
    <p>Sign in to continue.</p>

    {% if error %}
    <div class="error">{{ error }}</div>
    {% endif %}

    <form method="POST" action="/login">
        <input
            type="hidden"
            name="csrf_token"
            value="{{ csrf }}"
        >

        <input
            type="password"
            name="password"
            placeholder="Dashboard password"
            autocomplete="current-password"
            required
        >

        <button type="submit">Log in</button>
    </form>
</div>
</body>
</html>
"""


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if configuration_error():
        return (
            "Configuration error: " + configuration_error(),
            503
        )

    if is_authenticated():
        return redirect(url_for("home"))

    error = None

    if request.method == "POST":

        if not verify_csrf(
            request.form.get("csrf_token", "")
        ):
            error = (
                "Security token expired. "
                "Refresh the page and try again."
            )

        else:
            password = request.form.get(
                "password",
                ""
            )

            if secrets.compare_digest(
                str(password),
                str(LOGIN_PASSWORD)
            ):
                session.clear()
                session.permanent = True
                session["authenticated"] = True

                get_csrf_token()

                return redirect(url_for("home"))

            error = "Incorrect dashboard password."

    response = app.make_response(
        render_template_string(
            LOGIN_HTML,
            csrf=get_csrf_token(),
            error=error
        )
    )

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/logout", methods=["POST"])
def logout():

    if not is_authenticated():
        return redirect(url_for("login"))

    if not verify_csrf(
        request.form.get("csrf_token", "")
    ):
        return (
            "Security token expired. Refresh and try again.",
            403
        )

    session.clear()

    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/", methods=["GET"])
def home():

    if configuration_error():
        return (
            "Configuration error: " + configuration_error(),
            503
        )

    if not is_authenticated():
        return redirect(url_for("login"))

    try:
        response = app.make_response(
            render_template(
                "index.html",
                csrf_token=get_csrf_token(),
                max_recipients=MAX_RECIPIENTS,
                default_delay=SEND_DELAY_SECONDS,
            )
        )

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"

        return response

    except Exception:
        logger.exception("Dashboard rendering failed.")

        return (
            "Dashboard error. Check templates/index.html.",
            500
        )


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "ok": True,
        "service": "Secure Mail Console",
        "configuration_ready": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "parallel_sends": MAX_PARALLEL_SENDS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "email_format": "plain_text",
        "tracking": False,
        "automatic_retries": False,
        "inbox_placement_guaranteed": False,
    })


# =========================================================
# SEND ROUTE
# =========================================================

@app.route("/send", methods=["POST"])
def send_emails():

    if not is_authenticated():
        return json_error(
            "Login session expired. Please log in again.",
            401
        )

    if configuration_error():
        return json_error(
            configuration_error(),
            503
        )

    if not verify_csrf(
        request.form.get("csrf_token", "")
    ):
        return json_error(
            "Security token expired. Refresh and log in again.",
            403
        )

    # -----------------------------------------------------
    # READ INPUT
    # -----------------------------------------------------

    sender_email = (
        request.form.get("sender_email", "")
        .strip()
        .lower()
    )

    sender_name = clean_header(
        request.form.get("sender_name", ""),
        100
    )

    app_password = re.sub(
        r"\s+",
        "",
        request.form.get("app_password", "")
    )

    subject_template = clean_header(
        request.form.get("subject", ""),
        200
    )

    body_template = request.form.get(
        "body",
        ""
    )

    recipients_raw = request.form.get(
        "recipients",
        ""
    )

    consent = (
        request.form.get("consent") == "on"
    )

    # -----------------------------------------------------
    # VALIDATION
    # -----------------------------------------------------

    if not valid_email(sender_email):
        return json_error(
            "Enter a valid sender Gmail address."
        )

    if not sender_email.endswith("@gmail.com"):
        return json_error(
            "Use a Gmail sender account for this SMTP configuration."
        )

    if not sender_name:
        return json_error(
            "Enter your sender name."
        )

    if not app_password:
        return json_error(
            "Gmail App Password is required."
        )

    if not subject_template:
        return json_error(
            "Email subject is required."
        )

    if not body_template.strip():
        return json_error(
            "Message body is required."
        )

    if len(body_template) > 50000:
        return json_error(
            "Message body is too long."
        )

    if not consent:
        return json_error(
            "Confirm that recipients agreed to receive your emails."
        )

    if "\x00" in body_template:
        return json_error(
            "Message contains an invalid character."
        )

    # -----------------------------------------------------
    # RECIPIENTS
    # -----------------------------------------------------

    recipients = parse_recipients(
        recipients_raw
    )

    if not recipients:
        return json_error(
            "Enter at least one recipient."
        )

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    invalid = [
        address
        for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return json_error(
            "Invalid recipient addresses: "
            + ", ".join(invalid[:5])
        )

    if sender_email in recipients:
        return json_error(
            "Remove the sender address from recipients."
        )

    suppressed = [
        address
        for address in recipients
        if address in SUPPRESSED_EMAILS
    ]

    recipients = [
        address
        for address in recipients
        if address not in SUPPRESSED_EMAILS
    ]

    if not recipients:
        return json_error(
            "All addresses are suppressed or unsubscribed."
        )

    # -----------------------------------------------------
    # STREAMING SENDER
    # -----------------------------------------------------

    @stream_with_context
    def generate():

        accepted = 0
        failed = 0
        suppressed_count = len(suppressed)

        failed_recipients = []
        stopped = False

        total = len(recipients) + suppressed_count

        yield stream_event(
            "start",
            total=total,
            accepted=0,
            failed=0,
            suppressed=suppressed_count,
            parallel=1,
            message="Starting sequential SMTP delivery."
        )

        for address in suppressed:

            yield stream_event(
                "suppressed",
                email=address,
                accepted=0,
                failed=0,
                suppressed=suppressed_count,
            )

        smtp = None

        try:

            context = ssl.create_default_context()

            smtp = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT
            )

            smtp.ehlo()

            smtp.login(
                sender_email,
                app_password
            )

            for index, recipient in enumerate(recipients):

                if index > 0:
                    time.sleep(SEND_DELAY_SECONDS)

                subject = personalize(
                    subject_template,
                    recipient
                )

                body = personalize(
                    body_template,
                    recipient
                )

                if not subject or not body.strip():
                    failed += 1

                    error_text = (
                        "The personalized message is empty."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                    continue

                message = build_message(
                    sender_email,
                    sender_name,
                    recipient,
                    subject,
                    body
                )

                try:

                    smtp.send_message(
                        message,
                        from_addr=sender_email,
                        to_addrs=[recipient]
                    )

                    accepted += 1

                    yield stream_event(
                        "accepted",
                        email=recipient,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                except smtplib.SMTPAuthenticationError:
                    logger.exception(
                        "Gmail SMTP authentication failed."
                    )

                    failed += 1

                    error_text = (
                        "Gmail authentication failed. "
                        "Check the App Password."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                    stopped = True
                    break

                except smtplib.SMTPRecipientsRefused:
                    failed += 1

                    error_text = (
                        "Gmail refused this recipient address."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                except smtplib.SMTPDataError as exc:
                    logger.warning(
                        "SMTP DATA error %s: %s",
                        exc.smtp_code,
                        smtp_error_message(exc)
                    )

                    failed += 1

                    error_text = (
                        f"SMTP rejection {exc.smtp_code}: "
                        f"{smtp_error_message(exc)}"
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                    # Stop on temporary rejection.
                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        break

                except smtplib.SMTPResponseException as exc:
                    logger.warning(
                        "SMTP response %s: %s",
                        exc.smtp_code,
                        smtp_error_message(exc)
                    )

                    failed += 1

                    error_text = (
                        f"SMTP error {exc.smtp_code}: "
                        f"{smtp_error_message(exc)}"
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        break

                except (
                    smtplib.SMTPServerDisconnected,
                    smtplib.SMTPConnectError,
                    smtplib.SMTPException,
                    OSError,
                    TimeoutError,
                ) as exc:

                    logger.exception(
                        "SMTP connection failure."
                    )

                    failed += 1

                    error_text = (
                        "SMTP connection error: "
                        + smtp_error_message(exc)
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield stream_event(
                        "failed",
                        email=recipient,
                        error=error_text,
                        accepted=accepted,
                        failed=failed,
                        suppressed=suppressed_count,
                        total=total,
                    )

                    # Do not retry automatically: delivery can be uncertain.
                    stopped = True
                    break

        except smtplib.SMTPAuthenticationError:
            logger.exception(
                "Gmail login failed before sending."
            )

            stopped = True

            yield stream_event(
                "fatal",
                error=(
                    "Gmail authentication failed. "
                    "Check your App Password."
                ),
                accepted=accepted,
                failed=failed,
            )

        except Exception:
            logger.exception(
                "Unexpected sending error."
            )

            stopped = True

            yield stream_event(
                "fatal",
                error=(
                    "Server error during sending. "
                    "Check Vercel Runtime Logs."
                ),
                accepted=accepted,
                failed=failed,
            )

        finally:

            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    try:
                        smtp.close()
                    except Exception:
                        pass

        yield stream_event(
            "complete",
            ok=True,
            accepted=accepted,
            failed=failed,
            suppressed=suppressed_count,
            failed_recipients=failed_recipients,
            stopped=stopped,
            parallel=1,
            message=(
                "SMTP processing finished. "
                "Inbox placement is not confirmed."
            )
        )

    response = Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8"
    )

    response.headers["Cache-Control"] = (
        "no-cache, no-store, no-transform"
    )

    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error(
        "Request is too large.",
        413
    )


@app.errorhandler(HTTPException)
def handle_http_error(error):

    if request.path == "/send":
        return json_error(
            error.description,
            error.code or 500
        )

    return error


@app.errorhandler(Exception)
def handle_unexpected_error(error):

    logger.exception(
        "Unhandled application error."
    )

    if request.path == "/send":
        return json_error(
            "Internal server error. Check Vercel Runtime Logs.",
            500
        )

    return (
        "Internal server error. Check Vercel Runtime Logs.",
        500
    )


# =========================================================
# VERCEL ENTRY POINT
# =========================================================

handler = app


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
