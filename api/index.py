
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
# APP AND PATHS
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
# ENVIRONMENT SETTINGS
# =========================================================

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append(
        "SESSION_SECRET must be at least 32 characters."
    )

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append(
        "LOGIN_PASSWORD environment variable is missing."
    )

# Never use a predictable production secret.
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
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)


# =========================================================
# SMTP SETTINGS
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25

# Conservative sending: one message at a time.
MAX_PARALLEL_SENDS = 1

try:
    SEND_DELAY_SECONDS = float(
        os.getenv("SEND_DELAY_SECONDS", "2.0")
    )
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 2.0

SEND_DELAY_SECONDS = max(
    0.0,
    min(SEND_DELAY_SECONDS, 30.0)
)


# =========================================================
# VALIDATION SETTINGS
# =========================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)

URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)\S+|"
    r"mailto:|href\s*=|<\s*a\b"
)

HTML_TAG_RE = re.compile(
    r"<\s*/?\s*[a-z][^>]*>",
    re.I
)

SUPPRESSED_EMAILS = {
    item.strip().lower()
    for item in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if item.strip()
}


# =========================================================
# COMMON HELPERS
# =========================================================

def get_config_error():
    if CONFIG_ERRORS:
        return "; ".join(CONFIG_ERRORS)
    return None


def is_logged_in():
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


def clean_header(value, max_length=200):
    value = str(value or "")
    value = value.replace("\r", " ")
    value = value.replace("\n", " ")
    return value.strip()[:max_length]


def valid_email(address):
    if not isinstance(address, str):
        return False

    address = address.strip()

    return (
        len(address) <= 254
        and bool(EMAIL_RE.fullmatch(address))
    )


def parse_recipients(raw):
    addresses = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if not address or address in seen:
            continue

        seen.add(address)
        addresses.append(address)

    return addresses


def json_error(message, status=400):
    return jsonify({
        "ok": False,
        "error": str(message),
    }), status


def ndjson(payload):
    return json.dumps(
        payload,
        ensure_ascii=False
    ) + "\n"


def smtp_error_text(exc):
    response = getattr(exc, "smtp_error", None)

    if isinstance(response, bytes):
        response = response.decode(
            "utf-8",
            errors="replace"
        )

    if response:
        return str(response)[:250]

    return str(exc)[:250] or exc.__class__.__name__


# =========================================================
# PERSONALIZATION
# =========================================================

def personalize(value, recipient):
    """
    Do not guess a person's real name from their email address.
    Use a neutral greeting unless a verified name is supplied
    by a future, consent-based contact-list integration.
    """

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
# EMAIL BUILDER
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
<title>Secure Mail Console Login</title>
<style>
*{box-sizing:border-box}
body{
    margin:0;
    min-height:100vh;
    padding:20px;
    display:flex;
    align-items:center;
    justify-content:center;
    background:#f1f4fb;
    font-family:Arial,sans-serif
}
.card{
    width:100%;
    max-width:390px;
    background:#fff;
    padding:30px;
    border:1px solid #e1e7f1;
    border-radius:15px;
    box-shadow:0 10px 30px rgba(20,40,80,.07)
}
h2{margin:0 0 8px;color:#102044}
p{color:#7483a1;font-size:13px}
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
    <p>Sign in to continue to your workspace.</p>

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
# LOGIN ROUTES
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if get_config_error():
        return (
            "Server configuration error: " + get_config_error(),
            503
        )

    if is_logged_in():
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

    if not is_logged_in():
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
# DASHBOARD ROUTE
# =========================================================

@app.route("/", methods=["GET"])
def home():

    if get_config_error():
        return (
            "Server configuration error: " + get_config_error(),
            503
        )

    if not is_logged_in():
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
        logger.exception(
            "Could not render templates/index.html"
        )

        return (
            "Dashboard template error. "
            "Check templates/index.html and Vercel deployment.",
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
        "message_format": "plain_text",
        "delivery_guarantee": False,
        "note": (
            "SMTP acceptance does not confirm Inbox placement."
        ),
    })


# =========================================================
# SMTP BATCH SENDER
# =========================================================

@app.route("/send", methods=["POST"])
def send_emails():

    # -----------------------------------------------------
    # AUTHENTICATION
    # -----------------------------------------------------

    if not is_logged_in():
        return json_error(
            "Your login session expired. Please sign in again.",
            401
        )

    if get_config_error():
        return json_error(
            get_config_error(),
            503
        )

    if not verify_csrf(
        request.form.get("csrf_token", "")
    ):
        return json_error(
            "Security token expired. Refresh the page and log in again.",
            403
        )

    # -----------------------------------------------------
    # READ FORM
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
            "Enter a valid Gmail sender address."
        )

    if not sender_email.endswith("@gmail.com"):
        return json_error(
            "This SMTP configuration requires a Gmail sender address."
        )

    if not sender_name:
        return json_error(
            "Enter sender name."
        )

    if not app_password:
        return json_error(
            "Enter your Gmail App Password."
        )

    if not subject_template:
        return json_error(
            "Enter email subject."
        )

    if not body_template.strip():
        return json_error(
            "Enter message body."
        )

    if len(body_template) > 50000:
        return json_error(
            "Message body is too long."
        )

    if URL_RE.search(subject_template):
        return json_error(
            "Please remove URLs and links from the subject."
        )

    if URL_RE.search(body_template):
        return json_error(
            "This plain-text dashboard does not allow URLs or email links."
        )

    if HTML_TAG_RE.search(body_template):
        return json_error(
            "HTML is not allowed. Please use plain text."
        )

    if not consent:
        return json_error(
            "Confirm that every recipient agreed to receive this email."
        )

    # -----------------------------------------------------
    # RECIPIENT VALIDATION
    # -----------------------------------------------------

    recipients = parse_recipients(
        recipients_raw
    )

    if not recipients:
        return json_error(
            "Enter at least one recipient email address."
        )

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    invalid_addresses = [
        address
        for address in recipients
        if not valid_email(address)
    ]

    if invalid_addresses:
        return json_error(
            "Invalid email address: "
            + ", ".join(invalid_addresses[:5])
        )

    if sender_email in recipients:
        return json_error(
            "Remove your own sender address from the recipient list."
        )

    # Never send to opted-out or suppressed recipients.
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
            "No eligible recipients remain. Check your suppression list."
        )

    # -----------------------------------------------------
    # STREAM RESULTS
    # -----------------------------------------------------

    @stream_with_context
    def generate():

        accepted_count = 0
        failed_count = 0
        suppressed_count = len(suppressed)

        failed_recipients = []
        stopped = False

        total_count = (
            len(recipients) + suppressed_count
        )

        yield ndjson({
            "type": "start",
            "total": total_count,
            "accepted": 0,
            "failed": 0,
            "suppressed": suppressed_count,
            "parallel": MAX_PARALLEL_SENDS,
            "message": "Starting the email request."
        })

        for address in suppressed:
            yield ndjson({
                "type": "suppressed",
                "email": address,
                "accepted": 0,
                "failed": 0,
                "suppressed": suppressed_count,
            })

        smtp = None

        try:

            # Connect once and send messages sequentially.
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

                if index > 0 and SEND_DELAY_SECONDS:
                    time.sleep(SEND_DELAY_SECONDS)

                subject = personalize(
                    subject_template,
                    recipient
                )

                body = personalize(
                    body_template,
                    recipient
                )

                # Check the final personalized message too.
                if (
                    URL_RE.search(subject)
                    or URL_RE.search(body)
                    or HTML_TAG_RE.search(body)
                ):
                    failed_count += 1

                    error_text = (
                        "Personalized message contains a blocked link or HTML."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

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

                    accepted_count += 1

                    yield ndjson({
                        "type": "accepted",
                        "email": recipient,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                except smtplib.SMTPAuthenticationError:
                    logger.exception(
                        "Gmail SMTP authentication failed."
                    )

                    failed_count += 1

                    error_text = (
                        "Gmail authentication failed. "
                        "Check the Gmail App Password."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                    stopped = True
                    break

                except smtplib.SMTPDataError as exc:
                    logger.warning(
                        "Gmail SMTP DATA error: %s %s",
                        exc.smtp_code,
                        smtp_error_text(exc)
                    )

                    failed_count += 1

                    error_text = (
                        f"Gmail rejected the message "
                        f"({exc.smtp_code}): {smtp_error_text(exc)}"
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                    # A temporary SMTP rejection should stop the batch.
                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        break

                except smtplib.SMTPRecipientsRefused as exc:
                    logger.warning(
                        "Gmail refused recipient: %s",
                        recipient
                    )

                    failed_count += 1

                    error_text = (
                        "Gmail refused this recipient address."
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                except smtplib.SMTPResponseException as exc:
                    logger.warning(
                        "SMTP response error: %s %s",
                        exc.smtp_code,
                        smtp_error_text(exc)
                    )

                    failed_count += 1

                    error_text = (
                        f"SMTP error {exc.smtp_code}: "
                        f"{smtp_error_text(exc)}"
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        break

                except (
                    smtplib.SMTPServerDisconnected,
                    smtplib.SMTPConnectError,
                    smtplib.SMTPException,
                    OSError,
                    TimeoutError
                ) as exc:

                    logger.exception(
                        "SMTP connection failed."
                    )

                    failed_count += 1

                    error_text = (
                        "SMTP connection failed: "
                        + smtp_error_text(exc)
                    )

                    failed_recipients.append({
                        "email": recipient,
                        "error": error_text
                    })

                    yield ndjson({
                        "type": "failed",
                        "email": recipient,
                        "error": error_text,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count,
                        "total": total_count,
                    })

                    # Do not retry automatically: delivery may be uncertain.
                    stopped = True
                    break

            if stopped:
                yield ndjson({
                    "type": "stopped",
                    "reason": (
                        "Sending stopped after an SMTP authentication, "
                        "temporary rejection, or connection error. "
                        "Check Gmail Sent before retrying."
                    ),
                    "accepted": accepted_count,
                    "failed": failed_count,
                    "suppressed": suppressed_count,
                })

        except smtplib.SMTPAuthenticationError:
            logger.exception(
                "Could not authenticate with Gmail."
            )

            yield ndjson({
                "type": "fatal",
                "error": (
                    "Gmail authentication failed. "
                    "Check your Gmail App Password."
                ),
                "accepted": accepted_count,
                "failed": failed_count,
            })

        except Exception:
            logger.exception(
                "Unexpected batch sending error."
            )

            yield ndjson({
                "type": "fatal",
                "error": (
                    "Server or SMTP error. Check Vercel Runtime Logs."
                ),
                "accepted": accepted_count,
                "failed": failed_count,
            })

        finally:

            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    try:
                        smtp.close()
                    except Exception:
                        pass

        yield ndjson({
            "type": "complete",
            "ok": True,
            "accepted": accepted_count,
            "failed": failed_count,
            "suppressed": suppressed_count,
            "failed_recipients": failed_recipients,
            "stopped": stopped,
            "parallel": MAX_PARALLEL_SENDS,
            "message": (
                "SMTP processing completed. "
                "Inbox placement is not confirmed."
            )
        })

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
        "Unhandled Flask application error."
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
# LOCAL DEVELOPMENT
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
