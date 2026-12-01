
import os
import re
import ssl
import json
import time
import html
import secrets
import smtplib
import logging

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, Response, stream_with_context
)


# =========================================================
# LOGGING AND APP
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)

# Vercel WSGI entry point
handler = app


# =========================================================
# ENVIRONMENT / SECURITY
# =========================================================

SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing.")

# Do not crash the Vercel import; disable app actions until configured.
app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else secrets.token_urlsafe(48)
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1_500_000,
)


# =========================================================
# SMTP SETTINGS
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25

# Kept at the current project settings.
MAX_PARALLEL_SENDS = 4
SEND_DELAY_SECONDS = 1.5


# =========================================================
# BASIC HELPERS
# =========================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def valid_email(value):
    if not isinstance(value, str):
        return False

    value = value.strip()

    return (
        0 < len(value) <= 254
        and bool(EMAIL_RE.fullmatch(value))
    )


def clean_header(value, limit=998):
    value = str(value or "")
    value = value.replace("\r", " ").replace("\n", " ")
    return value.strip()[:limit]


def is_logged_in():
    return session.get("authenticated") is True


def csrf_token():
    token = session.get("csrf_token")

    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token

    return token


def csrf_valid(token):
    expected = session.get("csrf_token", "")

    if not token or not expected:
        return False

    return secrets.compare_digest(str(token), str(expected))


def configuration_error():
    if CONFIG_ERRORS:
        return "; ".join(CONFIG_ERRORS)
    return None


def json_error(message, status=400):
    return jsonify({
        "success": False,
        "message": message,
    }), status


def ndjson(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


# =========================================================
# PERSONALIZATION
# =========================================================

def normalize_recipient(item):
    if isinstance(item, str):
        return {
            "email": item.strip().lower(),
            "name": "",
            "hi": "",
            "hello": "",
            "thanks": "",
            "ref_code": "",
        }

    if not isinstance(item, dict):
        return None

    def safe_value(value, limit=200):
        return str(value or "").replace(
            "\r", " "
        ).replace(
            "\n", " "
        ).strip()[:limit]

    return {
        "email": str(item.get("email", "")).strip().lower(),
        "name": safe_value(item.get("name")),
        "hi": safe_value(item.get("hi"), 100),
        "hello": safe_value(item.get("hello"), 100),
        "thanks": safe_value(item.get("thanks"), 100),
        "ref_code": safe_value(item.get("ref_code")),
    }


def clean_recipients(items):
    result = []
    seen = set()

    for item in items:
        recipient = normalize_recipient(item)

        if not recipient:
            continue

        address = recipient["email"]

        if not valid_email(address) or address in seen:
            continue

        seen.add(address)
        result.append(recipient)

    return result


def personalize(value, recipient, html_mode=False):
    replacements = {
        "{{hi}}": recipient.get("hi", ""),
        "{{hello}}": recipient.get("hello", ""),
        "{{thanks}}": recipient.get("thanks", ""),
        "{{name}}": recipient.get("name", ""),
        "{{email}}": recipient.get("email", ""),
        "{{ref_code}}": recipient.get("ref_code", ""),
    }

    result = str(value or "")

    for placeholder, replacement in replacements.items():
        replacement = str(replacement or "")

        if html_mode:
            replacement = html.escape(replacement)

        result = result.replace(placeholder, replacement)

    return result


# =========================================================
# HTML TO PLAIN TEXT
# =========================================================

def html_to_text(value):
    text_value = str(value or "")

    text_value = re.sub(
        r"<\s*br\s*/?\s*>",
        "\n",
        text_value,
        flags=re.I,
    )

    text_value = re.sub(
        r"</\s*(p|div|tr|h[1-6])\s*>",
        "\n\n",
        text_value,
        flags=re.I,
    )

    text_value = re.sub(
        r"<[^>]+>",
        "",
        text_value,
    )

    return html.unescape(text_value).strip()


# =========================================================
# EMAIL MESSAGE BUILDER
# =========================================================

def build_message(
    gmail,
    sender_name,
    recipient,
    subject,
    body,
    is_html,
):
    if is_html:
        message = MIMEMultipart("alternative")

        plain_body = html_to_text(body)

        message.attach(
            MIMEText(plain_body, "plain", "utf-8")
        )

        message.attach(
            MIMEText(body, "html", "utf-8")
        )
    else:
        message = MIMEText(
            body,
            "plain",
            "utf-8",
        )

    message["Subject"] = clean_header(subject, 250)
    message["From"] = formataddr((sender_name, gmail))
    message["To"] = recipient
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    return message


# =========================================================
# SEND ONE EMAIL
# =========================================================

def send_one_email(
    gmail,
    app_password,
    sender_name,
    subject,
    body,
    is_html,
    recipient_data,
):
    recipient = recipient_data["email"]

    personalized_subject = personalize(
        subject,
        recipient_data,
    )

    personalized_body = personalize(
        body,
        recipient_data,
        html_mode=is_html,
    )

    message = build_message(
        gmail=gmail,
        sender_name=sender_name,
        recipient=recipient,
        subject=personalized_subject,
        body=personalized_body,
        is_html=is_html,
    )

    # Keep the existing worker delay.
    if SEND_DELAY_SECONDS > 0:
        time.sleep(SEND_DELAY_SECONDS)

    password = re.sub(r"\s+", "", str(app_password))

    try:
        context = ssl.create_default_context()

        with smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT,
        ) as server:

            server.ehlo()
            server.login(gmail, password)

            refused = server.sendmail(
                gmail,
                [recipient],
                message.as_string(),
            )

            if refused:
                return {
                    "result": "failed",
                    "error": "Gmail SMTP refused this recipient.",
                }

        return {
            "result": "sent",
            "error": None,
        }

    except smtplib.SMTPAuthenticationError:
        logger.warning("Gmail authentication failed.")
        return {
            "result": "failed",
            "error": "Gmail login failed. Check the Gmail App Password.",
        }

    except smtplib.SMTPRecipientsRefused:
        return {
            "result": "failed",
            "error": "Gmail SMTP refused this recipient address.",
        }

    except smtplib.SMTPDataError as exc:
        response = exc.smtp_error
        if isinstance(response, bytes):
            response = response.decode("utf-8", errors="replace")

        response = re.sub(r"\s+", " ", str(response or "")).strip()[:220]

        logger.warning(
            "Gmail rejected message. SMTP code=%s response=%s",
            exc.smtp_code,
            response,
        )

        return {
            "result": "failed",
            "error": (
                f"Gmail rejected the message (SMTP {exc.smtp_code}). "
                f"{response}"
            ),
        }

    except smtplib.SMTPResponseException as exc:
        response = exc.smtp_error
        if isinstance(response, bytes):
            response = response.decode("utf-8", errors="replace")

        response = re.sub(r"\s+", " ", str(response or "")).strip()[:220]

        logger.warning(
            "SMTP response error. Code=%s response=%s",
            exc.smtp_code,
            response,
        )

        return {
            "result": "failed",
            "error": f"SMTP response {exc.smtp_code}. {response}",
        }

    except (smtplib.SMTPException, OSError, TimeoutError):
        logger.exception("SMTP connection error for recipient.")
        return {
            "result": "failed",
            "error": "SMTP connection failed. Check Gmail and try again later.",
        }

    except Exception:
        logger.exception("Unexpected sending error.")
        return {
            "result": "failed",
            "error": "Unexpected sending error. Check Vercel Runtime Logs.",
        }


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    config_message = configuration_error()

    if config_message:
        return render_template(
            "login.html",
            error="Server configuration error: " + config_message,
            csrf_token=csrf_token(),
        ), 503

    if is_logged_in():
        return redirect(url_for("home"))

    if request.method == "GET":
        return render_template(
            "login.html",
            error=None,
            csrf_token=csrf_token(),
        )

    if not csrf_valid(request.form.get("csrf_token", "")):
        return render_template(
            "login.html",
            error="Security token expired. Refresh the page and try again.",
            csrf_token=csrf_token(),
        ), 400

    password = request.form.get("password", "")

    if not secrets.compare_digest(
        str(password),
        str(LOGIN_PASSWORD),
    ):
        return render_template(
            "login.html",
            error="Incorrect workspace password.",
            csrf_token=csrf_token(),
        ), 401

    session.clear()
    session.permanent = True
    session["authenticated"] = True
    csrf_token()

    return redirect(url_for("home"))


@app.route("/logout", methods=["POST"])
def logout():
    if not csrf_valid(request.form.get("csrf_token", "")):
        return "Invalid security token. Refresh and try again.", 403

    session.clear()
    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/")
def home():
    config_message = configuration_error()

    if config_message:
        return (
            "Server configuration error: " + config_message,
            503,
        )

    if not is_logged_in():
        return redirect(url_for("login"))

    return render_template(
        "index.html",
        csrf_token=csrf_token(),
        max_recipients=MAX_RECIPIENTS,
    )


# =========================================================
# BATCH SEND
# =========================================================

@app.route("/send-batch", methods=["POST"])
def send_batch():
    config_message = configuration_error()

    if config_message:
        return json_error(config_message, 503)

    if not is_logged_in():
        return json_error("Your login session expired. Sign in again.", 401)

    if not csrf_valid(request.headers.get("X-CSRF-Token", "")):
        return json_error(
            "Security token expired. Refresh the page and try again.",
            403,
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid request data.")

    sender_name = clean_header(data.get("sender_name", ""), 120)
    gmail = clean_header(data.get("gmail", ""), 254).lower()
    app_password = str(data.get("app_password", "")).strip()
    subject = clean_header(data.get("subject", ""), 250)
    body = str(data.get("body", ""))
    is_html = data.get("is_html") is True
    consent_confirmed = data.get("consent_confirmed") is True
    recipient_input = data.get("recipients", [])

    if not sender_name:
        return json_error("Enter sender name.")

    if not valid_email(gmail) or not gmail.endswith("@gmail.com"):
        return json_error("Enter a valid @gmail.com sender address.")

    if not app_password:
        return json_error("Enter your Gmail App Password.")

    if not subject:
        return json_error("Enter an email subject.")

    if not body.strip():
        return json_error("Enter a message body.")

    if len(body) > 100_000:
        return json_error("Message body is too large.")

    if not consent_confirmed:
        return json_error(
            "Confirm that every recipient agreed to receive this email."
        )

    if not isinstance(recipient_input, list):
        return json_error("Recipient list is invalid.")

    recipients = clean_recipients(recipient_input)

    if not recipients:
        return json_error("No valid recipient email addresses found.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    # -----------------------------------------------------
    # STREAM LIVE PROGRESS
    # -----------------------------------------------------

    @stream_with_context
    def generate():
        total = len(recipients)
        sent = 0
        failed = 0

        yield ndjson({
            "type": "start",
            "total": total,
            "sent": 0,
            "failed": 0,
            "remaining": total,
        })

        for recipient in recipients:
            yield ndjson({
                "type": "recipient",
                "email": recipient["email"],
            })

        with ThreadPoolExecutor(
            max_workers=MAX_PARALLEL_SENDS
        ) as executor:

            futures = {
                executor.submit(
                    send_one_email,
                    gmail,
                    app_password,
                    sender_name,
                    subject,
                    body,
                    is_html,
                    recipient,
                ): recipient["email"]
                for recipient in recipients
            }

            for future in as_completed(futures):
                address = futures[future]

                try:
                    result = future.result()
                except Exception:
                    logger.exception("Worker failed.")
                    result = {
                        "result": "failed",
                        "error": "Unexpected worker error.",
                    }

                if result["result"] == "sent":
                    sent += 1
                else:
                    failed += 1

                yield ndjson({
                    "type": "progress",
                    "email": address,
                    "result": result["result"],
                    "error": result.get("error") or "",
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed,
                })

        yield ndjson({
            "type": "complete",
            "success": failed == 0,
            "total": total,
            "sent": sent,
            "failed": failed,
            "remaining": 0,
            "message": "Sending process completed.",
            "delivery_note": (
                "SMTP acceptance does not confirm Inbox placement."
            ),
        })

    response = Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8",
    )

    response.headers["Cache-Control"] = "no-cache, no-store, no-transform"
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "parallel_sends": MAX_PARALLEL_SENDS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "configuration_ok": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
        "delivery_note": (
            "SMTP accepted means Gmail accepted the message for processing; "
            "it does not prove Inbox delivery."
        ),
    })


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Internal server error.")
    return jsonify({
        "success": False,
        "message": "Internal server error. Check Vercel Runtime Logs.",
    }), 500


# =========================================================
# LOCAL DEVELOPMENT
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )
