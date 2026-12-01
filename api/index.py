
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

# ---------------------------------------------------------
# APP
# ---------------------------------------------------------

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)

handler = app  # Vercel entry point

# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing.")

# Do not use a random fallback secret in production.
app.secret_key = SESSION_SECRET or "development-only-invalid-secret"

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1_500_000,
)

# ---------------------------------------------------------
# SMTP SETTINGS
# ---------------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_PARALLEL_SENDS = 4
SEND_DELAY_SECONDS = 1.5

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


# ---------------------------------------------------------
# HELPERS
# ---------------------------------------------------------

def config_error():
    if CONFIG_ERRORS:
        return "; ".join(CONFIG_ERRORS)
    return None


def logged_in():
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


def clean_header(value, limit=998):
    value = str(value or "")
    value = value.replace("\r", " ").replace("\n", " ")
    return value.strip()[:limit]


def valid_email(value):
    if not isinstance(value, str):
        return False
    value = value.strip()
    return len(value) <= 254 and bool(EMAIL_RE.fullmatch(value))


def json_error(message, status=400):
    return jsonify({
        "success": False,
        "message": message,
    }), status


def ndjson(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


# ---------------------------------------------------------
# RECIPIENTS AND PERSONALIZATION
# ---------------------------------------------------------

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

    def safe(value, limit=200):
        return str(value or "").replace(
            "\r", " "
        ).replace(
            "\n", " "
        ).strip()[:limit]

    return {
        "email": str(item.get("email", "")).strip().lower(),
        "name": safe(item.get("name")),
        "hi": safe(item.get("hi"), 100),
        "hello": safe(item.get("hello"), 100),
        "thanks": safe(item.get("thanks"), 100),
        "ref_code": safe(item.get("ref_code")),
    }


def clean_recipients(items):
    recipients = []
    seen = set()

    for item in items:
        recipient = normalize_recipient(item)
        if not recipient:
            continue

        address = recipient["email"]

        if not valid_email(address) or address in seen:
            continue

        seen.add(address)
        recipients.append(recipient)

    return recipients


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

    for key, replacement in replacements.items():
        replacement = str(replacement or "")
        if html_mode:
            replacement = html.escape(replacement)
        result = result.replace(key, replacement)

    return result


# ---------------------------------------------------------
# HTML TO TEXT
# ---------------------------------------------------------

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


# ---------------------------------------------------------
# BUILD EMAIL
# ---------------------------------------------------------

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

        message.attach(
            MIMEText(
                html_to_text(body),
                "plain",
                "utf-8",
            )
        )

        message.attach(
            MIMEText(
                body,
                "html",
                "utf-8",
            )
        )
    else:
        message = MIMEText(
            body,
            "plain",
            "utf-8",
        )

    message["From"] = formataddr((sender_name, gmail))
    message["To"] = recipient
    message["Subject"] = clean_header(subject, 250)
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    return message


# ---------------------------------------------------------
# SEND ONE MESSAGE
# ---------------------------------------------------------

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

    final_subject = personalize(subject, recipient_data)
    final_body = personalize(
        body,
        recipient_data,
        html_mode=is_html,
    )

    message = build_message(
        gmail,
        sender_name,
        recipient,
        final_subject,
        final_body,
        is_html,
    )

    if SEND_DELAY_SECONDS:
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
            "error": "",
        }

    except smtplib.SMTPAuthenticationError:
        logger.warning("Gmail SMTP authentication failed.")
        return {
            "result": "failed",
            "error": "Gmail authentication failed. Check the App Password.",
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
            "error": f"Gmail rejected message ({exc.smtp_code}): {response}",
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
            "error": f"SMTP response {exc.smtp_code}: {response}",
        }

    except (smtplib.SMTPException, OSError, TimeoutError):
        logger.exception("SMTP connection error.")
        return {
            "result": "failed",
            "error": "SMTP connection failed. Check Gmail and try again later.",
        }

    except Exception:
        logger.exception("Unexpected email sending error.")
        return {
            "result": "failed",
            "error": "Unexpected sending error. Check Vercel Runtime Logs.",
        }


# ---------------------------------------------------------
# LOGIN
# ---------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if config_error():
        return render_template(
            "login.html",
            error="Server configuration error: " + config_error(),
            csrf_token=csrf_token(),
        ), 503

    if logged_in():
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
            error="Session expired. Refresh the page and try again.",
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
    if not logged_in():
        return redirect(url_for("login"))

    if not csrf_valid(request.form.get("csrf_token", "")):
        return "Security token expired. Refresh and try again.", 403

    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------
# HOME
# ---------------------------------------------------------

@app.route("/")
def home():
    if config_error():
        return "Server configuration error: " + config_error(), 503

    if not logged_in():
        return redirect(url_for("login"))

    response = app.make_response(
        render_template(
            "index.html",
            csrf_token=csrf_token(),
            max_recipients=MAX_RECIPIENTS,
        )
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


# ---------------------------------------------------------
# BATCH SEND
# ---------------------------------------------------------

@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not logged_in():
        return json_error("Your login session expired. Sign in again.", 401)

    if config_error():
        return json_error(config_error(), 503)

    if not csrf_valid(request.headers.get("X-CSRF-Token", "")):
        return json_error(
            "Security token expired. Refresh the page and sign in again.",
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
        return json_error("Enter Gmail App Password.")

    if not subject:
        return json_error("Enter email subject.")

    if not body.strip():
        return json_error("Enter message body.")

    if len(body) > 100_000:
        return json_error("Message body is too large.")

    if not consent_confirmed:
        return json_error("Confirm recipient permission before sending.")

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
    # STREAM PROGRESS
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

        for item in recipients:
            yield ndjson({
                "type": "recipient",
                "email": item["email"],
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
                    logger.exception("Email worker failed.")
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
                    "error": result.get("error", ""),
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


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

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
            "SMTP accepted does not prove Inbox delivery."
        ),
    })


# ---------------------------------------------------------
# ERROR HANDLERS
# ---------------------------------------------------------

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


# ---------------------------------------------------------
# LOCAL DEVELOPMENT
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )
