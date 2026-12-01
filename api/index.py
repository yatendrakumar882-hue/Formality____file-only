
import os
import re
import ssl
import json
import time
import secrets
import smtplib
import logging

from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, formatdate

from flask import (
    Flask, request, redirect, url_for, session,
    jsonify, render_template, render_template_string,
    Response, stream_with_context
)
from werkzeug.exceptions import HTTPException


# =========================================================
# PATHS AND APP
# =========================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
)

handler = app

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# =========================================================
# SETTINGS
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_PARALLEL_SENDS = 5
MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200

try:
    SEND_DELAY_SECONDS = float(os.getenv("SEND_DELAY_SECONDS", "1.0"))
except (ValueError, TypeError):
    SEND_DELAY_SECONDS = 1.0

SEND_DELAY_SECONDS = max(0.0, min(SEND_DELAY_SECONDS, 10.0))

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing.")

app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else "invalid-config-set-session-secret"
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

SUPPRESSED_EMAILS = {
    item.strip().lower()
    for item in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if item.strip()
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)

URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)\S+|<\s*a\b|href\s*=|mailto:"
)


# =========================================================
# HELPERS
# =========================================================

def logged_in():
    return session.get("authenticated") is True


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def verify_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not submitted or not expected:
        return False

    return secrets.compare_digest(str(submitted), str(expected))


def valid_email(value):
    value = (value or "").strip()
    return len(value) <= 254 and bool(EMAIL_RE.fullmatch(value))


def parse_recipients(raw):
    result = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if address and address not in seen:
            seen.add(address)
            result.append(address)

    return result


def json_error(message, status=400):
    return jsonify({"ok": False, "error": message}), status


def config_error_response():
    return json_error(
        "Server configuration incomplete: " + "; ".join(CONFIG_ERRORS),
        503
    )


def smtp_error(exc):
    message = str(exc)
    return message[:300] or exc.__class__.__name__


def ndjson(payload):
    return json.dumps(payload, ensure_ascii=False) + "\n"


# =========================================================
# PERSONALIZATION
# =========================================================

def personalize(value, recipient):
    local_part = recipient.split("@", 1)[0]

    name = re.sub(
        r"[^A-Za-z0-9._ -]",
        "",
        local_part
    )

    name = (
        name.replace(".", " ")
        .replace("_", " ")
        .strip()
        or "there"
    )

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": name,
        "{{email}}": recipient,
        "{{ref_code}}": secrets.token_hex(4).upper(),
    }

    for key, replacement in replacements.items():
        value = value.replace(key, replacement)

    return value


# =========================================================
# EMAIL BUILDER - PLAIN TEXT
# =========================================================

def build_message(sender, sender_name, recipient, subject, body):
    message = EmailMessage()

    message["From"] = formataddr((sender_name, sender))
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
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Mail Console Login</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f1f4fb;font-family:Arial,sans-serif;
display:flex;align-items:center;justify-content:center;
min-height:100vh;padding:20px}
.card{background:white;padding:30px;border-radius:14px;
width:100%;max-width:380px;box-shadow:0 8px 25px rgba(0,0,0,.08)}
h2{margin-top:0;color:#102044}
p{color:#7483a1;font-size:13px}
input{width:100%;padding:13px;margin-top:14px;
border:1px solid #dce4f2;border-radius:8px;font-size:14px}
button{width:100%;padding:13px;margin-top:14px;border:0;
border-radius:8px;background:#3457e5;color:white;
font-weight:bold;cursor:pointer}
.error{background:#fff0f0;color:#b42318;padding:10px;
border-radius:8px;font-size:12px;margin:8px 0}
</style>
</head>
<body>
<div class="card">
<h2>Secure Mail Console</h2>
<p>Sign in to continue.</p>
{% for message in messages %}
<div class="error">{{ message }}</div>
{% endfor %}
<form method="POST" action="/login">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<input type="password" name="password"
placeholder="Dashboard password"
autocomplete="current-password" required>
<button type="submit">Log in</button>
</form>
</div>
</body>
</html>
"""


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Secure Mail Console",
        "message_mode": "plain_text_only",
        "template_exists": os.path.isfile(
            os.path.join(TEMPLATE_DIR, "index.html")
        ),
        "configuration_ready": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "parallel_sends": MAX_PARALLEL_SENDS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
    })


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if logged_in():
        return redirect(url_for("home"))

    messages = []

    if request.method == "POST":
        if not verify_csrf():
            messages.append("Session expired. Refresh and try again.")

        elif CONFIG_ERRORS:
            messages.append(
                "Server configuration incomplete. Check Vercel settings."
            )

        else:
            password = request.form.get("password", "")

            if secrets.compare_digest(password, LOGIN_PASSWORD):
                session.clear()
                session.permanent = True
                session["authenticated"] = True
                csrf_token()
                return redirect(url_for("home"))

            messages.append("Incorrect password.")

    return render_template_string(
        LOGIN_HTML,
        csrf=csrf_token(),
        messages=messages
    )


@app.route("/logout", methods=["POST"])
def logout():
    if not verify_csrf():
        return "Invalid security token. Refresh and try again.", 403

    session.clear()
    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/", methods=["GET"])
def home():
    if CONFIG_ERRORS:
        return config_error_response()

    if not logged_in():
        return redirect(url_for("login"))

    try:
        response = app.make_response(
            render_template(
                "index.html",
                csrf_token=csrf_token(),
                max_recipients=MAX_RECIPIENTS,
                default_delay=SEND_DELAY_SECONDS,
            )
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    except Exception:
        logger.exception("Dashboard template could not be loaded.")
        return (
            "Dashboard template error. Check templates/index.html "
            "and Vercel deployment files.",
            500
        )


# =========================================================
# SEND EMAILS
# =========================================================

@app.route("/send", methods=["POST"])
def send_emails():

    if not logged_in():
        return json_error("Please log in again.", 401)

    if CONFIG_ERRORS:
        return config_error_response()

    if not verify_csrf():
        return json_error(
            "Security token expired. Refresh the page and log in again.",
            403
        )

    sender = request.form.get("sender_email", "").strip().lower()
    sender_name = request.form.get("sender_name", "").strip()
    app_password = re.sub(
        r"\s+",
        "",
        request.form.get("app_password", "")
    )
    subject_template = request.form.get("subject", "").strip()
    body_template = request.form.get("body", "")
    recipients_raw = request.form.get("recipients", "")
    consent = request.form.get("consent") == "on"

    # Validate before streaming begins.
    if not valid_email(sender) or not sender.endswith("@gmail.com"):
        return json_error("Enter a valid personal Gmail address.")

    if not sender_name or len(sender_name) > 100:
        return json_error("Enter a valid sender name.")

    if not app_password:
        return json_error("Gmail App Password is required.")

    if not subject_template or len(subject_template) > MAX_SUBJECT_LENGTH:
        return json_error("Subject is empty or too long.")

    if any(char in subject_template for char in "\r\n"):
        return json_error("Subject contains an invalid line break.")

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return json_error("Message body is empty or too long.")

    if URL_RE.search(body_template):
        return json_error(
            "This plain-text form does not allow URLs, HTML links, or mailto links."
        )

    if not consent:
        return json_error(
            "Confirm that recipients agreed to receive these emails."
        )

    recipients = parse_recipients(recipients_raw)

    if not recipients:
        return json_error("Enter recipient email addresses.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    invalid = [
        address for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return json_error(
            "Invalid addresses: " + ", ".join(invalid[:8])
        )

    if sender in recipients:
        return json_error("Remove the sender address from recipients.")

    suppressed = [
        address for address in recipients
        if address in SUPPRESSED_EMAILS
    ]

    recipients = [
        address for address in recipients
        if address not in SUPPRESSED_EMAILS
    ]

    if not recipients:
        return json_error(
            "No eligible recipients remain. Check the suppression list."
        )

    total_count = len(recipients)
    suppressed_count = len(suppressed)

    # -----------------------------------------------------
    # SEND ONE RECIPIENT
    # -----------------------------------------------------

    def send_one_email(recipient):
        try:
            subject = personalize(subject_template, recipient)
            body = personalize(body_template, recipient)

            if URL_RE.search(subject) or URL_RE.search(body):
                return {
                    "email": recipient,
                    "ok": False,
                    "error": "Personalized content contains a blocked URL or link."
                }

            message = build_message(
                sender,
                sender_name,
                recipient,
                subject,
                body
            )

            context = ssl.create_default_context()

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT
            ) as smtp:
                smtp.ehlo()
                smtp.login(sender, app_password)
                smtp.send_message(
                    message,
                    from_addr=sender,
                    to_addrs=[recipient]
                )

            return {"email": recipient, "ok": True}

        except smtplib.SMTPAuthenticationError:
            logger.exception("Gmail authentication failed.")
            return {
                "email": recipient,
                "ok": False,
                "fatal": True,
                "error": "Gmail authentication failed. Check the App Password."
            }

        except smtplib.SMTPResponseException as exc:
            logger.exception("Gmail returned an SMTP response error.")
            return {
                "email": recipient,
                "ok": False,
                "temporary": 400 <= int(exc.smtp_code) < 500,
                "error": smtp_error(exc)
            }

        except Exception as exc:
            logger.exception("SMTP send failed.")
            return {
                "email": recipient,
                "ok": False,
                "error": smtp_error(exc)
            }

    # -----------------------------------------------------
    # STREAM RESULTS
    # -----------------------------------------------------

    @stream_with_context
    def generate():
        accepted_count = 0
        failed_count = 0
        stopped = False
        failed_recipients = []
        sent_recipients = []

        full_total = total_count + suppressed_count

        yield ndjson({
            "type": "start",
            "total": full_total,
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
                "suppressed": suppressed_count
            })

        for batch_start in range(
            0,
            len(recipients),
            MAX_PARALLEL_SENDS
        ):
            batch = recipients[
                batch_start:batch_start + MAX_PARALLEL_SENDS
            ]

            batch_results = []

            try:
                with ThreadPoolExecutor(
                    max_workers=MAX_PARALLEL_SENDS
                ) as pool:

                    futures = [
                        pool.submit(send_one_email, address)
                        for address in batch
                    ]

                    for future in as_completed(futures):
                        result = future.result()
                        batch_results.append(result)

                        if result["ok"]:
                            accepted_count += 1
                            sent_recipients.append(result["email"])

                            yield ndjson({
                                "type": "accepted",
                                "email": result["email"],
                                "accepted": accepted_count,
                                "failed": failed_count,
                                "suppressed": suppressed_count,
                                "total": full_total
                            })

                        else:
                            failed_count += 1
                            failed_recipients.append({
                                "email": result["email"],
                                "error": result["error"]
                            })

                            yield ndjson({
                                "type": "failed",
                                "email": result["email"],
                                "error": result["error"],
                                "accepted": accepted_count,
                                "failed": failed_count,
                                "suppressed": suppressed_count,
                                "total": full_total
                            })

                            if result.get("temporary") or result.get("fatal"):
                                stopped = True

                if stopped:
                    reason = (
                        "Gmail authentication failed. Check the App Password."
                        if any(r.get("fatal") for r in batch_results)
                        else "Gmail temporarily rejected a message. Sending stopped."
                    )

                    yield ndjson({
                        "type": "stopped",
                        "reason": reason,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": suppressed_count
                    })
                    break

            except Exception:
                logger.exception("Batch processing failed.")
                yield ndjson({
                    "type": "fatal",
                    "error": "Server error while processing this batch. Check Vercel Runtime Logs.",
                    "accepted": accepted_count,
                    "failed": failed_count,
                    "suppressed": suppressed_count
                })
                return

            if (
                batch_start + MAX_PARALLEL_SENDS < len(recipients)
                and SEND_DELAY_SECONDS
            ):
                time.sleep(SEND_DELAY_SECONDS)

        yield ndjson({
            "type": "complete",
            "ok": True,
            "accepted": accepted_count,
            "failed": failed_count,
            "suppressed": suppressed_count,
            "sent": sent_recipients,
            "failed_recipients": failed_recipients,
            "stopped": stopped,
            "parallel": MAX_PARALLEL_SENDS,
            "message": (
                "SMTP processing completed. Inbox placement is not confirmed."
            )
        })

    response = Response(
        generate(),
        mimetype="application/x-ndjson"
    )

    response.headers["Cache-Control"] = "no-cache, no-store, no-transform"
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(HTTPException)
def handle_http_error(error):
    if request.path == "/send":
        return json_error(error.description, error.code or 500)
    return error


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    logger.exception("Unhandled Flask error.")

    if request.path == "/send":
        return json_error(
            "Server error while preparing the send request. "
            "Check Vercel Runtime Logs.",
            500
        )

    return "Internal server error. Check Vercel Runtime Logs.", 500


# Vercel Python runtime entry point
handler = app
