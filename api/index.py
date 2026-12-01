
import os
import re
import json
import time
import ssl
import secrets
import smtplib
import logging

from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, parseaddr

from flask import (
    Flask, request, session, redirect,
    url_for, render_template, jsonify, Response,
    stream_with_context
)
from werkzeug.security import check_password_hash


# ==================================================
# APP CONFIGURATION
# ==================================================

app = Flask(__name__)

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

# Do not crash the whole Vercel function during import
# when environment variables have not yet been configured.
# Login is disabled until a persistent SESSION_SECRET is set.
app.secret_key = SESSION_SECRET or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1024 * 1024
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ==================================================
# SMTP SETTINGS
# ==================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
SEND_DELAY_SECONDS = max(
    0.0, min(float(os.getenv("SEND_DELAY_SECONDS", "3")), 30.0)
)

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

SUPPRESSED_EMAILS = {
    item.strip().lower()
    for item in os.getenv("SUPPRESSED_EMAILS", "").split(",")
    if item.strip()
}


# ==================================================
# BASIC HELPERS
# ==================================================

def configuration_ready():
    return (
        bool(SESSION_SECRET)
        and len(SESSION_SECRET) >= 32
        and bool(LOGIN_PASSWORD)
    )


def login_page(error=""):
    # Inline login template: does not depend on login.html existing.
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Secure Login</title>
      <style>
        * { box-sizing: border-box; }
        body {
          margin: 0; min-height: 100vh; display: grid;
          place-items: center; background: #0b1020;
          color: #edf2ff; font-family: Arial, sans-serif;
          padding: 20px;
        }
        .card {
          width: 100%; max-width: 390px; padding: 28px;
          border: 1px solid #293650; border-radius: 15px;
          background: #121a2d;
        }
        h2 { margin-top: 0; }
        p { color: #9ba9c3; line-height: 1.5; font-size: 13px; }
        input {
          width: 100%; padding: 13px; margin: 12px 0;
          border-radius: 8px; border: 1px solid #293650;
          background: #182238; color: white;
        }
        button {
          width: 100%; padding: 13px; border: 0;
          border-radius: 8px; background: #6d8cff;
          color: white; font-weight: bold; cursor: pointer;
        }
        .error { color: #ff7585; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>Secure Dashboard Login</h2>
        <p>Enter your dashboard password to continue.</p>
        <div class="error">""" + error + """</div>
        <form method="POST" action="/login">
          <input type="password" name="password"
                 placeholder="Dashboard password"
                 autocomplete="current-password" required>
          <button type="submit">Login</button>
        </form>
      </div>
    </body>
    </html>
    """


def is_logged_in():
    return session.get("authenticated") is True


def make_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def check_csrf(token):
    saved = session.get("csrf_token", "")
    return (
        bool(saved)
        and bool(token)
        and secrets.compare_digest(saved, token)
    )


def valid_email(address):
    address = (address or "").strip()

    if len(address) > 254:
        return False

    display_name, parsed = parseaddr(address)

    return (
        not display_name
        and parsed == address
        and bool(EMAIL_RE.fullmatch(address))
    )


def parse_recipients(raw):
    addresses = []
    seen = set()

    raw = (raw or "").replace(",", "\n").replace(";", "\n")

    for line in raw.splitlines():
        address = line.strip()

        if not address:
            continue

        if not valid_email(address):
            raise ValueError(
                "Invalid email address: " + address[:100]
            )

        normalized = address.lower()

        if normalized in seen:
            continue

        seen.add(normalized)

        if normalized in SUPPRESSED_EMAILS:
            continue

        addresses.append(address)

    if not addresses:
        raise ValueError(
            "No valid recipients found. Check your recipient list."
        )

    if len(addresses) > MAX_RECIPIENTS:
        raise ValueError(
            f"Maximum {MAX_RECIPIENTS} recipients are allowed."
        )

    return addresses


def personalize(body, recipient):
    local_part = recipient.split("@", 1)[0]
    clean_name = re.sub(r"[._+-]+", " ", local_part).strip()
    first_name = (clean_name.split() or ["there"])[0].capitalize()

    values = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": first_name,
        "{{email}}": recipient,
        "{{ref_code}}": ""
    }

    for key, value in values.items():
        body = body.replace(key, value)

    return body


def build_message(sender_name, sender_email, recipient, subject, body):
    message = EmailMessage()

    message["From"] = formataddr((sender_name, sender_email))
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = datetime.now(timezone.utc)
    message["Message-ID"] = make_msgid()

    message.set_content(personalize(body, recipient))

    return message


def event_line(event, **data):
    return json.dumps(
        {"event": event, **data},
        ensure_ascii=False
    ) + "\n"


# ==================================================
# SECURITY HEADERS
# ==================================================

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# ==================================================
# HOME
# ==================================================

@app.route("/", methods=["GET"])
def index():
    if not configuration_ready():
        return (
            "Server configuration incomplete. Set SESSION_SECRET "
            "(minimum 32 characters) and LOGIN_PASSWORD in Vercel, "
            "then redeploy.",
            503
        )

    if not is_logged_in():
        return redirect(url_for("login"))

    try:
        return render_template(
            "index.html",
            csrf_token=make_csrf_token()
        )
    except Exception:
        logger.exception("Could not render templates/index.html")
        return (
            "Dashboard template error. Check that "
            "templates/index.html exists in your project.",
            500
        )


# ==================================================
# LOGIN / LOGOUT
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if not configuration_ready():
        return (
            login_page(
                "Server setup incomplete. Add SESSION_SECRET "
                "(32+ characters) and LOGIN_PASSWORD in Vercel "
                "Environment Variables, then redeploy."
            ),
            503
        )

    if request.method == "GET":
        if is_logged_in():
            return redirect(url_for("index"))
        return login_page()

    password = request.form.get("password", "")

    try:
        if LOGIN_PASSWORD.startswith(("pbkdf2:", "scrypt:")):
            valid = check_password_hash(LOGIN_PASSWORD, password)
        else:
            valid = secrets.compare_digest(password, LOGIN_PASSWORD)
    except (ValueError, TypeError):
        valid = False

    if valid:
        session.clear()
        session["authenticated"] = True
        session.permanent = True
        make_csrf_token()
        return redirect(url_for("index"))

    return login_page("Incorrect password."), 401


@app.route("/logout", methods=["POST"])
def logout():
    if not is_logged_in():
        return redirect(url_for("login"))

    if not check_csrf(request.form.get("csrf_token", "")):
        return "Invalid security token.", 400

    session.clear()
    return redirect(url_for("login"))


# ==================================================
# HEALTH CHECK
# ==================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "email-dashboard",
        "configuration_ready": configuration_ready()
    })


# ==================================================
# SEND EMAILS
# ==================================================

@app.route("/send", methods=["POST"])
def send():
    if not configuration_ready():
        return jsonify({
            "ok": False,
            "error": "Server configuration is incomplete."
        }), 503

    if not is_logged_in():
        return jsonify({
            "ok": False,
            "error": "Please log in again."
        }), 401

    if not check_csrf(request.form.get("csrf_token", "")):
        return jsonify({
            "ok": False,
            "error": "Security token expired. Refresh the page."
        }), 400

    sender_name = request.form.get("sender_name", "").strip()
    sender_email = request.form.get("sender_email", "").strip().lower()
    app_password = request.form.get("app_password", "").replace(" ", "")
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "").strip()
    raw_recipients = request.form.get("recipients", "")
    consent = request.form.get("consent", "").strip().lower()

    if consent not in ("yes", "on", "true", "1"):
        return jsonify({
            "ok": False,
            "error": "Confirm that all recipients have consented."
        }), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({
            "ok": False,
            "error": "Enter a valid sender name."
        }), 400

    if not valid_email(sender_email):
        return jsonify({
            "ok": False,
            "error": "Enter a valid Gmail address."
        }), 400

    if not sender_email.endswith(("@gmail.com", "@googlemail.com")):
        return jsonify({
            "ok": False,
            "error": "This version supports personal Gmail accounts."
        }), 400

    if not app_password or len(app_password) < 12:
        return jsonify({
            "ok": False,
            "error": "Enter your Gmail App Password."
        }), 400

    if not subject or len(subject) > 200:
        return jsonify({
            "ok": False,
            "error": "Enter a subject up to 200 characters."
        }), 400

    if not body or len(body) > 50000:
        return jsonify({
            "ok": False,
            "error": "Enter a message up to 50,000 characters."
        }), 400

    try:
        recipients = parse_recipients(raw_recipients)
    except ValueError as exc:
        return jsonify({
            "ok": False,
            "error": str(exc)
        }), 400

    total = len(recipients)

    @stream_with_context
    def generate():
        sent = 0
        failed = 0
        server = None

        yield event_line(
            "start",
            total=total,
            message="Connecting securely to Gmail..."
        )

        try:
            context = ssl.create_default_context()

            server = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                timeout=SMTP_TIMEOUT,
                context=context
            )

            server.login(sender_email, app_password)

            yield event_line(
                "connected",
                message="Gmail connection successful."
            )

            for index, recipient in enumerate(recipients, start=1):
                try:
                    message = build_message(
                        sender_name,
                        sender_email,
                        recipient,
                        subject,
                        body
                    )

                    refused = server.send_message(
                        message,
                        from_addr=sender_email,
                        to_addrs=[recipient]
                    )

                    if refused:
                        failed += 1
                        yield event_line(
                            "progress",
                            current=index,
                            total=total,
                            sent=sent,
                            failed=failed,
                            recipient=recipient,
                            status="rejected"
                        )
                    else:
                        sent += 1
                        yield event_line(
                            "progress",
                            current=index,
                            total=total,
                            sent=sent,
                            failed=failed,
                            recipient=recipient,
                            status="accepted_by_gmail"
                        )

                except smtplib.SMTPAuthenticationError:
                    failed += 1
                    yield event_line(
                        "error",
                        message=(
                            "Gmail authentication failed. "
                            "Check your App Password."
                        )
                    )
                    break

                except smtplib.SMTPRecipientsRefused:
                    failed += 1
                    yield event_line(
                        "progress",
                        current=index,
                        total=total,
                        sent=sent,
                        failed=failed,
                        recipient=recipient,
                        status="recipient_refused"
                    )

                except (smtplib.SMTPException, OSError) as exc:
                    failed += 1
                    logger.exception("SMTP send failed")

                    yield event_line(
                        "progress",
                        current=index,
                        total=total,
                        sent=sent,
                        failed=failed,
                        recipient=recipient,
                        status="smtp_error",
                        error=str(exc)[:200]
                    )

                    # Stop if SMTP connection has a problem.
                    break

                if index < total and SEND_DELAY_SECONDS:
                    time.sleep(SEND_DELAY_SECONDS)

            yield event_line(
                "complete",
                total=total,
                sent=sent,
                failed=failed,
                message=(
                    "Sending process finished. "
                    "Gmail acceptance does not confirm Inbox placement."
                )
            )

        except smtplib.SMTPAuthenticationError:
            yield event_line(
                "error",
                message=(
                    "Gmail login failed. Check 2-Step Verification "
                    "and your Gmail App Password."
                )
            )

        except (smtplib.SMTPException, OSError) as exc:
            logger.exception("Gmail connection failed")
            yield event_line(
                "error",
                message="Gmail SMTP connection failed: " + str(exc)[:200]
            )

        except Exception:
            logger.exception("Unexpected email sending error")
            yield event_line(
                "error",
                message="Unexpected server error. Check Vercel Runtime Logs."
            )

        finally:
            if server is not None:
                try:
                    server.quit()
                except Exception:
                    try:
                        server.close()
                    except Exception:
                        pass

    return Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no"
        }
    )


# Vercel discovers the top-level Flask WSGI app.
