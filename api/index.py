
import os
import re
import json
import time
import secrets
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, parseaddr

from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, Response, stream_with_context
)
from werkzeug.security import check_password_hash


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

SESSION_SECRET = os.getenv("SESSION_SECRET", "")
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

if len(SESSION_SECRET) < 32:
    raise RuntimeError("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    raise RuntimeError("LOGIN_PASSWORD environment variable is required.")

app.secret_key = SESSION_SECRET

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
SEND_DELAY_SECONDS = max(
    0.0, float(os.getenv("SEND_DELAY_SECONDS", "3"))
)

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

SUPPRESSED_EMAILS = {
    x.strip().lower()
    for x in os.getenv("SUPPRESSED_EMAILS", "").split(",")
    if x.strip()
}


# --------------------------------------------------
# SECURITY HEADERS
# --------------------------------------------------

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def logged_in():
    return session.get("authenticated") is True


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_valid(token):
    expected = session.get("csrf_token", "")
    return (
        bool(expected)
        and bool(token)
        and secrets.compare_digest(expected, token)
    )


def valid_email(value):
    value = (value or "").strip()
    if len(value) > 254:
        return False
    parsed_name, parsed_email = parseaddr(value)
    return (
        not parsed_name
        and parsed_email == value
        and bool(EMAIL_RE.fullmatch(value))
    )


def parse_recipients(raw):
    found = []
    seen = set()

    for line in (raw or "").replace(",", "\n").replace(";", "\n").splitlines():
        address = line.strip()

        if not address:
            continue

        if not valid_email(address):
            raise ValueError(f"Invalid email address: {address[:100]}")

        normalized = address.lower()

        if normalized in seen:
            continue

        if normalized in SUPPRESSED_EMAILS:
            continue

        seen.add(normalized)
        found.append(address)

    if not found:
        raise ValueError("No valid, non-suppressed recipients were supplied.")

    if len(found) > MAX_RECIPIENTS:
        raise ValueError(f"Maximum {MAX_RECIPIENTS} recipients are allowed.")

    return found


def personalize(text, recipient):
    local_part = recipient.split("@", 1)[0]
    display_name = re.sub(r"[._+-]+", " ", local_part).strip() or "there"
    first_name = display_name.split()[0].capitalize()

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": first_name,
        "{{email}}": recipient,
        "{{ref_code}}": "",
    }

    for key, value in replacements.items():
        text = text.replace(key, value)

    return text


def make_message(sender_name, sender_email, recipient, subject, body):
    msg = EmailMessage()

    msg["From"] = formataddr((sender_name, sender_email))
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = datetime.now(timezone.utc)
    msg["Message-ID"] = make_msgid()

    msg.set_content(personalize(body, recipient))
    return msg


def stream_event(event, **data):
    payload = {"event": event, **data}
    return json.dumps(payload, ensure_ascii=False) + "\n"


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        password = request.form.get("password", "")

        # Supports either a Werkzeug password hash or a plain
        # environment password. Prefer a password hash in production.
        if LOGIN_PASSWORD.startswith(("pbkdf2:", "scrypt:")):
            valid = check_password_hash(LOGIN_PASSWORD, password)
        else:
            valid = secrets.compare_digest(password, LOGIN_PASSWORD)

        if valid:
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            get_csrf_token()
            return redirect(url_for("index"))

        return render_template(
            "login.html",
            error="Incorrect password"
        ), 401

    if logged_in():
        return redirect(url_for("index"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    if not logged_in():
        return redirect(url_for("login"))

    if not csrf_valid(request.form.get("csrf_token", "")):
        return "Invalid security token", 400

    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    if not logged_in():
        return redirect(url_for("login"))

    return render_template(
        "index.html",
        csrf_token=get_csrf_token()
    )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "email-sender",
        "smtp_host": SMTP_HOST
    })


# --------------------------------------------------
# SEND EMAILS
# --------------------------------------------------

@app.route("/send", methods=["POST"])
def send():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please log in again."}), 401

    if not csrf_valid(request.form.get("csrf_token", "")):
        return jsonify({"ok": False, "error": "Security token expired. Refresh the page."}), 400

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
            "error": "Confirm that every recipient has agreed to receive this email."
        }), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({"ok": False, "error": "Enter a valid sender name."}), 400

    if not valid_email(sender_email):
        return jsonify({"ok": False, "error": "Enter a valid Gmail address."}), 400

    if not sender_email.endswith(("@gmail.com", "@googlemail.com")):
        return jsonify({
            "ok": False,
            "error": "This version is configured for personal Gmail accounts."
        }), 400

    if not app_password or len(app_password) < 12:
        return jsonify({
            "ok": False,
            "error": "Enter your Gmail App Password."
        }), 400

    if not subject or len(subject) > 200:
        return jsonify({"ok": False, "error": "Enter a subject (maximum 200 characters)."}), 400

    if not body or len(body) > 50000:
        return jsonify({"ok": False, "error": "Enter a message (maximum 50,000 characters)."}), 400

    try:
        recipients = parse_recipients(raw_recipients)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    # Capture values before streaming; do not store credentials in session.
    total = len(recipients)

    @stream_with_context
    def generate():
        sent = 0
        failed = 0
        server = None

        yield stream_event(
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

            yield stream_event(
                "connected",
                message="Gmail connection successful."
            )

            for index, recipient in enumerate(recipients, start=1):
                try:
                    message = make_message(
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
                        yield stream_event(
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
                        yield stream_event(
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
                    yield stream_event(
                        "error",
                        message="Gmail authentication failed. Check your App Password."
                    )
                    break

                except smtplib.SMTPRecipientsRefused:
                    failed += 1
                    yield stream_event(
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
                    yield stream_event(
                        "progress",
                        current=index,
                        total=total,
                        sent=sent,
                        failed=failed,
                        recipient=recipient,
                        status="smtp_error",
                        error=str(exc)[:250]
                    )

                    # Stop on connection-level failures; do not retry
                    # repeatedly or attempt to evade Gmail's limits.
                    break

                if index < total and SEND_DELAY_SECONDS > 0:
                    time.sleep(SEND_DELAY_SECONDS)

            yield stream_event(
                "complete",
                total=total,
                sent=sent,
                failed=failed,
                message="Sending process finished. Gmail acceptance is not an Inbox-delivery confirmation."
            )

        except smtplib.SMTPAuthenticationError:
            yield stream_event(
                "error",
                message="Gmail login failed. Enable 2-Step Verification and create a new App Password."
            )

        except (smtplib.SMTPException, OSError) as exc:
            yield stream_event(
                "error",
                message=f"Gmail SMTP connection failed: {str(exc)[:250]}"
            )

        except Exception:
            yield stream_event(
                "error",
                message="Unexpected sending error. Check Vercel function logs."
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


# Vercel Python entry point
handler = app
