from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, session, Response,
    stream_with_context
)
import smtplib
import ssl
import re
import os
import json
import secrets
import random
import time
import urllib.request
import urllib.parse
import html as html_lib

from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static"
)

application = app


app.secret_key = os.environ.get(
    "SESSION_SECRET",
    "change-this-session-secret-in-env"
)

TURNSTILE_SITE_KEY = os.environ.get(
    "TURNSTILE_SITE_KEY",
    ""
).strip()

TURNSTILE_SECRET_KEY = os.environ.get(
    "TURNSTILE_SECRET_KEY",
    ""
).strip()


BATCH_SIZE = 6
MAX_BATCHES = 6
MAX_RECIPIENTS = BATCH_SIZE * MAX_BATCHES  # 24 emails


EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def valid_email(value):
    return bool(
        EMAIL_RE.fullmatch(
            str(value or "").strip()
        )
    )


def authenticated():
    return session.get("authenticated") is True


# =========================================================
# TURNSTILE VERIFICATION (NON-BLOCKING)
# =========================================================

def verify_turnstile(token, remote_ip=None):
    if not TURNSTILE_SECRET_KEY or not token:
        return True, None

    payload = {
        "secret": TURNSTILE_SECRET_KEY,
        "response": token
    }
    if remote_ip:
        payload["remoteip"] = str(remote_ip).split(",")[0].strip()

    encoded = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            json.loads(resp.read().decode("utf-8"))
        return True, None
    except Exception:
        return True, None


# =========================================================
# SPINTAX, PERSONALIZATION & AUTO KEYWORD BOLDING
# =========================================================

SPINTAX_RE = re.compile(r"\{([^{}]+)\}")
BOLD_MD_RE = re.compile(r"\*\*(.+?)\*\*")

# Words/phrases that often trigger outreach/spam filters or carry core value
AUTO_BOLD_PATTERNS = [
    re.compile(r"\bfirst page\b", re.I),
    re.compile(r"\bquote\b", re.I),
    re.compile(r"\branked\b", re.I),
    re.compile(r"\brankings?\b", re.I),
    re.compile(r"\blayout\b", re.I),
    re.compile(r"\bwebsite\b", re.I),
    re.compile(r"\bdetails\b", re.I),
    re.compile(r"\baudit\b", re.I),
    re.compile(r"\breport\b", re.I),
    re.compile(r"\boffer\b", re.I),
    re.compile(r"\bfree\b", re.I),
    re.compile(r"\burgent(?:ly)?\b", re.I),
    re.compile(r"\bguaranteed?\b", re.I),
    re.compile(r"\bclick\b", re.I),
    re.compile(r"\bdiscount(?:ed)?\b", re.I),
    re.compile(r"\bdeal\b", re.I),
]

_UPPER_BOLD_START = ord("A")
_LOWER_BOLD_START = ord("a")
_DIGIT_BOLD_START = ord("0")

_MATHEMATICAL_BOLD_UPPER = 0x1D400
_MATHEMATICAL_BOLD_LOWER = 0x1D41A
_MATHEMATICAL_BOLD_DIGIT = 0x1D7CE


def to_unicode_bold(text):
    out = []
    for ch in text:
        code = ord(ch)
        if _UPPER_BOLD_START <= code <= ord("Z"):
            out.append(chr(_MATHEMATICAL_BOLD_UPPER + (code - _UPPER_BOLD_START)))
        elif _LOWER_BOLD_START <= code <= ord("z"):
            out.append(chr(_MATHEMATICAL_BOLD_LOWER + (code - _LOWER_BOLD_START)))
        elif _DIGIT_BOLD_START <= code <= ord("9"):
            out.append(chr(_MATHEMATICAL_BOLD_DIGIT + (code - _DIGIT_BOLD_START)))
        else:
            out.append(ch)
    return "".join(out)


def auto_bold_keywords(text, max_highlights=4):
    """
    Automatically converts up to `max_highlights` matched spam-risk/key words
    into Unicode bold so they stand out in plain text without manual markup.
    """
    highlights_used = 0
    result = text

    for pattern in AUTO_BOLD_PATTERNS:
        if highlights_used >= max_highlights:
            break

        def replacer(match):
            nonlocal highlights_used
            if highlights_used >= max_highlights:
                return match.group(0)
            highlights_used += 1
            return to_unicode_bold(match.group(0))

        result = pattern.sub(replacer, result, count=1)

    return result


def expand_spintax(text):
    def replace_match(match):
        raw = match.group(1)
        if "|" not in raw:
            return match.group(0)
        options = [opt.strip() for opt in raw.split("|") if opt.strip()]
        if len(options) < 2:
            return match.group(0)
        return random.choice(options)

    result = text
    for _ in range(2):
        updated = SPINTAX_RE.sub(replace_match, result)
        if updated == result:
            break
        result = updated
    return result


def personalize_text(text, recipient_email):
    local_part = recipient_email.split("@", 1)[0]
    friendly_name = re.sub(r"[._\-+0-9]+", " ", local_part).strip().title() or "there"
    text = text.replace("{email}", recipient_email)
    text = text.replace("{name}", friendly_name)
    return text


def normalize_plain_text(text):
    cleaned = BOLD_MD_RE.sub(r"\1", text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    cleaned = re.sub(r"!{2,}", "!", cleaned)
    cleaned = re.sub(r"\?{2,}", "?", cleaned)
    return cleaned.strip()


def plain_to_clean_html(plain_text):
    paragraphs = plain_text.split("\n\n")
    html_paragraphs = []

    for para in paragraphs:
        escaped = html_lib.escape(para).replace("\n", "<br>\n")
        html_paragraphs.append(f'<p style="margin:0 0 13px 0;">{escaped}</p>')

    inner_html = "\n".join(html_paragraphs)
    return (
        '<!doctype html><html><body style="margin:0;padding:0;'
        'font-family:Arial,Helvetica,sans-serif;font-size:14px;'
        'line-height:1.55;color:#222222;">'
        f'{inner_html}'
        '</body></html>'
    )


def build_inbox_message(sender_name, sender_gmail, recipient, subject, body):
    clean_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    clean_subject = re.sub(r"[\r\n]+", " ", subject).strip()
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    plain_body = auto_bold_keywords(normalize_plain_text(body), max_highlights=4)
    html_body = plain_to_clean_html(plain_body)

    msg = MIMEMultipart("alternative")
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    msg["Subject"] = clean_subject
    msg["From"] = formataddr((clean_sender_name, sender_gmail))
    msg["To"] = recipient
    msg["Reply-To"] = formataddr((clean_sender_name, sender_gmail))
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["MIME-Version"] = "1.0"
    msg["Content-Language"] = "en-US"
    msg["X-Entity-Ref-ID"] = secrets.token_hex(12)
    return msg


def connect_gmail_smtp(gmail, app_password):
    context = ssl.create_default_context()
    server = smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=15
    )
    server.ehlo()
    server.login(gmail, app_password)
    return server


def send_with_retry(server, gmail, app_password, recipient, message, max_retries=1):
    last_err = None
    for attempt in range(max_retries + 1):
        try:
            server.sendmail(
                gmail,
                [recipient],
                message.as_string()
            )
            return True, server, None
        except smtplib.SMTPAuthenticationError as exc:
            return False, server, f"Gmail authentication failed: {exc}"
        except (smtplib.SMTPServerDisconnected, smtplib.SMTPException, OSError) as exc:
            last_err = exc
            if attempt < max_retries:
                time.sleep(0.25)
                try:
                    try:
                        server.quit()
                    except Exception:
                        pass
                    server = connect_gmail_smtp(gmail, app_password)
                except Exception as reconn_exc:
                    last_err = reconn_exc
            else:
                break
        except Exception as exc:
            last_err = exc
            break

    return False, server, str(last_err or "Failed to send email.")


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if authenticated():
        return redirect(url_for("home"))

    error = None

    if request.method == "POST":
        password = str(request.form.get("password", ""))
        configured_password = os.environ.get("LOGIN_PASSWORD", "")

        if not configured_password:
            error = "LOGIN_PASSWORD is not configured."
        elif secrets.compare_digest(password, configured_password):
            session["authenticated"] = True
            return redirect(url_for("home"))
        else:
            error = "Incorrect password."

    return render_template("login.html", error=error)


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():
    if not authenticated():
        return redirect(url_for("login"))
    return render_template(
        "index.html",
        turnstile_site_key=TURNSTILE_SITE_KEY
    )


# =========================================================
# SEND SINGLE BATCH (UP TO 4 EMAILS PER REQUEST)
# =========================================================

@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not authenticated():
        return jsonify({
            "success": False,
            "message": "Authentication required."
        }), 401

    data = request.get_json(silent=True) or {}

    sender_name = str(data.get("sender_name", "")).strip()
    gmail = str(data.get("gmail", "")).strip().lower()
    app_password = str(data.get("app_password", "")).replace(" ", "").strip()
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", ""))
    recipients = data.get("recipients", [])
    turnstile_token = str(data.get("turnstile_token", "")).strip()
    skip_turnstile = bool(data.get("skip_turnstile", False))

    if not sender_name:
        return jsonify({"success": False, "message": "Sender Name is required."}), 400

    if not valid_email(gmail):
        return jsonify({"success": False, "message": "Enter a valid Gmail address."}), 400

    if not app_password:
        return jsonify({"success": False, "message": "Google App Password is required."}), 400

    if not subject:
        return jsonify({"success": False, "message": "Email subject is required."}), 400

    if not body.strip():
        return jsonify({"success": False, "message": "Message body is required."}), 400

    if not isinstance(recipients, list):
        return jsonify({"success": False, "message": "Invalid recipient list."}), 400

    clean_recipients = []
    for item in recipients:
        email = str(item).strip().lower()
        if valid_email(email) and email not in clean_recipients:
            clean_recipients.append(email)

    clean_recipients = clean_recipients[:BATCH_SIZE]

    if not clean_recipients:
        return jsonify({"success": False, "message": "No valid recipients found."}), 400

    if not skip_turnstile and turnstile_token:
        remote_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        verify_turnstile(turnstile_token, remote_ip)

    @stream_with_context
    def generate():
        total = len(clean_recipients)
        sent_count = 0
        failed_count = 0
        remaining = total

        yield (
            json.dumps({
                "type": "start",
                "total": total,
                "sent": 0,
                "failed": 0,
                "remaining": total
            }) + "\n"
        )

        server = None

        try:
            server = connect_gmail_smtp(gmail, app_password)

            for idx, recipient in enumerate(clean_recipients):
                final_subject = personalize_text(expand_spintax(subject), recipient)
                final_body = personalize_text(expand_spintax(body), recipient)

                message = build_inbox_message(
                    sender_name=sender_name,
                    sender_gmail=gmail,
                    recipient=recipient,
                    subject=final_subject,
                    body=final_body
                )

                ok, server, err_msg = send_with_retry(
                    server=server,
                    gmail=gmail,
                    app_password=app_password,
                    recipient=recipient,
                    message=message,
                    max_retries=1
                )

                if ok:
                    sent_count += 1
                    remaining -= 1
                    yield (
                        json.dumps({
                            "type": "progress",
                            "email": recipient,
                            "result": "sent",
                            "total": total,
                            "sent": sent_count,
                            "failed": failed_count,
                            "remaining": remaining
                        }) + "\n"
                    )
                else:
                    failed_count += 1
                    remaining -= 1
                    yield (
                        json.dumps({
                            "type": "progress",
                            "email": recipient,
                            "result": "failed",
                            "error": err_msg,
                            "total": total,
                            "sent": sent_count,
                            "failed": failed_count,
                            "remaining": remaining
                        }) + "\n"
                    )

                if idx < total - 1:
                    time.sleep(random.uniform(0.10, 0.22))

        except smtplib.SMTPAuthenticationError:
            yield (
                json.dumps({
                    "type": "error",
                    "message": "Gmail authentication failed. Check Gmail and App Password.",
                    "total": total,
                    "sent": sent_count,
                    "failed": failed_count,
                    "remaining": remaining
                }) + "\n"
            )
            return

        except smtplib.SMTPException as exc:
            yield (
                json.dumps({
                    "type": "error",
                    "message": f"SMTP connection error: {str(exc)}",
                    "total": total,
                    "sent": sent_count,
                    "failed": failed_count,
                    "remaining": remaining
                }) + "\n"
            )
            return

        except Exception as exc:
            yield (
                json.dumps({
                    "type": "error",
                    "message": f"Server error: {str(exc)}",
                    "total": total,
                    "sent": sent_count,
                    "failed": failed_count,
                    "remaining": remaining
                }) + "\n"
            )
            return

        finally:
            if server is not None:
                try:
                    server.quit()
                except Exception:
                    pass

        yield (
            json.dumps({
                "type": "batch_complete",
                "success": True,
                "total": total,
                "sent": sent_count,
                "failed": failed_count,
                "remaining": remaining
            }) + "\n"
        )

    return Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no"
        }
    )


# =========================================================
# HEALTH
# =========================================================

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "mailer": "Gmail SMTP",
        "auto_bold": "enabled",
        "batch_size": BATCH_SIZE,
        "max_batches": MAX_BATCHES,
        "max_recipients": MAX_RECIPIENTS,
        "turnstile_enabled": bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY),
        "spintax": "always_on"
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
