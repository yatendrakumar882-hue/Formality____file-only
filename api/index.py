from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, session, Response,
    stream_with_context
)
from concurrent.futures import ThreadPoolExecutor, as_completed
import smtplib
import ssl
import re
import os
import json
import secrets
import random
import time
import html as html_lib
import urllib.request
import urllib.parse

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
MAX_BATCHES = 5
MAX_RECIPIENTS = BATCH_SIZE * MAX_BATCHES  # 30 emails
PARALLEL_WORKERS = 4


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
# EXACT TEMPLATE PRESERVATION + UNIQUE REFERENCE CODE
# =========================================================

def generate_ref_code():
    return f"Reference: #REF-{secrets.token_hex(4).upper()}"


def normalize_line_endings(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def plain_to_styled_html(exact_body, ref_line):
    paragraphs = exact_body.split("\n\n")
    html_blocks = []

    for para in paragraphs:
        escaped = html_lib.escape(para).replace("\n", "<br>\n")
        html_blocks.append(f'<p style="margin:0 0 14px 0;">{escaped}</p>')

    html_blocks.append(
        f'<p style="margin:18px 0 0 0;font-size:12px;color:#6b7280;">'
        f'{html_lib.escape(ref_line)}'
        f'</p>'
    )

    inner = "\n".join(html_blocks)
    return (
        '<!doctype html><html><body style="margin:0;padding:0;'
        'font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Arial,sans-serif;'
        'font-size:14.5px;line-height:1.6;color:#1f2937;">'
        f'{inner}'
        '</body></html>'
    )


def html_to_plain_fallback(html_content):
    text = re.sub(r"<\s*style[^>]*>.*?<\s*/\s*style\s*>", "", html_content, flags=re.I | re.S)
    text = re.sub(r"<\s*script[^>]*>.*?<\s*/\s*script\s*>", "", text, flags=re.I | re.S)
    text = re.sub(r"<\s*br\s*/?>", "\n", text, flags=re.I)
    text = re.sub(r"</\s*(p|div|li|h[1-6]|tr)\s*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    return normalize_line_endings(html_lib.unescape(text))


def append_ref_to_custom_html(html_content, ref_line):
    cleaned_html = html_content.strip()
    ref_block = (
        f'<p style="margin:18px 0 0 0;font-family:Arial,Helvetica,sans-serif;'
        f'font-size:12px;color:#6b7280;">{html_lib.escape(ref_line)}</p>'
    )
    if re.search(r"</\s*body\s*>", cleaned_html, flags=re.I):
        return re.sub(r"</\s*body\s*>", f"{ref_block}</body>", cleaned_html, count=1, flags=re.I)
    return f"{cleaned_html}\n{ref_block}"


def build_inbox_message(sender_name, sender_gmail, recipient, subject, body, is_html):
    # Preserve exact subject & body words without altering a single word
    exact_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    exact_subject = re.sub(r"[\r\n]+", " ", subject).strip()
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"
    ref_line = generate_ref_code()

    if is_html:
        plain_part_text = f"{html_to_plain_fallback(body)}\n\n{ref_line}"
        html_part_text = append_ref_to_custom_html(body, ref_line)

        msg = MIMEMultipart("alternative")
        msg.attach(MIMEText(plain_part_text, "plain", "utf-8"))
        msg.attach(MIMEText(html_part_text, "html", "utf-8"))
    else:
        exact_body = normalize_line_endings(body)
        plain_part_text = f"{exact_body}\n\n{ref_line}"

        msg = MIMEText(plain_part_text, "plain", "utf-8")

    msg["Subject"] = exact_subject
    msg["From"] = formataddr((exact_sender_name, sender_gmail))
    msg["To"] = recipient
    msg["Reply-To"] = formataddr((exact_sender_name, sender_gmail))
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["MIME-Version"] = "1.0"
    return msg


def connect_gmail_smtp(gmail, app_password):
    context = ssl.create_default_context()
    server = smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=12
    )
    server.ehlo()
    server.login(gmail, app_password)
    return server


def send_worker_chunk(gmail, app_password, sender_name, subject, body, is_html, chunk_recipients):
    results = []
    server = None

    try:
        server = connect_gmail_smtp(gmail, app_password)

        for idx, recipient in enumerate(chunk_recipients):
            message = build_inbox_message(
                sender_name=sender_name,
                sender_gmail=gmail,
                recipient=recipient,
                subject=subject,
                body=body,
                is_html=is_html
            )

            sent_ok = False
            err_text = None

            for attempt in range(3):
                try:
                    if server is None:
                        server = connect_gmail_smtp(gmail, app_password)
                    server.sendmail(gmail, [recipient], message.as_string())
                    sent_ok = True
                    err_text = None
                    break
                except smtplib.SMTPAuthenticationError as auth_exc:
                    err_text = f"AUTH_ERROR: {auth_exc}"
                    break
                except Exception as exc:
                    err_text = str(exc)
                    try:
                        if server is not None:
                            server.quit()
                    except Exception:
                        pass
                    server = None
                    if attempt < 2:
                        time.sleep(0.15)

            results.append((recipient, sent_ok, err_text))

            if err_text and err_text.startswith("AUTH_ERROR:"):
                for rem_recipient in chunk_recipients[idx + 1:]:
                    results.append((rem_recipient, False, err_text))
                break

            if idx < len(chunk_recipients) - 1:
                time.sleep(random.uniform(0.05, 0.12))

    except smtplib.SMTPAuthenticationError as auth_exc:
        for recipient in chunk_recipients:
            results.append((recipient, False, f"AUTH_ERROR: {auth_exc}"))
    except Exception as exc:
        for recipient in chunk_recipients:
            results.append((recipient, False, str(exc)))
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass

    return results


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
# SEND SINGLE BATCH (UP TO 6 EMAILS PER REQUEST, PARALLEL)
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
    is_html = bool(data.get("is_html", False))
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

        workers = min(PARALLEL_WORKERS, total)
        sub_chunks = [clean_recipients[i::workers] for i in range(workers)]

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(
                    send_worker_chunk,
                    gmail,
                    app_password,
                    sender_name,
                    subject,
                    body,
                    is_html,
                    sub_chunk
                )
                for sub_chunk in sub_chunks if sub_chunk
            ]

            for future in as_completed(futures):
                chunk_results = future.result()
                for recipient, ok, err_msg in chunk_results:
                    if err_msg and err_msg.startswith("AUTH_ERROR:"):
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
        "mode": "exact_template_with_unique_ref",
        "batch_size": BATCH_SIZE,
        "max_batches": MAX_BATCHES,
        "max_recipients": MAX_RECIPIENTS,
        "parallel_workers": PARALLEL_WORKERS
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
