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


_secret = os.environ.get("SESSION_SECRET", "").strip()
app.secret_key = _secret if _secret else "vercel-fallback-session-secret-key"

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
PARALLEL_WORKERS = 3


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
    try:
        return session.get("authenticated") is True
    except Exception:
        return False


def get_login_password():
    env_pw = os.environ.get("LOGIN_PASSWORD", "").strip()
    return env_pw if env_pw else "admin123"


def fallback_login_html(error=None):
    err_block = (
        f'<div style="background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;'
        f'padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13.5px;">'
        f'{html_lib.escape(str(error))}</div>'
        if error else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Login - Secure Mail Console</title>
  <style>
    * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }}
    body {{ margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f3f4f6; padding: 16px; }}
    .box {{ width: 100%; max-width: 380px; background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 26px; box-shadow: 0 8px 24px rgba(0,0,0,0.06); }}
    h2 {{ margin: 0 0 6px; font-size: 20px; color: #111827; }}
    p {{ margin: 0 0 18px; font-size: 13px; color: #6b7280; }}
    label {{ display: block; font-size: 13px; font-weight: 600; color: #374151; margin-bottom: 6px; }}
    input {{ width: 100%; padding: 10px 12px; border: 1px solid #d1d5db; border-radius: 8px; font-size: 14px; margin-bottom: 14px; }}
    button {{ width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #16a34a; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer; }}
    button:hover {{ background: #15803d; }}
  </style>
</head>
<body>
  <form class="box" method="post" action="/login">
    <h2>Secure Mail Console</h2>
    <p>Enter your access password to continue</p>
    {err_block}
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
    <button type="submit">Sign In</button>
  </form>
</body>
</html>"""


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
# EXACT WORD PRESERVATION + CLEAN INBOX STYLE
# =========================================================

def normalize_line_endings(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")


def exact_text_to_clean_html(exact_body):
    # Keeps every single word unchanged while giving clean, natural email typography
    paragraphs = exact_body.split("\n\n")
    blocks = []

    for para in paragraphs:
        lines = para.split("\n")
        escaped_lines = [html_lib.escape(line) for line in lines]
        rendered_para = "<br>\n".join(escaped_lines)
        blocks.append(
            f'<p style="margin:0 0 12px 0;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,Arial,sans-serif;'
            f'font-size:14px;line-height:1.55;color:#202124;">{rendered_para}</p>'
        )

    return (
        '<!doctype html><html><body style="margin:0;padding:0;background-color:#ffffff;">'
        f'{"".join(blocks)}'
        '</body></html>'
    )


def build_inbox_message(sender_name, sender_gmail, recipient, subject, body):
    exact_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    exact_subject = re.sub(r"[\r\n]+", " ", subject).strip()
    exact_body = normalize_line_endings(body)
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    clean_html = exact_text_to_clean_html(exact_body)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = exact_subject
    msg["From"] = formataddr((exact_sender_name, sender_gmail))
    msg["To"] = recipient
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["MIME-Version"] = "1.0"

    msg.attach(MIMEText(exact_body, "plain", "utf-8"))
    msg.attach(MIMEText(clean_html, "html", "utf-8"))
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


def send_worker_chunk(gmail, app_password, sender_name, subject, body, chunk_recipients):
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
                body=body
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
    try:
        if authenticated():
            return redirect(url_for("home"))

        error = None

        if request.method == "POST":
            password = str(request.form.get("password", ""))
            configured_password = get_login_password()

            if secrets.compare_digest(password, configured_password):
                session["authenticated"] = True
                return redirect(url_for("home"))
            else:
                error = "Incorrect password."

        login_template_path = BASE_DIR / "templates" / "login.html"
        if login_template_path.exists():
            return render_template("login.html", error=error)

        return Response(fallback_login_html(error), content_type="text/html; charset=utf-8")
    except Exception:
        return Response(fallback_login_html("Please enter your password."), content_type="text/html; charset=utf-8")


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():
    try:
        session.clear()
    except Exception:
        pass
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
        "mode": "exact_words_clean_inbox_style",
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
