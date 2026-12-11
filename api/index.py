from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, session, Response
)
import smtplib
import ssl
import re
import os
import secrets
import time
import html as html_lib
import urllib.request
import urllib.parse

from email.mime.text import MIMEText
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

# Secure cookie settings for HTTPS deployments like Vercel
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(
        os.environ.get("VERCEL", "") or os.environ.get("HTTPS_ONLY", "1") == "1"
    )
)

TURNSTILE_SITE_KEY = os.environ.get(
    "TURNSTILE_SITE_KEY",
    ""
).strip()

TURNSTILE_SECRET_KEY = os.environ.get(
    "TURNSTILE_SECRET_KEY",
    ""
).strip()


BATCH_SIZE = 5
MAX_BATCHES = 6
MAX_RECIPIENTS = BATCH_SIZE * MAX_BATCHES  # 30 emails
PER_EMAIL_PACE_SEC = 0.18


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
        with urllib.request.urlopen(req, timeout=2) as resp:
            resp.read()
        return True, None
    except Exception:
        return True, None


# =========================================================
# CLEAN PLAIN-TEXT MESSAGE (EXACT TEXT KEPT)
# =========================================================

def build_inbox_plain_message(sender_name, sender_gmail, recipient, subject, body):
    clean_sender = re.sub(r"[\r\n]+", " ", sender_name).strip()
    clean_subject = re.sub(r"[\r\n]+", " ", subject).strip()
    clean_body = body.replace("\r\n", "\n").replace("\r", "\n")
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    msg = MIMEText(clean_body, "plain", "utf-8")
    msg["Subject"] = clean_subject
    msg["From"] = formataddr((clean_sender, sender_gmail))
    msg["To"] = recipient
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["MIME-Version"] = "1.0"
    return msg


def open_smtp_session(gmail, app_password):
    context = ssl.create_default_context()
    server = smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=7
    )
    server.ehlo()
    server.login(gmail, app_password)
    return server


def close_smtp_quietly(server):
    if server is None:
        return
    try:
        server.quit()
    except Exception:
        try:
            server.close()
        except Exception:
            pass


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
                session.clear()
                session["authenticated"] = True
                session.permanent = True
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
# ROBUST FAST BATCH SENDER (UP TO 5 EMAILS PER REQUEST)
# =========================================================

@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not authenticated():
        return jsonify({
            "success": False,
            "message": "Authentication required."
        }), 401

    if not request.is_json:
        return jsonify({
            "success": False,
            "message": "Request must be JSON."
        }), 415

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON payload."
        }), 400

    sender_name = re.sub(r"[\r\n]+", " ", str(data.get("sender_name", ""))).strip()
    gmail = str(data.get("gmail", "")).strip().lower()
    app_password = str(data.get("app_password", "")).replace(" ", "").strip()
    subject = re.sub(r"[\r\n]+", " ", str(data.get("subject", ""))).strip()
    body = str(data.get("body", ""))
    recipients = data.get("recipients", [])
    turnstile_token = str(data.get("turnstile_token", "")).strip()
    skip_turnstile = bool(data.get("skip_turnstile", False))

    if not sender_name or len(sender_name) > 120:
        return jsonify({"success": False, "message": "Enter a valid Sender Name."}), 400

    if not valid_email(gmail):
        return jsonify({"success": False, "message": "Enter a valid Gmail address."}), 400

    if not app_password or len(app_password) < 8:
        return jsonify({"success": False, "message": "Enter a valid Google App Password."}), 400

    if not subject or len(subject) > 250:
        return jsonify({"success": False, "message": "Enter a valid email subject."}), 400

    if not body.strip():
        return jsonify({"success": False, "message": "Message body is required."}), 400

    if not isinstance(recipients, list):
        return jsonify({"success": False, "message": "Invalid recipient list."}), 400

    clean_recipients = []
    for item in recipients:
        if not isinstance(item, (str, bytes)):
            continue
        email = item.decode("utf-8", errors="ignore").strip().lower() if isinstance(item, bytes) else item.strip().lower()
        if valid_email(email) and email not in clean_recipients:
            clean_recipients.append(email)

    clean_recipients = clean_recipients[:BATCH_SIZE]

    if not clean_recipients:
        return jsonify({"success": False, "message": "No valid recipients found."}), 400

    if not skip_turnstile and turnstile_token:
        remote_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        verify_turnstile(turnstile_token, remote_ip)

    sent_list = []
    failed_list = []
    server = None

    try:
        server = open_smtp_session(gmail, app_password)

        for idx, recipient in enumerate(clean_recipients):
            message = build_inbox_plain_message(
                sender_name=sender_name,
                sender_gmail=gmail,
                recipient=recipient,
                subject=subject,
                body=body
            )
            raw_msg = message.as_string()
            sent_ok = False
            last_err = None

            for attempt in range(2):
                try:
                    if server is None:
                        server = open_smtp_session(gmail, app_password)
                    server.sendmail(gmail, [recipient], raw_msg)
                    sent_ok = True
                    last_err = None
                    break
                except smtplib.SMTPAuthenticationError:
                    close_smtp_quietly(server)
                    return jsonify({
                        "success": False,
                        "auth_error": True,
                        "message": "Gmail authentication failed. Check Gmail and App Password.",
                        "sent": sent_list,
                        "failed": failed_list
                    }), 401
                except Exception as exc:
                    last_err = str(exc)
                    close_smtp_quietly(server)
                    server = None
                    if attempt == 0:
                        time.sleep(0.05)

            if sent_ok:
                sent_list.append(recipient)
            else:
                failed_list.append({
                    "email": recipient,
                    "error": last_err or "SMTP send failed"
                })

            if idx < len(clean_recipients) - 1 and PER_EMAIL_PACE_SEC > 0:
                time.sleep(PER_EMAIL_PACE_SEC)

    except smtplib.SMTPAuthenticationError:
        close_smtp_quietly(server)
        return jsonify({
            "success": False,
            "auth_error": True,
            "message": "Gmail authentication failed. Check Gmail and App Password.",
            "sent": sent_list,
            "failed": failed_list
        }), 401
    except Exception:
        close_smtp_quietly(server)
        server = None
        already_done = set(sent_list) | {item["email"] for item in failed_list}
        for recipient in clean_recipients:
            if recipient in already_done:
                continue
            s_conn = None
            try:
                s_conn = open_smtp_session(gmail, app_password)
                msg = build_inbox_plain_message(
                    sender_name=sender_name,
                    sender_gmail=gmail,
                    recipient=recipient,
                    subject=subject,
                    body=body
                )
                s_conn.sendmail(gmail, [recipient], msg.as_string())
                sent_list.append(recipient)
            except smtplib.SMTPAuthenticationError:
                close_smtp_quietly(s_conn)
                return jsonify({
                    "success": False,
                    "auth_error": True,
                    "message": "Gmail authentication failed. Check Gmail and App Password.",
                    "sent": sent_list,
                    "failed": failed_list
                }), 401
            except Exception as exc:
                failed_list.append({
                    "email": recipient,
                    "error": str(exc) or "Send failed"
                })
            finally:
                close_smtp_quietly(s_conn)
    finally:
        close_smtp_quietly(server)

    return jsonify({
        "success": True,
        "total": len(clean_recipients),
        "sent": sent_list,
        "failed": failed_list
    })


# =========================================================
# HEALTH
# =========================================================

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "mailer": "Gmail SMTP",
        "mode": "fast_balanced_plain_text",
        "batch_size": BATCH_SIZE,
        "max_batches": MAX_BATCHES,
        "max_recipients": MAX_RECIPIENTS
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
