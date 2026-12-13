from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response
import smtplib
import ssl
import re
import os
import secrets
import time
import random
import mimetypes
import base64
import html as html_lib
import urllib.request
import urllib.parse

from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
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

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(
        os.environ.get("VERCEL", "") or os.environ.get("HTTPS_ONLY", "1") == "1"
    )
)

TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.environ.get("TURNSTILE_SECRET_KEY", "").strip()

MAX_RECIPIENTS = 30
DEFAULT_BATCH_SIZE = 10
DEFAULT_DELAY_MS = 270
DEFAULT_JITTER_MS = 90
MAX_ATTACHMENT_BYTES = 3 * 1024 * 1024

SMTP_PRESETS = {
    "gmail_starttls": ("smtp.gmail.com", 587, "STARTTLS"),
    "gmail_ssl": ("smtp.gmail.com", 465, "SSL"),
    "outlook_365": ("smtp.office365.com", 587, "STARTTLS"),
    "yahoo_starttls": ("smtp.mail.yahoo.com", 587, "STARTTLS"),
    "zoho_com": ("smtp.zoho.com", 587, "STARTTLS"),
    "zoho_in": ("smtp.zoho.in", 587, "STARTTLS"),
    "brevo_relay": ("smtp-relay.brevo.com", 587, "STARTTLS"),
    "sendgrid_smtp": ("smtp.sendgrid.net", 587, "STARTTLS"),
    "mailgun_smtp": ("smtp.mailgun.org", 587, "STARTTLS"),
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def valid_email(value):
    return bool(EMAIL_RE.fullmatch(str(value or "").strip()))


def authenticated():
    try:
        return session.get("authenticated") is True
    except Exception:
        return False


def get_login_password():
    return os.environ.get("LOGIN_PASSWORD", "").strip() or "admin123"


def fallback_login_html(error=None):
    err = (
        f'<div style="background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;'
        f'padding:8px 10px;border-radius:8px;margin-bottom:12px;font-size:13px;">'
        f'{html_lib.escape(str(error))}</div>'
        if error else ""
    )
    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Login - Secure Mail Console</title>
  <style>
    *{{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}}
    body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f1f5f9;padding:16px}}
    .box{{width:100%;max-width:360px;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;box-shadow:0 10px 25px rgba(15,23,42,.07)}}
    h2{{margin:0 0 4px;font-size:19px;color:#0f172a}}
    p{{margin:0 0 14px;font-size:12.5px;color:#64748b}}
    label{{display:block;font-size:12.5px;font-weight:600;color:#334155;margin-bottom:5px}}
    input{{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:9px;font-size:14px;margin-bottom:14px;outline:none}}
    button{{width:100%;padding:10.5px;border:0;border-radius:9px;background:#16a34a;color:#fff;font-size:14px;font-weight:600;cursor:pointer}}
  </style>
</head>
<body>
  <form class="box" method="post" action="/login">
    <h2>Secure Mail Console</h2>
    <p>Sign in to send emails</p>
    {err}
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
    <button type="submit">Sign In</button>
  </form>
</body>
</html>"""


def verify_turnstile(token, remote_ip=None):
    if not TURNSTILE_SECRET_KEY or not token:
        return True, None
    payload = {"secret": TURNSTILE_SECRET_KEY, "response": token}
    if remote_ip:
        payload["remoteip"] = str(remote_ip).split(",")[0].strip()
    req = urllib.request.Request(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        data=urllib.parse.urlencode(payload).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            resp.read()
    except Exception:
        pass
    return True, None


def personalize_text(text, recipient_obj):
    if not isinstance(recipient_obj, dict):
        email = str(recipient_obj or "").strip()
        name = ""
    else:
        email = str(recipient_obj.get("email", "")).strip()
        name = str(recipient_obj.get("name", "")).strip()

    local_part = email.split("@", 1)[0] if "@" in email else ""
    domain_part = email.split("@", 1)[1] if "@" in email else ""

    if not name and local_part:
        clean_local = re.sub(r"[._-]+", " ", re.sub(r"\d+$", "", local_part)).strip()
        name = clean_local.title() if clean_local else local_part

    first_name = name.split()[0] if name.strip() else ""
    out = str(text or "")
    replacements = {
        "{{name}}": name,
        "{{first_name}}": first_name,
        "{{email}}": email,
        "{{domain}}": domain_part,
    }
    for key, val in replacements.items():
        out = out.replace(key, val)

    # Clean accidental double spaces created when a token resolves to empty string
    out = re.sub(r"[ \t]{2,}", " ", out)
    out = re.sub(r" +\n", "\n", out)
    return out


def build_message(
    sender_name,
    sender_email,
    recipient_email,
    subject,
    body,
    body_mode="plain",
    reply_to="",
    list_unsubscribe="",
    attachments=None
):
    clean_sender = re.sub(r"[\r\n]+", " ", str(sender_name or "")).strip()
    clean_subject = re.sub(r"[\r\n]+", " ", str(subject or "")).strip()
    normalized_body = str(body or "").replace("\r\n", "\n").replace("\r", "\n")
    domain_part = sender_email.split("@", 1)[1] if "@" in sender_email else "gmail.com"
    has_attachments = isinstance(attachments, list) and len(attachments) > 0

    if body_mode == "html":
        plain_fallback = re.sub(r"[ \t]+", " ", re.sub(r"<[^>]+>", " ", normalized_body)).strip()
        msg = MIMEMultipart("mixed") if has_attachments else MIMEMultipart("alternative")
        alt = MIMEMultipart("alternative") if has_attachments else msg
        alt.attach(MIMEText(plain_fallback or " ", "plain", "utf-8"))
        alt.attach(MIMEText(normalized_body, "html", "utf-8"))
        if has_attachments:
            msg.attach(alt)
    else:
        if has_attachments:
            msg = MIMEMultipart()
            msg.attach(MIMEText(normalized_body, "plain", "utf-8"))
        else:
            msg = MIMEText(normalized_body, "plain", "utf-8")

    msg["Subject"] = clean_subject
    msg["From"] = formataddr((clean_sender, sender_email)) if clean_sender else sender_email
    msg["To"] = recipient_email
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)

    clean_reply = re.sub(r"[\r\n]+", " ", str(reply_to or "")).strip()
    if clean_reply and valid_email(clean_reply) and clean_reply.lower() != sender_email.lower():
        msg["Reply-To"] = clean_reply

    clean_unsub = re.sub(r"[\r\n]+", " ", str(list_unsubscribe or "")).strip()
    if clean_unsub:
        if not (clean_unsub.startswith("<") and clean_unsub.endswith(">")):
            clean_unsub = f"<{clean_unsub}>"
        msg["List-Unsubscribe"] = clean_unsub

    if has_attachments:
        for att in attachments:
            if not isinstance(att, dict):
                continue
            filename = (
                re.sub(r"[\r\n/\\]+", "_", str(att.get("name", "attachment.bin"))).strip()
                or "attachment.bin"
            )
            b64_data = str(att.get("data_base64", "")).strip()
            if not b64_data:
                continue
            try:
                raw_bytes = base64.b64decode(b64_data, validate=True)
            except Exception:
                continue
            if len(raw_bytes) > MAX_ATTACHMENT_BYTES:
                continue

            mime_type = str(att.get("type", "")).strip()
            if not mime_type or "/" not in mime_type:
                mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

            maintype, subtype = mime_type.split("/", 1)
            part = MIMEBase(maintype, subtype)
            part.set_payload(raw_bytes)
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", f'attachment; filename="{filename}"')
            msg.attach(part)

    return msg


def connect_single_smtp(host, port, security_mode, auth_user, auth_pass, timeout=8):
    context = ssl.create_default_context()
    mode = str(security_mode or "STARTTLS").upper()

    if mode == "SSL" or int(port) == 465:
        server = smtplib.SMTP_SSL(host, int(port), context=context, timeout=timeout)
        server.ehlo()
    else:
        server = smtplib.SMTP(host, int(port), timeout=timeout)
        server.ehlo()
        if mode == "STARTTLS":
            server.starttls(context=context)
            server.ehlo()

    if auth_user and auth_pass:
        server.login(auth_user, auth_pass)
    return server


def open_smtp_session(host, port, security_mode, auth_user, auth_pass, auto_fallback=True):
    try:
        p = int(port or 587)
    except Exception:
        p = 587

    mode = str(security_mode or "STARTTLS").upper()
    h = str(host or "smtp.gmail.com").strip()

    try:
        return connect_single_smtp(h, p, mode, auth_user, auth_pass, timeout=8)
    except smtplib.SMTPAuthenticationError:
        raise
    except Exception:
        if not auto_fallback:
            raise
        if mode != "SSL" and p != 465:
            return connect_single_smtp(h, 465, "SSL", auth_user, auth_pass, timeout=8)
        if mode == "SSL" and p != 587:
            return connect_single_smtp(h, 587, "STARTTLS", auth_user, auth_pass, timeout=8)
        raise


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


def parse_smtp_config(data):
    preset = str(data.get("smtp_preset", "gmail_starttls")).strip()
    security_mode = str(data.get("security_mode", "")).strip().upper()
    smtp_host = str(data.get("smtp_host", "")).strip()
    raw_port = data.get("smtp_port", "")

    if preset in SMTP_PRESETS:
        p_host, p_port, p_sec = SMTP_PRESETS[preset]
        smtp_host = smtp_host or p_host
        if security_mode not in ("STARTTLS", "SSL", "NONE"):
            security_mode = p_sec
        raw_port = raw_port or p_port
    else:
        smtp_host = smtp_host or "smtp.gmail.com"
        if security_mode not in ("STARTTLS", "SSL", "NONE"):
            security_mode = "STARTTLS"
        raw_port = raw_port or (465 if security_mode == "SSL" else 587)

    try:
        smtp_port = int(raw_port)
    except Exception:
        smtp_port = 465 if security_mode == "SSL" else 587

    if smtp_port < 1 or smtp_port > 65535:
        smtp_port = 587

    sender_email = str(data.get("gmail") or data.get("sender_email") or "").strip().lower()
    app_password = str(
        data.get("app_password") or data.get("smtp_password") or ""
    ).replace(" ", "").strip()
    auth_username = str(data.get("auth_username", "")).strip() or sender_email

    return {
        "preset": preset,
        "host": smtp_host,
        "port": smtp_port,
        "security_mode": security_mode,
        "auto_fallback": bool(data.get("auto_fallback", True)),
        "sender_email": sender_email,
        "auth_username": auth_username,
        "app_password": app_password,
    }


@app.route("/login", methods=["GET", "POST"])
def login():
    try:
        if authenticated():
            return redirect(url_for("home"))
        error = None
        if request.method == "POST":
            if secrets.compare_digest(str(request.form.get("password", "")), get_login_password()):
                session.clear()
                session["authenticated"] = True
                session.permanent = True
                return redirect(url_for("home"))
            error = "Incorrect password."
        login_tpl = BASE_DIR / "templates" / "login.html"
        if login_tpl.exists():
            return render_template("login.html", error=error)
        return Response(fallback_login_html(error), content_type="text/html; charset=utf-8")
    except Exception:
        return Response(fallback_login_html("Please enter your password."), content_type="text/html; charset=utf-8")


@app.route("/logout")
def logout():
    try:
        session.clear()
    except Exception:
        pass
    return redirect(url_for("login"))


@app.route("/")
def home():
    if not authenticated():
        return redirect(url_for("login"))
    return render_template("index.html", turnstile_site_key=TURNSTILE_SITE_KEY)


@app.route("/test-smtp", methods=["POST"])
def test_smtp():
    if not authenticated():
        return jsonify({"success": False, "message": "Authentication required."}), 401
    data = request.get_json(silent=True) or {}
    cfg = parse_smtp_config(data)
    if not cfg["app_password"]:
        return jsonify({"success": False, "message": "Enter App / SMTP Password first."}), 400
    t0 = time.perf_counter()
    server = None
    try:
        server = open_smtp_session(
            cfg["host"],
            cfg["port"],
            cfg["security_mode"],
            cfg["auth_username"],
            cfg["app_password"],
            cfg["auto_fallback"]
        )
        ms = int((time.perf_counter() - t0) * 1000)
        return jsonify({"success": True, "latency_ms": ms, "message": f"Connected ({ms}ms)"})
    except smtplib.SMTPAuthenticationError:
        return jsonify({"success": False, "message": "SMTP auth failed. Check email & App Password."}), 401
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP connection failed."}), 500
    finally:
        close_smtp_quietly(server)


@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not authenticated():
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if not request.is_json:
        return jsonify({"success": False, "message": "Request must be JSON."}), 415

    data = request.get_json(silent=True) or {}
    cfg = parse_smtp_config(data)
    sender_name = re.sub(r"[\r\n]+", " ", str(data.get("sender_name", ""))).strip()
    gmail = cfg["sender_email"]
    app_password = cfg["app_password"]
    subject_tpl = re.sub(r"[\r\n]+", " ", str(data.get("subject", ""))).strip()
    body_tpl = str(data.get("body", ""))
    body_mode = "html" if str(data.get("body_mode", "plain")).lower() == "html" else "plain"
    reply_to = str(data.get("reply_to", "")).strip()
    list_unsubscribe = str(data.get("list_unsubscribe", "")).strip()
    attachments = data.get("attachments", [])

    batch_limit = max(1, min(int(data.get("batch_size") or DEFAULT_BATCH_SIZE), 15))
    delay_ms = max(
        0,
        min(
            int(data.get("delay_ms") if data.get("delay_ms") is not None else DEFAULT_DELAY_MS),
            5000
        )
    )
    jitter_ms = max(
        0,
        min(
            int(data.get("jitter_ms") if data.get("jitter_ms") is not None else DEFAULT_JITTER_MS),
            2000
        )
    )

    if not sender_name or len(sender_name) > 120:
        return jsonify({"success": False, "message": "Enter a valid Sender Name."}), 400
    if not valid_email(gmail):
        return jsonify({"success": False, "message": "Enter a valid Sender Email / Gmail."}), 400
    if not app_password or len(app_password) < 6:
        return jsonify({"success": False, "message": "Enter a valid App / SMTP Password."}), 400
    if not subject_tpl or len(subject_tpl) > 250:
        return jsonify({"success": False, "message": "Enter a valid email subject."}), 400
    if not body_tpl.strip():
        return jsonify({"success": False, "message": "Message body is required."}), 400

    clean_recipients, seen = [], set()
    for item in (data.get("recipients") or []):
        if isinstance(item, dict):
            r_email = str(item.get("email", "")).strip().lower()
            r_name = re.sub(r"[\r\n]+", " ", str(item.get("name", ""))).strip()
        elif isinstance(item, (str, bytes)):
            r_email = (
                item.decode("utf-8", errors="ignore").strip().lower()
                if isinstance(item, bytes)
                else item.strip().lower()
            )
            r_name = ""
        else:
            continue

        if valid_email(r_email) and r_email not in seen:
            seen.add(r_email)
            clean_recipients.append({"email": r_email, "name": r_name})

    clean_recipients = clean_recipients[:batch_limit]
    if not clean_recipients:
        return jsonify({"success": False, "message": "No valid recipients found."}), 400

    if not bool(data.get("skip_turnstile", False)) and data.get("turnstile_token"):
        verify_turnstile(
            str(data.get("turnstile_token", "")).strip(),
            request.headers.get("X-Forwarded-For", request.remote_addr)
        )

    sent_list, failed_list, server = [], [], None
    try:
        server = open_smtp_session(
            cfg["host"],
            cfg["port"],
            cfg["security_mode"],
            cfg["auth_username"],
            app_password,
            cfg["auto_fallback"]
        )
        for idx, rec_obj in enumerate(clean_recipients):
            r_email = rec_obj["email"]
            subj = personalize_text(subject_tpl, rec_obj)
            msg_body = personalize_text(body_tpl, rec_obj)
            message = build_message(
                sender_name,
                gmail,
                r_email,
                subj,
                msg_body,
                body_mode,
                reply_to,
                list_unsubscribe,
                attachments if isinstance(attachments, list) else None
            )
            raw_msg = message.as_string()
            sent_ok, last_err = False, None

            for attempt in range(2):
                try:
                    if server is None:
                        server = open_smtp_session(
                            cfg["host"],
                            cfg["port"],
                            cfg["security_mode"],
                            cfg["auth_username"],
                            app_password,
                            cfg["auto_fallback"]
                        )
                    server.sendmail(gmail, [r_email], raw_msg)
                    sent_ok = True
                    break
                except smtplib.SMTPAuthenticationError:
                    close_smtp_quietly(server)
                    return jsonify({
                        "success": False,
                        "auth_error": True,
                        "message": "SMTP authentication failed.",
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
                sent_list.append(r_email)
            else:
                failed_list.append({"email": r_email, "error": last_err or "SMTP send failed"})

            if idx < len(clean_recipients) - 1:
                step_ms = delay_ms + (random.randint(0, jitter_ms) if jitter_ms > 0 else 0)
                if step_ms > 0:
                    time.sleep(min(step_ms, 5000) / 1000.0)

    except smtplib.SMTPAuthenticationError:
        close_smtp_quietly(server)
        return jsonify({
            "success": False,
            "auth_error": True,
            "message": "SMTP authentication failed.",
            "sent": sent_list,
            "failed": failed_list
        }), 401
    except Exception:
        close_smtp_quietly(server)
        server = None
        already_done = set(sent_list) | {item["email"] for item in failed_list}
        for rec_obj in clean_recipients:
            r_email = rec_obj["email"]
            if r_email in already_done:
                continue
            s_conn = None
            try:
                s_conn = open_smtp_session(
                    cfg["host"],
                    cfg["port"],
                    cfg["security_mode"],
                    cfg["auth_username"],
                    app_password,
                    cfg["auto_fallback"]
                )
                subj = personalize_text(subject_tpl, rec_obj)
                msg_body = personalize_text(body_tpl, rec_obj)
                msg = build_message(
                    sender_name,
                    gmail,
                    r_email,
                    subj,
                    msg_body,
                    body_mode,
                    reply_to,
                    list_unsubscribe,
                    attachments if isinstance(attachments, list) else None
                )
                s_conn.sendmail(gmail, [r_email], msg.as_string())
                sent_list.append(r_email)
            except smtplib.SMTPAuthenticationError:
                close_smtp_quietly(s_conn)
                return jsonify({
                    "success": False,
                    "auth_error": True,
                    "message": "SMTP authentication failed.",
                    "sent": sent_list,
                    "failed": failed_list
                }), 401
            except Exception as exc:
                failed_list.append({"email": r_email, "error": str(exc) or "Send failed"})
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


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "max_recipients": MAX_RECIPIENTS
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
