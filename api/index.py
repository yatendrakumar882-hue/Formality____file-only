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
PARALLEL_WORKERS = 6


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
# SPAM SANITIZER, SPINTAX, PERSONALIZATION & UNICODE BOLD
# =========================================================

SPINTAX_RE = re.compile(r"\{([^{}]+)\}")
BOLD_MD_RE = re.compile(r"\*\*(.+?)\*\*")
ALL_CAPS_WORD_RE = re.compile(r"\b[A-Z]{4,}\b")

SPAM_WORD_REPLACEMENTS = [
    (re.compile(r"\b100%\s*free\b", re.I), "helpful"),
    (
        re.compile(r"\bfree\s+(\b(?:audit|report|quote|trial|guide|consultation|call|review)\b)", re.I),
        lambda m: f"complimentary {m.group(1).lower()}"
    ),
    (re.compile(r"\bfree\b", re.I), "helpful"),
    (re.compile(r"\bguaranteed?\b", re.I), "focused"),
    (re.compile(r"\burgent(?:ly)?\b", re.I), "timely"),
    (re.compile(r"\bact\s+now\b", re.I), "when convenient"),
    (re.compile(r"\bapply\s+now\b", re.I), "reach out"),
    (re.compile(r"\border\s+now\b", re.I), "check details"),
    (re.compile(r"\bbuy\s+now\b", re.I), "check details"),
    (re.compile(r"\bclick\s+here\b", re.I), "reply here"),
    (re.compile(r"\blimited[\s-]+time\b", re.I), "current"),
    (re.compile(r"\bspecial\s+offer\b", re.I), "helpful note"),
    (re.compile(r"\bdiscount(?:ed)?\b", re.I), "preferred"),
    (re.compile(r"\bwinner?\b", re.I), "selected"),
    (re.compile(r"\brisk[\s-]+free\b", re.I), "low-friction"),
    (re.compile(r"\bno\s+obligation\b", re.I), "no pressure"),
    (re.compile(r"\bmake\s+money\b", re.I), "grow revenue"),
    (re.compile(r"\bearn\s+money\b", re.I), "build revenue"),
    (re.compile(r"\bcash\s+bonus\b", re.I), "extra value"),
    (re.compile(r"\bdouble\s+your\b", re.I), "improve your"),
    (re.compile(r"!{2,}", re.I), "!"),
    (re.compile(r"\?{2,}", re.I), "?"),
]

NATURAL_SYNONYMS = [
    (re.compile(r"\bHello\b"), ["Hello", "Hi", "Hey"]),
    (re.compile(r"\bHi\b"), ["Hi", "Hello", "Hey"]),
    (re.compile(r"\bCan I\b", re.I), ["Can I", "May I", "Could I"]),
    (re.compile(r"\bMay I\b", re.I), ["May I", "Can I", "Could I"]),
    (re.compile(r"\bsend you\b", re.I), ["send you", "share", "forward you"]),
    (re.compile(r"\bsend the\b", re.I), ["send the", "share the", "pass along the"]),
    (re.compile(r"\bclean layout\b", re.I), ["clean layout", "neat layout", "solid layout"]),
    (re.compile(r"\bfirst page\b", re.I), ["first page", "top page", "page one"]),
]

AUTO_BOLD_CANDIDATES = [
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
    re.compile(r"\bhelpful\b", re.I),
    re.compile(r"\bcomplimentary\b", re.I),
    re.compile(r"\bdeal\b", re.I),
]

_MATHEMATICAL_BOLD_UPPER = 0x1D400
_MATHEMATICAL_BOLD_LOWER = 0x1D41A
_MATHEMATICAL_BOLD_DIGIT = 0x1D7CE


def sanitize_spam_content(text):
    cleaned = text
    for pattern, replacement in SPAM_WORD_REPLACEMENTS:
        cleaned = pattern.sub(replacement, cleaned)
    # Normalize shouting ALL-CAPS words while keeping short abbreviations intact
    cleaned = ALL_CAPS_WORD_RE.sub(lambda m: m.group(0).capitalize(), cleaned)
    return cleaned


def to_unicode_bold(text):
    out = []
    for ch in text:
        code = ord(ch)
        if 65 <= code <= 90:
            out.append(chr(_MATHEMATICAL_BOLD_UPPER + (code - 65)))
        elif 97 <= code <= 122:
            out.append(chr(_MATHEMATICAL_BOLD_LOWER + (code - 97)))
        elif 48 <= code <= 57:
            out.append(chr(_MATHEMATICAL_BOLD_DIGIT + (code - 48)))
        else:
            out.append(ch)
    return "".join(out)


def apply_natural_variation(text):
    result = text
    for pattern, choices in NATURAL_SYNONYMS:
        if pattern.search(result):
            chosen = random.choice(choices)
            result = pattern.sub(chosen, result, count=1)
    return result


def auto_bold_keywords(text, max_highlights=2):
    candidates = list(AUTO_BOLD_CANDIDATES)
    random.shuffle(candidates)

    highlights_used = 0
    result = text

    for pattern in candidates:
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
    return cleaned.strip()


def build_inbox_message(sender_name, sender_gmail, recipient, subject, body):
    clean_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    clean_subject = sanitize_spam_content(re.sub(r"[\r\n]+", " ", subject).strip())
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    sanitized_body = sanitize_spam_content(normalize_plain_text(body))
    varied_body = apply_natural_variation(sanitized_body)
    final_plain_body = auto_bold_keywords(varied_body, max_highlights=2)

    msg = MIMEText(final_plain_body, "plain", "utf-8")
    msg["Subject"] = clean_subject
    msg["From"] = formataddr((clean_sender_name, sender_gmail))
    msg["To"] = recipient
    msg["Reply-To"] = formataddr((clean_sender_name, sender_gmail))
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["MIME-Version"] = "1.0"
    msg["X-Entity-Ref-ID"] = secrets.token_hex(12)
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
            final_subject = personalize_text(expand_spintax(subject), recipient)
            final_body = personalize_text(expand_spintax(body), recipient)

            message = build_inbox_message(
                sender_name=sender_name,
                sender_gmail=gmail,
                recipient=recipient,
                subject=final_subject,
                body=final_body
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
        "mode": "all_in_one_inbox_shield",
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
