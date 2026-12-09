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
import unicodedata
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
# PLAIN NATURAL ENGLISH STYLE REWRITER & SPINTAX (NO BOLD)
# =========================================================

SPINTAX_RE = re.compile(r"\{([^{}]+)\}")
BOLD_MD_RE = re.compile(r"\*\*(.+?)\*\*")
ALL_CAPS_WORD_RE = re.compile(r"\b[A-Z]{4,}\b")

# Natural 1-to-1 conversational English style rewrites
ENGLISH_STYLE_REWRITES = [
    (re.compile(r"^\s*Hello[!.,]?\s*", re.I), [
        "Hi there, ",
        "Quick hello — ",
        "Hope your week is going well. ",
        "Hi, ",
        "Hey there, "
    ]),
    (re.compile(r"^\s*Hi[!.,]?\s*", re.I), [
        "Hi there, ",
        "Hey, ",
        "Quick note — ",
        "Hope you're doing well. "
    ]),
    (re.compile(r"\bYour website has a clean layout\b", re.I), [
        "I was browsing your site earlier and really liked the clean layout",
        "I came across your website today — the layout looks really neat",
        "I had a quick look at your site and liked how clean the design feels",
        "I checked out your website recently; the layout is very tidy",
        "Your site has a really clean look to it"
    ]),
    (re.compile(r"\bYour website looks polished\b", re.I), [
        "I had a look at your site today and really liked how polished it feels",
        "I checked out your website earlier — the design looks very clean",
        "Your site looks really well put together",
        "I came across your website recently and liked its clean look"
    ]),
    (re.compile(r"\bYour website\b", re.I), [
        "Your site",
        "Your website",
        "Your web page"
    ]),
    (re.compile(r"\bbut it is not ranked on Google'?s first page\b", re.I), [
        "though it's not showing up on the first page of search results yet",
        "but it isn't appearing on page one for key searches right now",
        "though it still has room to move up onto the first page of Google",
        "but it's currently missing from page one in search results",
        "though it hasn't reached the top page of search results yet"
    ]),
    (re.compile(r"\bnot ranked on Google'?s first page\b", re.I), [
        "not showing on page one of Google yet",
        "missing from the first page of search results",
        "not appearing on Google's top page right now"
    ]),
    (re.compile(r"\bfirst page\b", re.I), [
        "page one",
        "the top page",
        "the first page"
    ]),
    (re.compile(r"\bCan I send the quote by email\??", re.I), [
        "Would you mind if I sent over a quick breakdown here?",
        "Let me know if you'd like me to share a few notes on fixing that.",
        "Happy to send over a short summary if you're open to taking a look.",
        "Would it be okay if I emailed you a quick overview?",
        "If you're interested, I can reply with a brief outline — let me know."
    ]),
    (re.compile(r"\bCan I share useful details by email\??", re.I), [
        "Would you mind if I shared a few helpful notes here?",
        "Let me know if you'd like me to send over those details.",
        "Happy to pass along a brief summary if you're open to it.",
        "Would it be okay if I emailed you a quick breakdown?"
    ]),
    (re.compile(r"\bsend the quote\b", re.I), [
        "share a quick overview",
        "send a brief breakdown",
        "pass along a few details"
    ]),
    (re.compile(r"\bquote\b", re.I), [
        "overview",
        "breakdown",
        "estimate",
        "details"
    ]),
    (re.compile(r"\b100%\s*free\b", re.I), ["complimentary", "no-cost", "helpful"]),
    (
        re.compile(r"\bfree\s+(\b(?:audit|report|trial|guide|consultation|call|review)\b)", re.I),
        lambda m: f"{random.choice(['quick', 'complimentary', 'short'])} {m.group(1).lower()}"
    ),
    (re.compile(r"\bfree\b", re.I), ["complimentary", "helpful", "quick"]),
    (re.compile(r"\bguaranteed?\b", re.I), ["reliable", "consistent", "focused"]),
    (re.compile(r"\burgent(?:ly)?\b", re.I), ["timely", "quick", "short"]),
    (re.compile(r"\bact\s+now\b", re.I), ["whenever you have a moment", "when convenient"]),
    (re.compile(r"\bclick\s+here\b", re.I), ["just reply here", "let me know"]),
    (re.compile(r"\bbuy\s+now\b", re.I), ["take a look", "check the details"]),
    (re.compile(r"\bspecial\s+offer\b", re.I), ["quick note", "short idea"]),
    (re.compile(r"\bdiscount(?:ed)?\b", re.I), ["preferred", "adjusted"]),
    (re.compile(r"\brisk[\s-]+free\b", re.I), ["no-pressure", "straightforward"]),
]

SUBJECT_STYLE_REWRITES = [
    (re.compile(r"^Sales$", re.I), [
        "Quick question about your site",
        "Your website layout",
        "Quick note on your site",
        "Question regarding your website",
        "Thoughts on your site"
    ]),
    (re.compile(r"^quote$", re.I), [
        "Quick overview for your site",
        "Notes on your website",
        "Follow-up on your site",
        "Quick details"
    ]),
]


def strip_fancy_unicode_to_plain(text):
    """
    Converts any mathematical bold / fancy Unicode characters back into
    standard plain ASCII English letters so the message stays 100% simple.
    """
    normalized = unicodedata.normalize("NFKC", text)
    normalized = BOLD_MD_RE.sub(r"\1", normalized)
    return normalized


def humanize_subject_english(subject):
    clean = strip_fancy_unicode_to_plain(subject)
    clean = re.sub(r"[\r\n]+", " ", clean).strip()
    clean = re.sub(r"!{2,}", "", clean).replace("!", "")
    clean = ALL_CAPS_WORD_RE.sub(lambda m: m.group(0).capitalize(), clean)

    for pattern, options in SUBJECT_STYLE_REWRITES:
        if pattern.fullmatch(clean):
            return random.choice(options)

    for pattern, replacement in ENGLISH_STYLE_REWRITES:
        if isinstance(replacement, list):
            if pattern.search(clean):
                clean = pattern.sub(random.choice(replacement), clean, count=1)
        else:
            clean = pattern.sub(replacement, clean)

    return clean.strip()


def humanize_body_english(text):
    cleaned = strip_fancy_unicode_to_plain(text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    cleaned = re.sub(r"!{2,}", ".", cleaned)
    cleaned = re.sub(r"\?{2,}", "?", cleaned)
    cleaned = ALL_CAPS_WORD_RE.sub(lambda m: m.group(0).capitalize(), cleaned)

    for pattern, replacement in ENGLISH_STYLE_REWRITES:
        if isinstance(replacement, list):
            if pattern.search(cleaned):
                cleaned = pattern.sub(random.choice(replacement), cleaned, count=1)
        else:
            cleaned = pattern.sub(replacement, cleaned)

    cleaned = re.sub(r"\s+([,.?!])", r"\1", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    return cleaned.strip()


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


def build_inbox_message(sender_name, sender_gmail, recipient, subject, body):
    clean_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    final_subject = humanize_subject_english(subject)
    final_body = humanize_body_english(body)

    # 100% simple plain-text English email — zero bold, zero HTML, zero links
    msg = MIMEText(final_body, "plain", "utf-8")
    msg["Subject"] = final_subject
    msg["From"] = formataddr((clean_sender_name, sender_gmail))
    msg["To"] = recipient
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
        "mode": "plain_english_style_rewriter",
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
