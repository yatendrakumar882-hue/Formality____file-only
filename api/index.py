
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
    Flask, request, session, redirect, url_for,
    jsonify, Response, stream_with_context,
    render_template_string
)

# =====================================================
# APP SETTINGS
# =====================================================

app = Flask(__name__)

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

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

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
SEND_DELAY_SECONDS = max(
    0, min(float(os.getenv("SEND_DELAY_SECONDS", "3")), 30)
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


def config_ready():
    return (
        len(SESSION_SECRET) >= 32
        and bool(LOGIN_PASSWORD)
    )


def logged_in():
    return session.get("authenticated") is True


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_valid(token):
    saved = session.get("csrf_token", "")
    return bool(saved and token and secrets.compare_digest(saved, token))


def valid_email(address):
    address = (address or "").strip()
    name, parsed = parseaddr(address)
    return (
        len(address) <= 254
        and not name
        and parsed == address
        and bool(EMAIL_RE.fullmatch(address))
    )


def parse_recipients(raw):
    result = []
    seen = set()

    raw = (raw or "").replace(",", "\n").replace(";", "\n")

    for line in raw.splitlines():
        address = line.strip()

        if not address:
            continue

        if not valid_email(address):
            raise ValueError("Invalid email address: " + address[:100])

        key = address.lower()

        if key in seen or key in SUPPRESSED_EMAILS:
            continue

        seen.add(key)
        result.append(address)

    if not result:
        raise ValueError("No valid recipients found.")

    if len(result) > MAX_RECIPIENTS:
        raise ValueError("Maximum 25 recipients are allowed.")

    return result


def personalize(body, recipient):
    local = recipient.split("@")[0]
    name = re.sub(r"[._+-]+", " ", local).strip()
    first = (name.split() or ["there"])[0].capitalize()

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": first,
        "{{email}}": recipient,
        "{{ref_code}}": ""
    }

    for key, value in replacements.items():
        body = body.replace(key, value)

    return body


def build_message(sender_name, sender_email, recipient, subject, body):
    msg = EmailMessage()
    msg["From"] = formataddr((sender_name, sender_email))
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = datetime.now(timezone.utc)
    msg["Message-ID"] = make_msgid()
    msg.set_content(personalize(body, recipient))
    return msg


def event_line(event, **data):
    return json.dumps(
        {"event": event, **data},
        ensure_ascii=False
    ) + "\n"


# =====================================================
# INLINE LOGIN PAGE
# =====================================================

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Secure Login</title>
<style>
*{box-sizing:border-box}
body{
margin:0;min-height:100vh;display:grid;place-items:center;
background:#0b1020;color:#edf2ff;font-family:Arial;padding:20px
}
.card{
width:100%;max-width:390px;background:#121a2d;
padding:28px;border:1px solid #293650;border-radius:15px
}
h2{margin-top:0}
p{color:#9ba9c3;font-size:13px;line-height:1.5}
input{
width:100%;padding:13px;margin:15px 0;
background:#182238;border:1px solid #293650;
border-radius:8px;color:white
}
button{
width:100%;padding:13px;border:0;border-radius:8px;
background:#6d8cff;color:white;font-weight:bold;cursor:pointer
}
.error{color:#ff6577;font-size:13px}
</style>
</head>
<body>
<div class="card">
<h2>Secure Dashboard Login</h2>
<p>Enter your dashboard password to continue.</p>
<div class="error">{{ error }}</div>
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


# =====================================================
# INLINE DASHBOARD
# =====================================================

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Email Dashboard</title>

<style>
:root{
--bg:#0b1020;--panel:#121a2d;--panel2:#182238;
--border:#293650;--text:#edf2ff;--muted:#9ba9c3;
--accent:#6d8cff;--green:#27c98b;--red:#ff6577;
}
*{box-sizing:border-box}
body{
margin:0;padding:25px;background:var(--bg);
color:var(--text);font-family:Arial,sans-serif
}
.container{max-width:1450px;margin:auto}
header{
display:flex;justify-content:space-between;align-items:center;
gap:15px;flex-wrap:wrap;margin-bottom:25px
}
header h1{font-size:25px;margin:0}
header p{font-size:13px;color:var(--muted)}
.dashboard{
display:grid;grid-template-columns:1fr 1fr;
gap:20px;align-items:start
}
.panel{
background:var(--panel);border:1px solid var(--border);
border-radius:15px;padding:22px;min-width:0
}
.panel h2{font-size:19px;margin:0 0 20px}
.field{margin-bottom:16px}
label{display:block;font-size:13px;color:#cbd5e8;margin-bottom:8px}
input,textarea{
width:100%;padding:12px 13px;border:1px solid var(--border);
border-radius:9px;background:var(--panel2);color:var(--text);
font-size:14px;outline:none;font-family:Arial,sans-serif
}
input:focus,textarea:focus{border-color:var(--accent)}
textarea{min-height:180px;resize:vertical;line-height:1.5}
.hint{font-size:11px;color:var(--muted);margin-top:6px}
.consent{
display:flex;align-items:flex-start;gap:10px;
margin:17px 0;color:var(--muted);font-size:12px;line-height:1.5
}
.consent input{width:16px;height:16px;margin-top:2px}
.consent label{line-height:1.5}
.buttons{display:flex;gap:10px;flex-wrap:wrap}
button{
padding:12px 18px;border:0;border-radius:9px;
font-weight:bold;cursor:pointer;font-size:13px
}
button:disabled{opacity:.5;cursor:not-allowed}
.send-btn{background:var(--accent);color:white;flex:1}
.secondary-btn{background:#26334c;color:white}
.section-title{font-size:14px;margin:23px 0 12px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.stat{
background:var(--panel2);padding:14px;
border:1px solid var(--border);border-radius:10px
}
.stat span{display:block;color:var(--muted);font-size:11px;margin-bottom:8px}
.stat strong{font-size:22px}
.progress-track{
width:100%;height:10px;border-radius:20px;
background:#26334c;overflow:hidden;margin:12px 0
}
.progress-fill{
height:100%;width:0%;background:var(--green);
transition:width .25s ease
}
.progress-info{
display:flex;justify-content:space-between;
color:var(--muted);font-size:12px
}
.status-message{
padding:12px;border-radius:9px;background:var(--panel2);
border:1px solid var(--border);color:var(--muted);
font-size:12px;margin-top:15px;overflow-wrap:anywhere
}
.status-message.success{color:var(--green)}
.status-message.error{color:var(--red)}
.recipient-list{
max-height:220px;overflow-y:auto;
border:1px solid var(--border);border-radius:9px
}
.recipient-row{
padding:10px 12px;border-bottom:1px solid var(--border);
display:flex;justify-content:space-between;gap:10px;font-size:12px
}
.recipient-email{overflow-wrap:anywhere}
.recipient-status{white-space:nowrap;color:var(--muted)}
.recipient-status.sent{color:var(--green)}
.recipient-status.failed{color:var(--red)}
.log{
height:190px;overflow-y:auto;background:#090e1a;
border:1px solid var(--border);border-radius:9px;
padding:12px;font-family:Consolas,monospace;
font-size:11px;line-height:1.7;color:#b6c4dc;overflow-wrap:anywhere
}
.log-good{color:var(--green)}
.log-bad{color:var(--red)}
.footer{text-align:center;color:#71809b;font-size:11px;margin-top:22px}
@media(max-width:850px){
body{padding:14px}
.dashboard{grid-template-columns:1fr}
.panel{padding:17px}
}
@media(max-width:420px){
.stats{grid-template-columns:1fr 1fr}
.buttons button{width:100%}
}
</style>
</head>

<body>
<div class="container">

<header>
<div>
<h1>Email Sending Dashboard</h1>
<p>Compose, send and monitor your email process.</p>
</div>
<div style="color:#27c98b;font-size:13px">● Secure Dashboard</div>
</header>

<div class="dashboard">

<section class="panel">
<h2>Compose Email</h2>

<form id="emailForm">
<input type="hidden" name="csrf_token" value="{{ token }}">

<div class="field">
<label for="sender_name">Sender Name</label>
<input id="sender_name" name="sender_name"
placeholder="Your sender name" maxlength="100" required>
</div>

<div class="field">
<label for="sender_email">Gmail Address</label>
<input id="sender_email" name="sender_email"
type="email" placeholder="yourname@gmail.com" required>
</div>

<div class="field">
<label for="app_password">Gmail App Password</label>
<input id="app_password" name="app_password"
type="password" placeholder="Gmail App Password"
autocomplete="new-password" required>
<div class="hint">Use an App Password, not your normal Gmail password.</div>
</div>

<div class="field">
<label for="subject">Email Subject</label>
<input id="subject" name="subject"
maxlength="200" placeholder="Enter email subject" required>
</div>

<div class="field">
<label for="body">Email Message</label>
<textarea id="body" name="body" maxlength="50000"
placeholder="Write your plain-text email here..." required></textarea>
<div class="hint">
Personalization: {{hi}}, {{hello}}, {{thanks}}, {{name}}, {{email}}, {{ref_code}}
</div>
</div>

<div class="consent">
<input type="checkbox" id="consent" name="consent" value="yes" required>
<label for="consent">
I confirm all recipients have agreed to receive these emails
and I will respect unsubscribe requests.
</label>
</div>

<div class="buttons">
<button type="submit" class="send-btn" id="sendButton">Send All</button>
<button type="button" class="secondary-btn" id="clearButton">Clear All</button>
</div>
</form>
</section>


<section class="panel">
<h2>Recipients & Live Progress Monitor</h2>

<div class="field">
<label for="recipients">Recipient Email Addresses</label>
<textarea id="recipients"
placeholder="recipient1@example.com&#10;recipient2@example.com"
style="min-height:150px"></textarea>
<div class="hint">One email per line. Maximum 25 recipients.</div>
</div>

<div class="section-title">Sending Statistics</div>

<div class="stats">
<div class="stat"><span>Total</span><strong id="totalCount">0</strong></div>
<div class="stat"><span>Accepted</span><strong id="sentCount">0</strong></div>
<div class="stat"><span>Failed</span><strong id="failedCount">0</strong></div>
</div>

<div class="section-title">Live Progress</div>
<div class="progress-track"><div class="progress-fill" id="progressFill"></div></div>

<div class="progress-info">
<span id="progressText">0% completed</span>
<span id="progressNumbers">0 / 0</span>
</div>

<div class="status-message" id="statusMessage">
Ready. Add recipients and compose your email.
</div>

<div class="section-title">Recipient Status</div>
<div class="recipient-list" id="recipientList">
<div class="recipient-row">No recipients yet</div>
</div>

<div class="section-title">Live Activity Log</div>
<div class="log" id="activityLog">
<div>Dashboard ready.</div>
</div>

<div class="buttons" style="margin-top:12px">
<button type="button" class="secondary-btn" id="clearLogButton">
Clear Activity Log
</button>
</div>

</section>
</div>

<div class="footer">Email Sending Dashboard · Secure SMTP Connection</div>
</div>

<script>
"use strict";

const form = document.getElementById("emailForm");
const sendButton = document.getElementById("sendButton");
const recipientsInput = document.getElementById("recipients");
const activityLog = document.getElementById("activityLog");
const recipientList = document.getElementById("recipientList");

let sending = false;

let stats = {total:0,sent:0,failed:0};

function log(message, cls="") {
    const line = document.createElement("div");
    line.className = cls;
    line.textContent = "[" + new Date().toLocaleTimeString() + "] " + message;
    activityLog.appendChild(line);
    activityLog.scrollTop = activityLog.scrollHeight;
}

function status(message, cls="") {
    const box = document.getElementById("statusMessage");
    box.textContent = message;
    box.className = "status-message " + cls;
}

function updateStats() {
    document.getElementById("totalCount").textContent = stats.total;
    document.getElementById("sentCount").textContent = stats.sent;
    document.getElementById("failedCount").textContent = stats.failed;

    const done = stats.sent + stats.failed;
    const percent = stats.total
        ? Math.round(done / stats.total * 100) : 0;

    document.getElementById("progressFill").style.width = percent + "%";
    document.getElementById("progressText").textContent = percent + "% completed";
    document.getElementById("progressNumbers").textContent =
        done + " / " + stats.total;
}

function getAddresses() {
    return recipientsInput.value
        .replace(/[,;]/g, "\\n")
        .split(/\\r?\\n/)
        .map(x => x.trim())
        .filter(Boolean);
}

function renderRecipients(addresses) {
    recipientList.replaceChildren();

    addresses.forEach(address => {
        const row = document.createElement("div");
        row.className = "recipient-row";

        const email = document.createElement("span");
        email.className = "recipient-email";
        email.textContent = address;

        const state = document.createElement("span");
        state.className = "recipient-status";
        state.textContent = "Waiting";

        row.append(email, state);
        recipientList.appendChild(row);
    });

    if (!addresses.length) {
        recipientList.textContent = "No recipients yet";
    }
}

function updateRecipient(address, message, cls="") {
    for (const row of recipientList.children) {
        const email = row.querySelector(".recipient-email");
        if (email && email.textContent === address) {
            const state = row.querySelector(".recipient-status");
            state.textContent = message;
            state.className = "recipient-status " + cls;
            break;
        }
    }
}

function handleEvent(data) {
    if (data.event === "start") {
        stats.total = Number(data.total || 0);
        updateStats();
        status(data.message || "Sending started...");
        log(data.message || "Started.");
    }

    else if (data.event === "connected") {
        status(data.message || "Connected to Gmail.");
        log(data.message || "Gmail connected.");
    }

    else if (data.event === "progress") {
        stats.sent = Number(data.sent ?? stats.sent);
        stats.failed = Number(data.failed ?? stats.failed);
        updateStats();

        if (data.status === "accepted_by_gmail") {
            updateRecipient(data.recipient, "Accepted by Gmail", "sent");
            log("Gmail accepted: " + data.recipient, "log-good");
        } else {
            updateRecipient(data.recipient, "Failed", "failed");
            log("Failed: " + data.recipient + (data.error ? " - " + data.error : ""), "log-bad");
        }
    }

    else if (data.event === "error") {
        status(data.message || "Sending error.", "error");
        log(data.message || "Sending error.", "log-bad");
    }

    else if (data.event === "complete") {
        stats.total = Number(data.total ?? stats.total);
        stats.sent = Number(data.sent ?? stats.sent);
        stats.failed = Number(data.failed ?? stats.failed);
        updateStats();
        status(data.message || "Sending finished.", "success");
        log("Finished. Accepted: " + stats.sent + ", failed: " + stats.failed);
    }
}

async function readStream(response) {
    if (!response.body) throw new Error("Streaming is not supported.");

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
        const result = await reader.read();
        if (result.done) break;

        buffer += decoder.decode(result.value, {stream:true});
        const lines = buffer.split("\\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
            if (!line.trim()) continue;
            try {
                handleEvent(JSON.parse(line));
            } catch (e) {
                log("Invalid progress update.", "log-bad");
            }
        }
    }

    buffer += decoder.decode();

    if (buffer.trim()) {
        try { handleEvent(JSON.parse(buffer)); } catch(e) {}
    }
}

form.addEventListener("submit", async function(e) {
    e.preventDefault();

    if (sending) return;

    const addresses = getAddresses();

    if (!addresses.length) {
        status("Please enter recipient email addresses.", "error");
        recipientsInput.focus();
        return;
    }

    if (addresses.length > 25) {
        status("Maximum 25 recipients are allowed.", "error");
        return;
    }

    if (!document.getElementById("consent").checked) {
        status("Please confirm recipient consent.", "error");
        return;
    }

    sending = true;
    sendButton.disabled = true;
    sendButton.textContent = "Sending...";

    stats = {total:addresses.length,sent:0,failed:0};
    updateStats();
    renderRecipients(addresses);

    status("Starting email sending...");
    log("Send request started.");

    const data = new FormData(form);
    data.set("recipients", recipientsInput.value);

    try {
        const response = await fetch("/send", {
            method:"POST",
            body:data,
            credentials:"same-origin",
            cache:"no-store"
        });

        if (response.redirected) {
            window.location.href = response.url;
            return;
        }

        if (!response.ok) {
            let message = "Server error: " + response.status;
            try {
                const result = await response.json();
                message = result.error || message;
            } catch(e) {}
            throw new Error(message);
        }

        await readStream(response);

    } catch(error) {
        status(error.message || "Network error.", "error");
        log(error.message || "Network error.", "log-bad");

    } finally {
        sending = false;
        sendButton.disabled = false;
        sendButton.textContent = "Send All";
    }
});

document.getElementById("clearButton").addEventListener("click", function() {
    if (sending) {
        status("Wait for the current sending process to finish.", "error");
        return;
    }

    form.reset();
    recipientsInput.value = "";
    stats = {total:0,sent:0,failed:0};
    updateStats();
    renderRecipients([]);
    status("Form cleared.");
    log("Form cleared.");
});

document.getElementById("clearLogButton").addEventListener("click", function() {
    activityLog.replaceChildren();
    log("Activity log cleared.");
});

updateStats();
renderRecipients([]);
</script>
</body>
</html>
"""


# =====================================================
# SECURITY HEADERS
# =====================================================

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# =====================================================
# ROUTES
# =====================================================

@app.route("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "email-dashboard",
        "configuration_ready": config_ready()
    })


@app.route("/", methods=["GET"])
def index():
    if not config_ready():
        return (
            "Configuration missing. Add SESSION_SECRET (32+ characters) "
            "and LOGIN_PASSWORD in Vercel Environment Variables, then redeploy.",
            503
        )

    if not logged_in():
        return redirect(url_for("login"))

    return render_template_string(
        DASHBOARD_HTML,
        token=csrf_token()
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if not config_ready():
        return render_template_string(
            LOGIN_HTML,
            error="Server setup incomplete. Configure SESSION_SECRET and LOGIN_PASSWORD."
        ), 503

    if request.method == "GET":
        if logged_in():
            return redirect(url_for("index"))

        return render_template_string(LOGIN_HTML, error="")

    password = request.form.get("password", "")

    if LOGIN_PASSWORD.startswith(("pbkdf2:", "scrypt:")):
        from werkzeug.security import check_password_hash
        valid = check_password_hash(LOGIN_PASSWORD, password)
    else:
        valid = secrets.compare_digest(password, LOGIN_PASSWORD)

    if valid:
        session.clear()
        session["authenticated"] = True
        session.permanent = True
        csrf_token()
        return redirect(url_for("index"))

    return render_template_string(
        LOGIN_HTML,
        error="Incorrect password."
    ), 401


@app.route("/logout", methods=["POST"])
def logout():
    if not logged_in():
        return redirect(url_for("login"))

    if not csrf_valid(request.form.get("csrf_token", "")):
        return "Invalid security token.", 400

    session.clear()
    return redirect(url_for("login"))


# =====================================================
# EMAIL SENDING ROUTE
# =====================================================

@app.route("/send", methods=["POST"])
def send():
    if not config_ready():
        return jsonify({"ok":False,"error":"Server configuration incomplete."}), 503

    if not logged_in():
        return jsonify({"ok":False,"error":"Please log in again."}), 401

    if not csrf_valid(request.form.get("csrf_token", "")):
        return jsonify({"ok":False,"error":"Security token expired. Refresh page."}), 400

    sender_name = request.form.get("sender_name", "").strip()
    sender_email = request.form.get("sender_email", "").strip().lower()
    app_password = request.form.get("app_password", "").replace(" ", "")
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "").strip()
    consent = request.form.get("consent", "").lower().strip()

    if consent not in ("yes", "on", "true", "1"):
        return jsonify({"ok":False,"error":"Recipient consent is required."}), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({"ok":False,"error":"Enter a valid sender name."}), 400

    if not valid_email(sender_email) or not sender_email.endswith(
        ("@gmail.com", "@googlemail.com")
    ):
        return jsonify({"ok":False,"error":"Enter a valid Gmail address."}), 400

    if len(app_password) < 12:
        return jsonify({"ok":False,"error":"Enter your Gmail App Password."}), 400

    if not subject or len(subject) > 200:
        return jsonify({"ok":False,"error":"Enter a subject up to 200 characters."}), 400

    if not body or len(body) > 50000:
        return jsonify({"ok":False,"error":"Enter a message up to 50,000 characters."}), 400

    try:
        recipients = parse_recipients(request.form.get("recipients", ""))
    except ValueError as exc:
        return jsonify({"ok":False,"error":str(exc)}), 400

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
            server = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                timeout=SMTP_TIMEOUT,
                context=ssl.create_default_context()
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
                        state = "rejected"
                    else:
                        sent += 1
                        state = "accepted_by_gmail"

                    yield event_line(
                        "progress",
                        current=index,
                        total=total,
                        sent=sent,
                        failed=failed,
                        recipient=recipient,
                        status=state
                    )

                except smtplib.SMTPAuthenticationError:
                    failed += 1
                    yield event_line(
                        "error",
                        message="Gmail authentication failed. Check your App Password."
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
                    break

                if index < total and SEND_DELAY_SECONDS:
                    time.sleep(SEND_DELAY_SECONDS)

            yield event_line(
                "complete",
                total=total,
                sent=sent,
                failed=failed,
                message="Sending finished. Gmail acceptance does not confirm Inbox placement."
            )

        except smtplib.SMTPAuthenticationError:
            yield event_line(
                "error",
                message="Gmail login failed. Check your App Password."
            )

        except (smtplib.SMTPException, OSError) as exc:
            logger.exception("Gmail SMTP connection failed")
            yield event_line(
                "error",
                message="Gmail connection failed: " + str(exc)[:200]
            )

        except Exception:
            logger.exception("Unexpected sending error")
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
            "Cache-Control":"no-cache, no-transform",
            "X-Accel-Buffering":"no"
        }
    )
