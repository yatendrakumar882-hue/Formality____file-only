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


BATCH_SIZE = 4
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
    return session.get(
        "authenticated"
    ) is True


# =========================================================
# SPINTAX - ALWAYS ON
# =========================================================

SPINTAX_RE = re.compile(
    r"\{([^{}]+)\}"
)


def expand_spintax(text):

    def replace_match(match):

        options = [
            option.strip()
            for option in match.group(1).split("|")
            if option.strip()
        ]

        if len(options) < 2:
            return match.group(0)

        return random.choice(options)

    return SPINTAX_RE.sub(
        replace_match,
        text
    )


def chunk_recipients(recipients, size=BATCH_SIZE):
    return [
        recipients[i:i + size]
        for i in range(0, len(recipients), size)
    ]


def html_to_plain_text(html_content):
    text = re.sub(r"<\s*br\s*/?>", "\n", html_content, flags=re.I)
    text = re.sub(r"</\s*(p|div|li|h[1-6]|tr)\s*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    text = html_lib.unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip() or "Hello,\n\nPlease view this message."


def build_clean_message(sender_name, sender_gmail, recipient, subject, body, is_html):
    clean_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()
    clean_subject = re.sub(r"[\r\n]+", " ", subject).strip()
    domain_part = sender_gmail.split("@", 1)[1] if "@" in sender_gmail else "gmail.com"

    if is_html:
        msg = MIMEMultipart("alternative")
        plain_fallback = html_to_plain_text(body)
        part_plain = MIMEText(plain_fallback, "plain", "utf-8")
        part_html = MIMEText(body, "html", "utf-8")
        msg.attach(part_plain)
        msg.attach(part_html)
    else:
        msg = MIMEText(body, "plain", "utf-8")

    msg["Subject"] = clean_subject
    msg["From"] = formataddr((clean_sender_name, sender_gmail))
    msg["To"] = recipient
    msg["Reply-To"] = formataddr((clean_sender_name, sender_gmail))
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
    msg["Auto-Submitted"] = "no"
    return msg


def connect_gmail_smtp(gmail, app_password):
    context = ssl.create_default_context()
    server = smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=25
    )
    server.login(gmail, app_password)
    return server


def send_with_retry(server, gmail, app_password, recipient, message, max_retries=2):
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
            return False, server, f"Authentication error: {exc}"
        except (smtplib.SMTPServerDisconnected, smtplib.SMTPException, OSError) as exc:
            last_err = exc
            if attempt < max_retries:
                time.sleep(1.5 * (attempt + 1))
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

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if authenticated():
        return redirect(
            url_for("home")
        )

    error = None

    if request.method == "POST":

        password = str(
            request.form.get(
                "password",
                ""
            )
        )

        configured_password = os.environ.get(
            "LOGIN_PASSWORD",
            ""
        )

        if not configured_password:

            error = (
                "LOGIN_PASSWORD is not configured."
            )

        elif secrets.compare_digest(
            password,
            configured_password
        ):

            session["authenticated"] = True

            return redirect(
                url_for("home")
            )

        else:

            error = "Incorrect password."

    return render_template(
        "login.html",
        error=error
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("login")
    )


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():

    if not authenticated():

        return redirect(
            url_for("login")
        )

    return render_template(
        "index.html"
    )


# =========================================================
# SEND BATCH (1 BATCH = 4 EMAILS, MAX 6 BATCHES = 24)
# =========================================================

@app.route(
    "/send-batch",
    methods=["POST"]
)
def send_batch():

    if not authenticated():

        return jsonify({
            "success": False,
            "message": "Authentication required."
        }), 401


    data = request.get_json(
        silent=True
    ) or {}


    sender_name = str(
        data.get(
            "sender_name",
            ""
        )
    ).strip()


    gmail = str(
        data.get(
            "gmail",
            ""
        )
    ).strip().lower()


    app_password = str(
        data.get(
            "app_password",
            ""
        )
    ).replace(" ", "").strip()


    subject = str(
        data.get(
            "subject",
            ""
        )
    ).strip()


    body = str(
        data.get(
            "body",
            ""
        )
    )


    is_html = bool(
        data.get(
            "is_html",
            False
        )
    )


    recipients = data.get(
        "recipients",
        []
    )


    if not sender_name:

        return jsonify({
            "success": False,
            "message": "Sender Name is required."
        }), 400


    if not valid_email(gmail):

        return jsonify({
            "success": False,
            "message": "Enter a valid Gmail address."
        }), 400


    if not app_password:

        return jsonify({
            "success": False,
            "message": "Google App Password is required."
        }), 400


    if not subject:

        return jsonify({
            "success": False,
            "message": "Email subject is required."
        }), 400


    if not body.strip():

        return jsonify({
            "success": False,
            "message": "Message body is required."
        }), 400


    if not isinstance(
        recipients,
        list
    ):

        return jsonify({
            "success": False,
            "message": "Invalid recipient list."
        }), 400


    clean_recipients = []


    for item in recipients:

        email = str(
            item
        ).strip().lower()


        if not valid_email(email):
            continue


        if email not in clean_recipients:

            clean_recipients.append(
                email
            )


    clean_recipients = clean_recipients[
        :MAX_RECIPIENTS
    ]


    if not clean_recipients:

        return jsonify({
            "success": False,
            "message": "No valid recipients found."
        }), 400


    batches = chunk_recipients(clean_recipients, BATCH_SIZE)


    @stream_with_context
    def generate():

        total = len(clean_recipients)
        total_batches = len(batches)

        sent_count = 0
        failed_count = 0
        remaining = total


        yield (
            json.dumps({
                "type": "start",
                "total": total,
                "batch_size": BATCH_SIZE,
                "total_batches": total_batches,
                "sent": 0,
                "failed": 0,
                "remaining": total
            }) + "\n"
        )


        server = None

        try:
            server = connect_gmail_smtp(gmail, app_password)

            for batch_index, batch_list in enumerate(batches, start=1):

                yield (
                    json.dumps({
                        "type": "batch_start",
                        "batch": batch_index,
                        "total_batches": total_batches,
                        "batch_size": len(batch_list),
                        "total": total,
                        "sent": sent_count,
                        "failed": failed_count,
                        "remaining": remaining
                    }) + "\n"
                )

                for idx_in_batch, recipient in enumerate(batch_list):

                    final_subject = expand_spintax(subject)
                    final_body = expand_spintax(body)

                    message = build_clean_message(
                        sender_name=sender_name,
                        sender_gmail=gmail,
                        recipient=recipient,
                        subject=final_subject,
                        body=final_body,
                        is_html=is_html
                    )

                    ok, server, err_msg = send_with_retry(
                        server=server,
                        gmail=gmail,
                        app_password=app_password,
                        recipient=recipient,
                        message=message,
                        max_retries=2
                    )

                    if ok:
                        sent_count += 1
                        remaining -= 1

                        yield (
                            json.dumps({
                                "type": "progress",
                                "batch": batch_index,
                                "total_batches": total_batches,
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
                                "batch": batch_index,
                                "total_batches": total_batches,
                                "email": recipient,
                                "result": "failed",
                                "error": err_msg,
                                "total": total,
                                "sent": sent_count,
                                "failed": failed_count,
                                "remaining": remaining
                            }) + "\n"
                        )

                    if idx_in_batch < len(batch_list) - 1:
                        time.sleep(random.uniform(0.9, 1.8))

                if batch_index < total_batches:
                    time.sleep(random.uniform(2.5, 4.5))

        except smtplib.SMTPAuthenticationError:

            yield (
                json.dumps({
                    "type": "error",
                    "message":
                    "Gmail authentication failed. Check Gmail and App Password.",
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
                    "message":
                    f"SMTP connection error: {str(exc)}",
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
                    "message":
                    f"Server error: {str(exc)}",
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
                "type": "complete",
                "success": True,
                "message":
                "sending compleate Babu❤️",
                "total": total,
                "sent": sent_count,
                "failed": failed_count,
                "remaining": remaining
            }) + "\n"
        )


    return Response(
        generate(),
        content_type=(
            "application/x-ndjson; charset=utf-8"
        ),
        headers={
            "Cache-Control":
            "no-cache, no-transform",
            "X-Accel-Buffering":
            "no"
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
        "batch_size": BATCH_SIZE,
        "max_batches": MAX_BATCHES,
        "max_recipients": MAX_RECIPIENTS,
        "spintax": "always_on"
    })


if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
