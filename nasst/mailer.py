"""Outgoing e-mail. Optional: without SMTP settings the message is only logged."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app


def mail_configured() -> bool:
    cfg = current_app.config
    return bool(cfg["SMTP_HOST"] and cfg["MAIL_FROM"])


def send_mail(to: str, subject: str, body: str) -> bool:
    cfg = current_app.config
    if not mail_configured():
        current_app.logger.warning("SMTP is not configured - e-mail to %s not sent: %s", to, subject)
        return False
    message = EmailMessage()
    message["From"] = cfg["MAIL_FROM"]
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    try:
        context = ssl.create_default_context()
        if cfg["SMTP_PORT"] == 465:
            server = smtplib.SMTP_SSL(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15, context=context)
        else:
            server = smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15)
        with server:
            if cfg["SMTP_PORT"] != 465:
                server.starttls(context=context)
            if cfg["SMTP_USER"]:
                server.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            server.send_message(message)
        return True
    except (smtplib.SMTPException, OSError) as exc:
        current_app.logger.error("Could not send e-mail to %s: %s", to, exc)
        return False
