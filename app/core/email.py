from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from app.config import get_settings

class EmailError(Exception):
    pass

def send_message(to_email: str, subject: str, text_body: str, html_body: str | None = None) -> None:
    settings = get_settings()
    if not settings.smtp_user or not settings.smtp_password:
        raise EmailError("SMTP is not configured (SMTP_USER / SMTP_PASSWORD missing)")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_user
    msg["To"] = to_email
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    try:
        if settings.smtp_port == 465:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, context=context, timeout=30) as server:
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as server:
                server.starttls(context=ssl.create_default_context())
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
    except Exception as exc:  # pragma: no cover
        raise EmailError(f"Failed to send email to {to_email}: {exc}") from exc

def send_invite_email(to_email: str, full_name: str, activation_url: str, ttl_hours: int) -> None:
    subject = "Your SecureShare account invitation"
    text_body = (
        f"Hello {full_name},\n\n"
        "An administrator has created a SecureShare account for you.\n"
        "Use the link below to activate it. You will set a password and "
        "enable two-factor authentication on a single screen.\n\n"
        f"{activation_url}\n\n"
        f"This invitation link expires in {ttl_hours} hours and can be used only once.\n\n"
        "If you did not expect this email, you can safely ignore it.\n\n"
        "— SecureShare"
    )
    html_body = f"""\
<html>
  <body style="font-family: -apple-system, Segoe UI, Roboto, sans-serif; color: #1F2329;">
    <p>Hello {full_name},</p>
    <p>An administrator has created a SecureShare account for you.
       Use the button below to activate it. You will set a password and enable
       two-factor authentication on a single screen.</p>
    <p>
      <a href="{activation_url}"
         style="display:inline-block;padding:10px 18px;background:#3B6EA5;color:#fff;
                text-decoration:none;border-radius:8px;">Activate your account</a>
    </p>
    <p style="color:#6B7280;font-size:14px;">Or open this link:<br>{activation_url}</p>
    <p style="color:#6B7280;font-size:14px;">This invitation expires in {ttl_hours} hours
       and can be used only once.</p>
    <p style="color:#6B7280;font-size:14px;">— SecureShare</p>
  </body>
</html>"""
    send_message(to_email, subject, text_body, html_body)
