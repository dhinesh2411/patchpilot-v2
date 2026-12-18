"""Tenant-configured SMTP delivery with implicit TLS and one approved recipient."""
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path


def validate(config):
    if not re.fullmatch(r"[a-zA-Z0-9.-]+",config.get("smtpHost","")):
        raise ValueError("A relay hostname is required")
    for key in ("from","to"):
        if not re.fullmatch(r"[^\s<>@,;]+@[^\s<>@,;]+",config.get(key,"")):
            raise ValueError("Use one email address per route field")


def send(config, event, text, transport=smtplib.SMTP_SSL):
    msg=EmailMessage()
    msg["From"],msg["To"]=config["from"],config["to"]
    msg["Subject"]="Autonomous SOC Workbench · "+event["severity"]+" case update"
    msg["Message-ID"]=f'<case-{event["id"]}@{config["from"].rsplit("@",1)[1]}>'
    msg.set_content(text)
    try:
        with transport(config["smtpHost"],int(config.get("smtpPort",465)),timeout=8,context=ssl.create_default_context()) as relay:
            if config.get("smtpUser"):
                relay.login(config["smtpUser"],Path(config["passwordFile"]).read_text().strip())
            refused=relay.send_message(msg)
            return 422 if refused else 202
    except smtplib.SMTPResponseException as exc:
        return 503 if 400<=exc.smtp_code<500 else 422
    except (OSError,smtplib.SMTPException):
        return 503
