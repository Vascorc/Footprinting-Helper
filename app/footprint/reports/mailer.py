"""Envio do relatório por e-mail, pelo servidor SMTP configurado em Definições > E-mail.

O e-mail vai em HTML (com as cores da aplicação, ver email_body.py) e em texto simples, com os 3 PDF em anexo.
"""
from __future__ import annotations

import mimetypes
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from . import email_body


class MailError(Exception):
    pass


MB = 1024 * 1024
SIZE_LIMIT = 25 * MB      # tamanho máximo da mensagem (anexos em base64 + corpo), como no Gmail


def send_report(smtp: dict[str, Any], recipients: str | list[str], result: dict[str, Any],
                attachments: list[str], organization: str = "") -> list[str]:
    """Envia o e-mail (HTML com as cores da app + texto simples) com os relatórios em anexo.

    Devolve a lista de destinatários. Os anexos normais são os 3 PDF de builder.email_pdfs().
    """
    to = [r.strip() for r in (recipients.replace(";", ",").split(",") if isinstance(recipients, str) else recipients) if r.strip()]
    if not to:
        raise MailError("Nenhum destinatário definido.")
    if not smtp.get("host"):
        raise MailError("Servidor SMTP não configurado (Definições > E-mail).")
    sender = smtp.get("sender") or smtp.get("username")
    if not sender:
        raise MailError("Remetente não configurado.")

    files = [Path(p) for p in attachments if Path(p).exists()]
    subject = email_body.subject_for(result)
    text = email_body.render_text(result, files, organization)
    html_body = email_body.render_html(result, files, organization)
    check_size(files, len(text.encode()) + len(html_body.encode()))

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    for p in files:
        ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        main, sub = ctype.split("/", 1)
        msg.add_attachment(p.read_bytes(), maintype=main, subtype=sub, filename=p.name)

    port = int(smtp.get("port") or 587)
    security = smtp.get("security", "starttls")
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(smtp["host"], port, timeout=30, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(smtp["host"], port, timeout=30)
        with server:
            if security == "starttls":
                server.starttls(context=ssl.create_default_context())
            if smtp.get("username"):
                server.login(smtp["username"], smtp.get("password", ""))
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"Falha no envio: {type(exc).__name__}: {exc}") from exc
    return to


def check_size(files: list[Path], body_bytes: int = 0) -> None:
    """MailError se a mensagem passar o limite do servidor (os anexos crescem um terço com o base64)."""
    total = body_bytes + sum((p.stat().st_size + 2) // 3 * 4 for p in files)
    if total > SIZE_LIMIT:
        raise MailError(f"O e-mail ficava com {total / MB:.1f} MB e o limite da maioria dos servidores (ex.: Gmail) é "
                        f"{SIZE_LIMIT // MB} MB. Reduza as secções do relatório (Definições > Relatórios) ou envie os "
                        "PDF por outro meio.")
