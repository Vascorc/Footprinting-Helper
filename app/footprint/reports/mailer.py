"""Envio do relatório por e-mail (SMTP)."""
from __future__ import annotations

import mimetypes
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any


class MailError(Exception):
    pass


def send_report(smtp: dict[str, Any], recipients: str | list[str], result: dict[str, Any],
                attachments: list[str]) -> list[str]:
    """Envia os relatórios em anexo. Devolve a lista de destinatários."""
    to = [r.strip() for r in (recipients.replace(";", ",").split(",") if isinstance(recipients, str) else recipients) if r.strip()]
    if not to:
        raise MailError("Nenhum destinatário definido.")
    if not smtp.get("host"):
        raise MailError("Servidor SMTP não configurado (Definições > E-mail).")
    sender = smtp.get("sender") or smtp.get("username")
    if not sender:
        raise MailError("Remetente não configurado.")

    targets = result.get("targets", [])
    lines = [f"A análise de footprinting {result.get('scan_id')} terminou.", "",
             f"Inicio: {result.get('started_at')}", f"Fim: {result.get('finished_at')}", ""]
    for t in targets:
        s = t.get("summary", {})
        c = s.get("counts", {})
        lines.append(f"- {t.get('target')}: exposição {s.get('exposure_score', 0)}/100 "
                     f"({c.get('alta', 0)} alta, {c.get('media', 0)} media, {c.get('baixa', 0)} baixa)")
    lines += ["", "O relatório segue em anexo. Contem informação sensível sobre a organização; não o reencaminhe para fora."]

    msg = EmailMessage()
    msg["Subject"] = f"Relatório de footprinting: {', '.join(t.get('target', '') for t in targets)[:120]}"
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content("\n".join(lines))
    for path in attachments:
        p = Path(path)
        if not p.exists():
            continue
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
