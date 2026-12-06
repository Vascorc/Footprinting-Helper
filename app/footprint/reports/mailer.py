"""Envio do relatório por e-mail.

Dois modos (Definições > E-mail, chave "mode" em settings["smtp"]):
  - "pessoal": o servidor SMTP da organização ou de uma conta (Gmail, Outlook...);
  - "brevo": o serviço Brevo (plano gratuito limitado a 300 e-mails por dia), pela API HTTP, sem servidor próprio.
    A chave da API fica guardada só neste computador. O remetente não se escreve: é um dos remetentes
    verificados da conta, lido pela API (o escolhido fica guardado em "sender").
"""
from __future__ import annotations

import base64
import mimetypes
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from . import email_body


class MailError(Exception):
    pass


MAIL_MODES = {"pessoal": "Servidor pessoal (SMTP)", "brevo": "Serviço limitado: Brevo (300 e-mails por dia)"}
BREVO_URL = "https://www.brevo.com/pt/"
BREVO_KEYS_URL = "https://app.brevo.com/settings/keys/api"
BREVO_SENDERS_URL = "https://app.brevo.com/senders"
BREVO_API = "https://api.brevo.com/v3/smtp/email"
BREVO_SENDERS_API = "https://api.brevo.com/v3/senders"
DEFAULT_SENDER_NAME = "Footprinting Helper"
MB = 1024 * 1024
# Tamanho máximo da mensagem (anexos em base64 + corpo): o Gmail aceita 25 MB; o Brevo, 20 MB por e-mail.
SIZE_LIMIT = {"pessoal": 25 * MB, "brevo": 20 * MB}


def mail_mode(smtp: dict[str, Any]) -> str:
    return "brevo" if smtp.get("mode") == "brevo" else "pessoal"


def describe_sender(smtp: dict[str, Any]) -> str:
    """Frase curta para as Definições: por onde vão os e-mails (vazio se ainda não estiver configurado)."""
    if mail_mode(smtp) == "brevo":
        return "o serviço Brevo (até 300 e-mails por dia)" if smtp.get("api_key") else ""
    return smtp.get("host") or ""


def send_report(smtp: dict[str, Any], recipients: str | list[str], result: dict[str, Any],
                attachments: list[str], organization: str = "") -> list[str]:
    """Envia o e-mail (HTML com as cores da app + texto simples) com os relatórios em anexo.

    Devolve a lista de destinatários. Os anexos normais são os 3 PDF de builder.email_pdfs().
    """
    to = [r.strip() for r in (recipients.replace(";", ",").split(",") if isinstance(recipients, str) else recipients) if r.strip()]
    if not to:
        raise MailError("Nenhum destinatário definido.")
    brevo = mail_mode(smtp) == "brevo"
    if brevo and not smtp.get("api_key"):
        raise MailError("Chave da API do Brevo não configurada (Definições > E-mail).")
    if not brevo and not smtp.get("host"):
        raise MailError("Servidor SMTP não configurado (Definições > E-mail).")
    sender = smtp.get("sender") or ("" if brevo else smtp.get("username"))
    if not sender and not brevo:
        raise MailError("Remetente não configurado.")

    files = [Path(p) for p in attachments if Path(p).exists()]
    subject = email_body.subject_for(result)
    text = email_body.render_text(result, files, organization)
    html_body = email_body.render_html(result, files, organization)
    check_size(files, mail_mode(smtp), len(text.encode()) + len(html_body.encode()))
    if brevo:
        return _send_brevo(smtp, sender, to, subject, text, files, html_body)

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


def check_size(files: list[Path], mode: str, body_bytes: int = 0) -> None:
    """MailError se a mensagem passar o limite do servidor (os anexos crescem um terço com o base64)."""
    total = body_bytes + sum((p.stat().st_size + 2) // 3 * 4 for p in files)
    limit = SIZE_LIMIT.get(mode, SIZE_LIMIT["pessoal"])
    if total > limit:
        where = "do Brevo" if mode == "brevo" else "da maioria dos servidores (ex.: Gmail)"
        raise MailError(f"O e-mail ficava com {total / MB:.1f} MB e o limite {where} é {limit // MB} MB. "
                        "Reduza as secções do relatório (Definições > Relatórios) ou envie os PDF por outro meio.")


def _send_brevo(cfg: dict[str, Any], sender: str, to: list[str], subject: str, text: str, files: list[Path],
                html_body: str = "") -> list[str]:
    """Envio pela API transacional do Brevo (POST /v3/smtp/email)."""
    if not sender:      # ainda não foi escolhido: usar o primeiro remetente verificado da conta
        senders = brevo_senders(cfg["api_key"])
        if not senders:
            raise MailError(NO_SENDER)
        sender = senders[0]
    payload: dict[str, Any] = {
        "sender": {"email": sender, "name": cfg.get("sender_name") or DEFAULT_SENDER_NAME},
        "to": [{"email": r} for r in to],
        "subject": subject,
        "textContent": text,
    }
    if html_body:
        payload["htmlContent"] = html_body
    if files:
        # O Brevo só aceita algumas extensões em anexo: o Markdown e o JSON seguem como .txt.
        payload["attachment"] = [{"content": base64.b64encode(p.read_bytes()).decode("ascii"),
                                  "name": p.name + (".txt" if p.suffix.lower() in (".md", ".json") else "")}
                                 for p in files]
    r = _brevo_request("POST", BREVO_API, cfg["api_key"], payload)
    if r.status_code >= 300:
        raise MailError(brevo_error(r.status_code, _detail(r), sending=True))
    return to


def _brevo_request(method: str, url: str, api_key: str, payload: dict[str, Any] | None = None):
    import httpx

    from ..engine.net import tls_verify
    try:
        with httpx.Client(timeout=60, verify=tls_verify()) as client:
            return client.request(method, url, json=payload, headers={"api-key": api_key, "accept": "application/json"})
    except httpx.HTTPError as exc:
        raise MailError(f"Não foi possível contactar o Brevo: {type(exc).__name__}: {exc}") from exc


def _detail(r) -> str:
    try:
        return str(r.json().get("message") or r.text)[:300]
    except ValueError:
        return r.text[:300]


def brevo_error(status: int, detail: str = "", sending: bool = False) -> str:
    """Mensagem em português para uma resposta de erro do Brevo."""
    if status == 401:
        return "Chave da API do Brevo inválida ou desativada. Crie uma nova em " + BREVO_KEYS_URL + "."
    if status in (402, 429):
        return ("Limite do Brevo atingido: o plano gratuito permite cerca de 300 e-mails por dia. "
                "Tente amanhã ou mude de plano.")
    if status == 400 and sending:
        return ("O Brevo recusou o envio: confirme que o remetente está verificado em " + BREVO_SENDERS_URL +
                (f" (resposta: {detail})" if detail else "") + ".")
    if status == 403:
        return "O Brevo recusou o pedido (conta por ativar ou IP não autorizado nas definições de segurança da conta)."
    return f"O Brevo recusou o pedido (HTTP {status})" + (f": {detail}" if detail else "") + "."


NO_SENDER = ("A conta do Brevo ainda não tem nenhum remetente verificado. Adicione e verifique o e-mail que vai "
             "enviar os relatórios em " + BREVO_SENDERS_URL + ".")


def brevo_senders(api_key: str) -> list[str]:
    """E-mails dos remetentes verificados (ativos) da conta, pela ordem do Brevo (GET /v3/senders)."""
    if not (api_key or "").strip():
        raise MailError("Indique a chave da API do Brevo.")
    r = _brevo_request("GET", BREVO_SENDERS_API, api_key.strip())
    if r.status_code >= 300:
        raise MailError(brevo_error(r.status_code, _detail(r)))
    try:
        data = r.json()
    except ValueError:
        data = {}
    out: list[str] = []
    for item in data.get("senders") or []:
        email = str(item.get("email") or "").strip()
        if email and item.get("active", True) and email not in out:
            out.append(email)
    return out


def test_brevo(api_key: str, preferred: str = "") -> dict[str, Any]:
    """Testa a chave e lê os remetentes verificados. Devolve {"message", "senders", "sender"}; MailError se falhar.

    "sender" é o remetente a usar: o preferido (o que já estava escolhido) se ainda estiver verificado, senão o primeiro.
    """
    senders = brevo_senders(api_key)
    if not senders:
        raise MailError("A chave funciona, mas " + NO_SENDER[0].lower() + NO_SENDER[1:])
    sender = preferred if preferred in senders else senders[0]
    extra = f" ({len(senders)} remetentes verificados: pode escolher outro em \"Enviar como\")" if len(senders) > 1 else ""
    return {"message": f"Ligação bem-sucedida, vai enviar como {sender}.{extra}", "senders": senders, "sender": sender}
