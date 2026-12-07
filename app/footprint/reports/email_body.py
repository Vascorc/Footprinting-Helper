"""Corpo do e-mail do relatório: HTML com as cores da aplicação e a versão em texto simples.

Feito para os clientes de e-mail (Gmail, Outlook incluindo o do Windows, Apple Mail): tabelas, CSS inline,
sem imagens externas, sem JavaScript e sem tipos de letra da web. Todas as células têm cor de fundo e de texto
explícitas, por isso continua legível quando o cliente força o modo claro ou escuro.
Todo o texto que vem da análise (alvos, achados, organização) é escapado.
"""
from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path
from typing import Any

APP_NAME = "Footprinting Helper"

# As cores do tema da aplicação (desktop/app.py: THEMES e SEV_COLORS_BY_THEME, tema claro + barra lateral).
C = {"bg": "#eef2f1", "card": "#ffffff", "line": "#d8e0de", "ink": "#14211f", "muted": "#5d6e6b",
     "accent": "#0b7a75", "soft": "#e0f0ee", "row": "#f5f8f7",
     "head": "#12302f", "head_ink": "#e3ecea", "head_muted": "#a9c2be", "head_accent": "#4cc2b8"}
SEV = {"alta": "#c2341b", "media": "#a86200", "baixa": "#5f6f86"}
SEV_WORD = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
RISK_WORD = {"alta": "Elevado", "media": "Moderado", "baixa": "Baixo"}
FONT = "'Segoe UI', Arial, Helvetica, sans-serif"
TOP_FINDINGS = 5

# Sufixo do ficheiro -> (nome do relatório, para quem é)
ATTACHMENT_INFO = (
    ("_detalhado_falhas.pdf", "Possíveis falhas", "equipa de TI",
     "o que foi encontrado, porque é um risco e como corrigir, com os comandos e os outputs que o provam."),
    ("_detalhado_configuracoes-corretas.pdf", "Configurações corretas e dados obtidos", "equipa de TI",
     "os dados descobertos (domínios, IPs, contactos, tecnologias) e o que foi verificado e está bem configurado, com o comando e a parte do output que o mostra."),
    ("_simplificado.pdf", "Simplificado", "direção e RH",
     "o resumo sem termos técnicos: o nível de risco, o impacto no negócio e o que pedir à equipa."),
)


def attachment_info(name: str) -> tuple[str, str, str]:
    """(título, destinatário, descrição) de um anexo, pelo nome do ficheiro."""
    for suffix, title, who, desc in ATTACHMENT_INFO:
        if name.endswith(suffix):
            return title, who, desc
    return name, "", ""


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _date(value: Any) -> str:
    try:
        return datetime.fromisoformat(str(value)).strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return str(value or "")


def _sev_rank(f: dict[str, Any]) -> int:
    return {"alta": 0, "media": 1, "baixa": 2}.get(f.get("severity"), 3)


def _title(f: dict[str, Any]) -> str:
    try:
        from ..engine.provenance import finding_title
        t = finding_title(f)
    except Exception:  # noqa: BLE001 — um achado antigo ou estranho não pode impedir o envio
        t = ""
    t = (t or str(f.get("text") or "").split(". ", 1)[0]).strip()
    return t[:140]


def subject_for(result: dict[str, Any]) -> str:
    targets = [t.get("target", "") for t in result.get("targets", [])]
    if not targets:
        return f"{APP_NAME}: e-mail de teste"
    return f"Relatório de footprinting: {', '.join(targets)[:120]}"


def _targets(result: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for t in result.get("targets", []):
        s = t.get("summary") or {}
        c = s.get("counts") or {}
        level = s.get("exposure_level") or ("alta" if c.get("alta") else "media" if c.get("media") else "baixa")
        findings = sorted(s.get("findings") or [], key=_sev_rank)[:TOP_FINDINGS]
        out.append({"target": t.get("target", ""), "score": int(s.get("exposure_score") or 0),
                    "level": level if level in SEV else "baixa",
                    "counts": {k: int(c.get(k) or 0) for k in ("alta", "media", "baixa")},
                    "top": [(f.get("severity") if f.get("severity") in SEV else "baixa", _title(f)) for f in findings],
                    "total": sum(int(c.get(k) or 0) for k in ("alta", "media", "baixa"))})
    return out


def render_text(result: dict[str, Any], files: list[Path], organization: str = "") -> str:
    """Versão em texto simples (para quem não vê HTML)."""
    targets = _targets(result)
    if not targets:
        return (f"Este é um e-mail de teste do {APP_NAME}: o envio de e-mail está bem configurado.\n\n"
                "Quando uma análise terminar, o relatório chega assim, com os PDF em anexo.")
    lines = [f"A análise de footprinting {result.get('scan_id')} terminou."
             + (f" Organização: {organization}." if organization else ""), "",
             f"Início: {_date(result.get('started_at'))}   Fim: {_date(result.get('finished_at'))}", ""]
    for t in targets:
        c = t["counts"]
        lines.append(f"{t['target']}: risco {RISK_WORD[t['level']].lower()}, exposição {t['score']}/100 "
                     f"({c['alta']} alta, {c['media']} média, {c['baixa']} baixa)")
        for sev, title in t["top"]:
            lines.append(f"  - [{SEV_WORD[sev]}] {title}")
        lines.append("")
    if files:
        lines.append("O que vai em anexo:")
        for p in files:
            title, who, desc = attachment_info(p.name)
            lines.append(f"  - {p.name}: {title}" + (f" (para a {who})" if who else "") + (f": {desc}" if desc else ""))
        lines.append("")
    lines += ["Documento confidencial: destinado apenas aos destinatários autorizados. Contém informação sensível "
              "sobre a organização; não o reencaminhe.", f"Gerado pelo {APP_NAME}."]
    return "\n".join(lines)


def _badge(text: str, color: str) -> str:
    return (f'<span style="display:inline-block;background:{color};color:#ffffff;font-family:{FONT};font-size:12px;'
            f'font-weight:bold;line-height:16px;padding:3px 10px;border-radius:11px;mso-line-height-rule:exactly">'
            f'{_e(text)}</span>')


def _bar(score: int, color: str) -> str:
    score = max(0, min(100, score))
    filled = f'<td width="{score}%" style="background:{color};height:8px;font-size:0;line-height:0">&nbsp;</td>' if score else ""
    empty = (f'<td width="{100 - score}%" style="background:{C["line"]};height:8px;font-size:0;line-height:0">&nbsp;</td>'
             if score < 100 else "")
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'style="border-collapse:collapse"><tr>{filled}{empty}</tr></table>')


def _count_cells(counts: dict[str, int]) -> str:
    cells = []
    for k in ("alta", "media", "baixa"):
        cells.append(f'<td width="33%" style="background:{C["row"]};border:1px solid {C["line"]};padding:8px 10px;'
                     f'font-family:{FONT}"><div style="font-size:20px;font-weight:bold;color:{SEV[k]}">{counts[k]}</div>'
                     f'<div style="font-size:12px;color:{C["muted"]}">{SEV_WORD[k]}</div></td>')
    return ('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'style="border-collapse:collapse"><tr>{"".join(cells)}</tr></table>')


def _target_block(t: dict[str, Any]) -> str:
    color = SEV[t["level"]]
    top = ""
    if t["top"]:
        rows = "".join(
            f'<tr><td width="70" valign="top" style="padding:6px 0;border-top:1px solid {C["line"]};font-family:{FONT};'
            f'font-size:12px;font-weight:bold;color:{SEV[sev]}">{SEV_WORD[sev]}</td>'
            f'<td valign="top" style="padding:6px 0;border-top:1px solid {C["line"]};font-family:{FONT};font-size:14px;'
            f'color:{C["ink"]}">{_e(title)}</td></tr>' for sev, title in t["top"])
        more = (f'<p style="margin:6px 0 0;font-family:{FONT};font-size:12px;color:{C["muted"]}">'
                f'Mais {t["total"] - len(t["top"])} no relatório de possíveis falhas.</p>'
                if t["total"] > len(t["top"]) else "")
        top = (f'<p style="margin:16px 0 6px;font-family:{FONT};font-size:13px;font-weight:bold;color:{C["ink"]}">'
               f'Principais achados</p><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
               f'border="0" style="border-collapse:collapse">{rows}</table>{more}')
    else:
        top = (f'<p style="margin:16px 0 0;font-family:{FONT};font-size:14px;color:{C["ink"]}">'
               'Não foram encontradas possíveis falhas.</p>')
    return (
        f'<tr><td style="background:{C["card"]};padding:20px 28px 22px;border-top:1px solid {C["line"]}">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td valign="middle" style="font-family:{FONT};font-size:18px;font-weight:bold;color:{C["accent"]}">'
        f'{_e(t["target"])}</td>'
        f'<td valign="middle" align="right">{_badge("Risco " + RISK_WORD[t["level"]].lower(), color)}</td>'
        f'</tr></table>'
        f'<p style="margin:12px 0 6px;font-family:{FONT};font-size:13px;color:{C["muted"]}">Exposição '
        f'<b style="color:{C["ink"]}">{t["score"]}/100</b></p>{_bar(t["score"], color)}'
        f'<div style="height:14px;line-height:14px;font-size:0">&nbsp;</div>{_count_cells(t["counts"])}{top}'
        f'</td></tr>')


def render_html(result: dict[str, Any], files: list[Path], organization: str = "") -> str:
    """O e-mail em HTML, com as cores da aplicação."""
    targets = _targets(result)
    if targets:
        intro = (f'A análise de footprinting <b style="color:{C["ink"]}">{_e(result.get("scan_id"))}</b> terminou.'
                 + (f' Organização: <b style="color:{C["ink"]}">{_e(organization)}</b>.' if organization else ""))
        when = f'{_e(_date(result.get("started_at")))} &ndash; {_e(_date(result.get("finished_at")))}'
        title = "Relatório de footprinting"
    else:
        intro = "Este é um e-mail de teste: o envio de e-mail está bem configurado. Quando uma análise terminar, o " \
                "relatório chega assim, com os PDF em anexo."
        when = _e(datetime.now().strftime("%d/%m/%Y %H:%M"))
        title = "E-mail de teste"
    blocks = "".join(_target_block(t) for t in targets)
    attach = ""
    if files:
        rows = []
        for p in files:
            name, who, desc = attachment_info(p.name)
            rows.append(
                f'<tr><td valign="top" width="14" style="padding:8px 0;font-family:{FONT};font-size:14px;'
                f'color:{C["accent"]}">&#9632;</td><td style="padding:8px 0 8px 8px;font-family:{FONT};font-size:14px;'
                f'color:{C["ink"]}"><b>{_e(name)}</b>' + (f' <span style="color:{C["muted"]}">(para a {_e(who)})</span>' if who else "")
                + (f'<br><span style="font-size:13px;color:{C["muted"]}">{_e(desc)}</span>' if desc else "")
                + f'<br><span style="font-size:12px;color:{C["muted"]}">{_e(p.name)}</span></td></tr>')
        attach = (f'<tr><td style="background:{C["soft"]};padding:18px 28px;border-top:1px solid {C["line"]}">'
                  f'<p style="margin:0 0 4px;font-family:{FONT};font-size:15px;font-weight:bold;color:{C["ink"]}">'
                  f'O que vai em anexo</p><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                  f'border="0">{"".join(rows)}</table></td></tr>')
    preheader = _e(render_text(result, [], organization).split("\n", 1)[0])
    return f"""<!DOCTYPE html>
<html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light">
<title>{_e(subject_for(result))}</title></head>
<body style="margin:0;padding:0;background:{C["bg"]}">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:{C["bg"]}">{preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:{C["bg"]}">
<tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0"
 style="width:100%;max-width:640px;border-collapse:separate;background:{C["card"]};border:1px solid {C["line"]};border-radius:12px;overflow:hidden">
<tr><td style="background:{C["head"]};padding:22px 28px;border-bottom:3px solid {C["head_accent"]}">
<p style="margin:0;font-family:{FONT};font-size:13px;font-weight:bold;letter-spacing:1px;color:{C["head_accent"]}">{_e(APP_NAME.upper())}</p>
<p style="margin:6px 0 0;font-family:{FONT};font-size:22px;font-weight:bold;color:{C["head_ink"]}">{title}</p>
<p style="margin:4px 0 0;font-family:{FONT};font-size:13px;color:{C["head_muted"]}">{when}</p>
</td></tr>
<tr><td style="background:{C["card"]};padding:20px 28px 18px;font-family:{FONT};font-size:14px;line-height:21px;color:{C["muted"]}">{intro}</td></tr>
{blocks}{attach}
<tr><td style="background:{C["row"]};padding:16px 28px;border-top:1px solid {C["line"]};font-family:{FONT};font-size:12px;line-height:18px;color:{C["muted"]}">
<b style="color:{C["ink"]}">Documento confidencial</b>: destinado apenas aos destinatários autorizados. Contém informação
sensível sobre a organização; não o reencaminhe.<br>Gerado pelo {_e(APP_NAME)}.</td></tr>
</table></td></tr></table></body></html>
"""
