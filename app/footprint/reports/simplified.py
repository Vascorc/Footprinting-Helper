"""Relatório simplificado, para a direção e os RH: linguagem simples, sem comandos, cabeçalhos HTTP nem IDs de CVE.

Sai do mesmo modelo de blocos do relatório detalhado (reports/builder.py), por isso o PDF, o HTML e o Markdown dizem
o mesmo. Agrupa os achados por temas, explica o impacto no negócio e termina com as ações recomendadas, cada uma com
um responsável sugerido.
"""
from __future__ import annotations

import re
from typing import Any

from ..engine.provenance import infer_kind

Block = dict[str, Any]
SEV_ORDER = {"alta": 0, "media": 1, "baixa": 2}
RISK_WORD = {"alta": "Elevado", "media": "Moderado", "baixa": "Baixo"}

TI, RH, DIR = "Equipa de TI", "RH/Formação", "Direção"

# Tema -> (título, impacto no negócio). A ordem é a do relatório.
THEMES: list[tuple[str, str, str]] = [
    ("pessoas", "Pessoas e contactos expostos",
     "Nomes e e-mails públicos são a matéria-prima do phishing: mensagens falsas que parecem vir de um colega ou de "
     "um fornecedor e levam alguém a entregar a palavra-passe ou a pagar uma fatura falsa."),
    ("cve", "Sistemas desatualizados com falhas conhecidas",
     "Há software com falhas de segurança já conhecidas e publicadas (as chamadas CVE). Os atacantes usam programas "
     "automáticos que procuram exatamente estas versões, por isso o risco de intrusão é real até serem atualizadas."),
    ("servicos", "Serviços expostos na Internet",
     "Alguns serviços internos (por exemplo bases de dados ou acesso remoto) aceitam ligações a partir de qualquer "
     "ponto da Internet. Cada serviço exposto é uma porta de entrada que pode ser atacada a qualquer hora."),
    ("email", "Proteção do e-mail contra falsificação",
     "Sem estas regras, qualquer pessoa pode enviar e-mails que parecem vir do domínio da organização, para clientes, "
     "fornecedores ou colaboradores. Isto facilita fraudes e prejudica a reputação."),
    ("site", "Segurança do site",
     "O site não ativa todas as proteções recomendadas para quem o visita. Isto não significa que o site foi atacado, "
     "mas torna mais fácil enganar ou espiar os visitantes."),
    ("tecnica", "Informação técnica pública",
     "Há pormenores técnicos à vista de todos (que programas e versões são usados, nomes de sistemas internos, "
     "ficheiros que não deviam estar públicos). Não é uma falha por si, mas poupa trabalho a quem prepara um ataque."),
    ("organizacao", "Informação pública sobre a organização",
     "Informação que qualquer pessoa encontra sobre a organização e os seus fornecedores. Serve de contexto e ajuda "
     "a perceber o que um atacante sabe antes de começar."),
]

KIND_THEME = {
    "emails": "pessoas", "doc_authors": "pessoas", "whois_contacts": "pessoas",
    "cve": "cve", "cve_rest": "cve", "exploit_service": "cve", "shodan_cves": "cve",
    "port": "servicos", "port_diff": "servicos", "shodan_ports": "servicos",
    "spf": "email", "dmarc": "email",
    "https": "site", "sec_header": "site", "cookie": "site", "form_password": "site", "sri": "site",
    "security_txt": "site",
    "header_leak": "tecnica", "tech_version": "tecnica", "error_page": "tecnica", "html_comment": "tecnica",
    "source_maps": "tecnica", "doc_software": "tecnica", "sensitive_files": "tecnica", "url_params": "tecnica",
    "axfr": "tecnica", "caa": "tecnica", "single_ns": "tecnica", "ct_subdomains": "tecnica", "robots": "tecnica",
    "port_cdn": "tecnica",
    "whois_expiry": "organizacao", "provider": "organizacao",
}

# Tipo de achado -> (prioridade base, responsável, ação recomendada). Menor prioridade = mais importante.
ACTIONS: dict[str, tuple[int, str, str]] = {
    "cve": (0, TI, "Atualizar com urgência o software com falhas conhecidas, começando pelas mais graves."),
    "exploit_service": (0, TI, "Atualizar com urgência o software com falhas conhecidas, começando pelas mais graves."),
    "shodan_cves": (1, TI, "Atualizar com urgência o software com falhas conhecidas, começando pelas mais graves."),
    "cve_rest": (6, TI, "Incluir as restantes atualizações de software no ciclo normal de manutenção."),
    "port": (0, TI, "Fechar à Internet os serviços que não precisam de estar públicos (bases de dados, acesso "
                    "remoto) ou pô-los atrás de uma VPN."),
    "shodan_ports": (1, TI, "Fechar à Internet os serviços que não precisam de estar públicos (bases de dados, acesso "
                            "remoto) ou pô-los atrás de uma VPN."),
    "port_diff": (3, TI, "Confirmar se as alterações nos serviços abertos foram intencionais."),
    "https": (0, TI, "Ativar a ligação cifrada (HTTPS) em todo o site."),
    "form_password": (0, TI, "Corrigir os formulários que enviam palavras-passe de forma insegura."),
    "axfr": (1, TI, "Deixar de entregar a qualquer pessoa a lista completa de nomes e endereços nos servidores de "
                    "nomes (DNS)."),
    "spf": (1, TI, "Configurar a proteção do e-mail contra falsificação do remetente (regras SPF e DMARC)."),
    "dmarc": (1, TI, "Configurar a proteção do e-mail contra falsificação do remetente (regras SPF e DMARC)."),
    "emails": (2, RH, "Formação anti-phishing para os colaboradores cujos e-mails estão públicos, e preferir "
                      "endereços genéricos (ex.: geral@) no site."),
    "doc_authors": (2, RH, "Limpar a informação escondida dos documentos (autor, utilizador) antes de os publicar e "
                           "incluir este passo no procedimento de publicação."),
    "whois_contacts": (4, DIR, "Usar contactos genéricos e o serviço de privacidade no registo público do domínio."),
    "whois_expiry": (0, DIR, "Renovar o domínio já e ativar a renovação automática."),
    "sensitive_files": (1, TI, "Retirar do site ficheiros e notas internas que não deviam estar públicos."),
    "html_comment": (3, TI, "Retirar do site ficheiros e notas internas que não deviam estar públicos."),
    "source_maps": (3, TI, "Retirar do site ficheiros e notas internas que não deviam estar públicos."),
    "robots": (5, TI, "Retirar do site ficheiros e notas internas que não deviam estar públicos."),
    "sec_header": (3, TI, "Ativar no site as proteções do navegador que estão em falta."),
    "cookie": (3, TI, "Proteger os cookies do site (só por ligação cifrada e inacessíveis a programas da página)."),
    "sri": (4, TI, "Verificar a integridade dos programas que o site carrega de outros sites."),
    "header_leak": (4, TI, "Deixar de anunciar o software e as versões usadas no site e mantê-los atualizados."),
    "tech_version": (4, TI, "Deixar de anunciar o software e as versões usadas no site e mantê-los atualizados."),
    "error_page": (4, TI, "Deixar de anunciar o software e as versões usadas no site e mantê-los atualizados."),
    "doc_software": (5, RH, "Limpar a informação escondida dos documentos (autor, utilizador) antes de os publicar e "
                            "incluir este passo no procedimento de publicação."),
    "security_txt": (5, TI, "Publicar no site um contacto para receber avisos de falhas de segurança."),
    "caa": (6, TI, "Rever a configuração do domínio (servidores de nomes e autorização de certificados)."),
    "single_ns": (4, TI, "Rever a configuração do domínio (servidores de nomes e autorização de certificados)."),
    "ct_subdomains": (6, TI, "Rever que sistemas internos têm nomes públicos e retirar os que não são precisos."),
    "url_params": (6, TI, "Rever a validação dos endereços do site que recebem parâmetros."),
    "provider": (5, DIR, "Incluir os fornecedores externos (alojamento, nuvem) no plano de resposta a incidentes e "
                         "nos contratos."),
}
FILLERS = [
    (7, TI, "Repetir esta análise com regularidade (por exemplo, todos os meses) para confirmar que a exposição baixa."),
    (7, RH, "Ações de sensibilização para a segurança para todos os colaboradores, com exemplos de phishing reais."),
    (7, DIR, "Nomear um responsável pela segurança da informação que acompanhe estas ações e os prazos."),
]

_SEC_PLAIN = {
    "strict-transport-security": "obrigar o navegador a usar sempre a ligação cifrada",
    "content-security-policy": "limitar que programas a página pode correr",
    "x-frame-options": "impedir que o site seja mostrado dentro de outro site para enganar quem clica",
    "x-content-type-options": "impedir o navegador de adivinhar o tipo dos ficheiros",
    "referrer-policy": "não revelar a outros sites a página de onde o visitante veio",
    "permissions-policy": "limitar o acesso à câmara, ao microfone e à localização",
}
_PORT_PLAIN = [
    ((1433, 1521, 3306, 5432, 6379, 9200, 9300, 11211, 27017, 27018), "uma base de dados"),
    ((3389, 5900, 5901, 5985, 5986, 23, 512, 513), "um serviço de acesso remoto"),
    ((139, 445, 2049, 21, 69, 137, 138), "um serviço de partilha de ficheiros"),
]


def _port_plain(port: Any) -> str:
    for ports, label in _PORT_PLAIN:
        if port in ports:
            return label
    return "um serviço"


def plain_sentence(f: dict[str, Any], t: dict[str, Any]) -> str:
    """Uma frase simples, sem jargão, sobre o achado (usada como exemplo concreto)."""
    k = infer_kind(f)
    dom = (t.get("dns") or {}).get("domain") or (t.get("whois") or {}).get("domain") or t.get("host") or t.get("target")
    if k == "emails":
        found = sorted({e["email"] for e in (t.get("source") or {}).get("emails", [])} |
                       {e["email"] for e in (t.get("crawler") or {}).get("emails", [])})
        ex = f", por exemplo {found[0]}" if found else ""
        return f"Estão publicados no site {len(found) or f.get('count', 'vários')} endereços de e-mail{ex}."
    if k == "doc_authors":
        return "Os documentos publicados no site revelam nomes de autores ou de utilizadores internos."
    if k == "whois_contacts":
        return f"O registo público do domínio {dom} mostra dados de contacto (nomes, e-mails ou morada)."
    if k in ("cve", "cve_rest"):
        return "Um dos servidores usa uma versão de software com falhas de segurança conhecidas e publicadas."
    if k == "exploit_service":
        return "Para a versão de um dos serviços já existem programas públicos que exploram as suas falhas."
    if k == "shodan_cves":
        return "Um motor de pesquisa público de equipamentos (o Shodan) já associa falhas conhecidas a um servidor da organização."
    if k == "port":
        return (f"Um servidor tem {_port_plain(f.get('port'))} acessível a partir da Internet "
                "(uma «porta» aberta é um ponto de entrada de um serviço na rede).")
    if k == "shodan_ports":
        return "Um motor de pesquisa público de equipamentos (o Shodan) já lista serviços sensíveis abertos num servidor da organização."
    if k == "port_diff":
        return "Desde a última análise mudaram os serviços abertos à Internet."
    if k == "spf":
        return f"Falta a regra que diz que servidores podem enviar e-mail em nome de {dom}."
    if k == "dmarc":
        return f"Falta a política que diz aos destinatários o que fazer aos e-mails falsificados em nome de {dom}."
    if k == "https":
        return "O site aceita ligações sem cifra (sem HTTPS, o «cadeado» no navegador)."
    if k == "sec_header":
        what = _SEC_PLAIN.get(f.get("header") or "", "proteger o visitante")
        return f"O site não pede ao navegador uma proteção recomendada: {what}."
    if k == "cookie":
        return "Alguns cookies (pequenos ficheiros que o site guarda no navegador) não têm as proteções recomendadas."
    if k == "form_password":
        return "Um formulário do site envia palavras-passe de forma insegura."
    if k == "sri":
        return "O site carrega programas de outros sites sem verificar se foram alterados."
    if k == "security_txt":
        return "Não há no site um contacto para quem queira avisar de uma falha de segurança."
    if k == "header_leak":
        return "O servidor do site anuncia publicamente o software que usa."
    if k == "tech_version":
        name = f"{f.get('name') or ''} {f.get('version') or ''}".strip()
        if not name:
            m = re.search(r"Versão exposta: (.+?) \(", f.get("text", ""))
            name = m.group(1) if m else "um componente"
        return f"O site mostra publicamente que usa {name}."
    if k == "error_page":
        return "As páginas de erro do site revelam o software e a versão do servidor."
    if k == "html_comment":
        return "O código das páginas tem notas internas visíveis a qualquer pessoa."
    if k == "source_maps":
        return "O código original do site está publicado."
    if k == "doc_software":
        return "Os documentos publicados revelam que programas são usados internamente."
    if k == "sensitive_files":
        return "Há ficheiros no site que não deviam estar públicos (cópias de segurança ou configurações)."
    if k == "url_params":
        return "Alguns endereços do site recebem dados que convém validar."
    if k == "axfr":
        n = max([z.get("records", 0) for z in (t.get("dns") or {}).get("zone_transfer", []) if z.get("allowed")] or [0])
        return ("Os servidores de nomes (o DNS, a «lista telefónica» da Internet) entregam a qualquer pessoa a lista "
                f"completa dos nomes e endereços do domínio{f' ({n} nomes)' if n else ''}.")
    if k == "caa":
        return ("Não está definido que entidades podem emitir certificados (o «bilhete de identidade» digital do site) "
                "para o domínio.")
    if k == "single_ns":
        return "Só há um servidor de nomes: se falhar, o site e o e-mail deixam de funcionar."
    if k == "ct_subdomains":
        n = len((t.get("dns") or {}).get("ct_subdomains", []))
        return f"{n} nomes de sistemas aparecem em registos públicos de certificados."
    if k == "robots":
        return "Um ficheiro público do site aponta para áreas reservadas (por exemplo, a área de administração)."
    if k == "port_cdn":
        return "Há um serviço intermediário à frente do site, que esconde parte da infraestrutura."
    if k == "whois_expiry":
        days = (t.get("whois") or {}).get("days_to_expiry")
        return f"O domínio {dom} expira" + (f" daqui a {days} dias." if days is not None else " em breve.")
    if k == "provider":
        names = sorted({e["provider_hint"] for e in (t.get("rede") or {}).get("ips", []) if e.get("provider_hint")})
        return "Parte dos sistemas está alojada em fornecedores externos" + (f" ({', '.join(names)})." if names else ".")
    return "Foi encontrado um ponto de atenção técnico."


def _scrub(text: str) -> str:
    """Rede de segurança: tira IDs de CVE de qualquer texto que vá para o relatório simplificado."""
    return re.sub(r"CVE-\d{4}-\d+", "uma falha conhecida", text)


def _context_lines(targets: list[dict[str, Any]]) -> list[str]:
    out = []
    for t in targets:
        w = t.get("whois") or {}
        if w.get("registrar") or w.get("created"):
            out.append(f"O domínio {w.get('domain')} está registado"
                       + (f" desde {str(w['created'])[:10]}" if w.get("created") else "")
                       + (f" através de {w['registrar']}" if w.get("registrar") else "") + ".")
        c = t.get("competitiva") or {}
        if c.get("name") and (c.get("wikidata") or {}).get("found"):
            out.append(f"A organização aparece em fontes públicas (Wikidata/Wikipédia) como «{c['name']}».")
    return list(dict.fromkeys(out))


def _pontos(n: int) -> str:
    return f"{n} {'ponto' if n == 1 else 'pontos'} de atenção."


def build_simple_blocks(result: dict[str, Any], options: dict[str, Any]) -> list[Block]:
    targets = result.get("targets", [])
    multi = len(targets) > 1
    items: list[tuple[dict[str, Any], dict[str, Any]]] = []          # (achado, alvo)
    for t in targets:
        for f in (t.get("summary") or {}).get("findings", []):
            items.append((f, t))
    items.sort(key=lambda x: (SEV_ORDER.get(x[0].get("severity"), 2), x[0].get("rank", 99)))
    counts = {s: sum(1 for f, _ in items if f.get("severity") == s) for s in SEV_ORDER}
    levels = [(t.get("summary") or {}).get("exposure_level", "baixa") for t in targets] or ["baixa"]
    level = min(levels, key=lambda s: SEV_ORDER.get(s, 2))
    names = ", ".join(t.get("target", "?") for t in targets)
    b: list[Block] = []

    # ---- Resumo
    b.append({"t": "h", "level": 1, "text": "Resumo"})
    b.append({"t": "risk", "level": level, "label": f"Nível de risco geral: {RISK_WORD[level]}"})
    sentences = [f"Analisámos {names} a partir da Internet, vendo só o que qualquer pessoa de fora consegue ver."]
    if items:
        sentences.append(f"Encontrámos {len(items)} pontos de atenção: {counts['alta']} graves, {counts['media']} "
                         f"moderados e {counts['baixa']} menores.")
        top, tt = items[0]
        sentences.append("O mais importante: " + plain_sentence(top, tt)[0].lower() + plain_sentence(top, tt)[1:])
    else:
        sentences.append("Não encontrámos pontos de atenção nesta análise.")
    sentences.append({
        "alta": "Há problemas que um atacante pode aproveitar com pouco esforço e que devem ser tratados com prioridade.",
        "media": "Não há nada que exija uma resposta de emergência, mas há pontos que facilitam fraudes por e-mail ou "
                 "dão pistas a um atacante e que devem ser corrigidos nas próximas semanas.",
        "baixa": "A exposição é reduzida: os pontos encontrados são sobretudo boas práticas a melhorar."}[level])
    blocked = [t.get("target", "?") for t in targets if t.get("blocked")]
    if blocked:
        sentences.append(
            f"Ponto positivo: {', '.join(blocked)} tem uma proteção ativa que reconhece ferramentas automáticas de "
            "ataque e bloqueia quem as usa, e bloqueou a nossa análise a meio. É uma boa prática de segurança. "
            "Por isso parte da análise não chegou a ser feita e o nível de risco acima pode estar subestimado.")
    sentences.append("As ações recomendadas estão no fim deste documento, com um responsável sugerido para cada uma.")
    b.append({"t": "p", "text": _scrub(" ".join(sentences))})

    # ---- O que encontrámos
    b.append({"t": "h", "level": 1, "text": "O que encontrámos"})
    by_theme: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for f, t in items:
        by_theme.setdefault(KIND_THEME.get(infer_kind(f), "tecnica"), []).append((f, t))
    shown_any = False
    for key, title, impact in THEMES:
        group = by_theme.get(key, [])
        context = _context_lines(targets) if key == "organizacao" else []
        if not group and not context:
            continue
        shown_any = True
        b.append({"t": "h", "level": 2, "text": title})
        if key == "cve":
            n_cve = sum(len(((t.get("ports") or {}).get("vulns") or {}).get("vulns", [])) for t in targets)
            graves = sum(1 for t in targets for v in ((t.get("ports") or {}).get("vulns") or {}).get("vulns", [])
                         if v.get("priority", 4) <= 2)
            count = (f"{n_cve} falhas conhecidas nos serviços expostos, das quais {graves} de prioridade imediata ou "
                     "alta." if n_cve else _pontos(len(group)))
        elif group:
            count = _pontos(len(group))
        else:
            count = "Sem pontos de atenção; apenas contexto."
        b.append({"t": "p", "text": count + " " + impact})
        if group:
            f, t = group[0]
            ex = plain_sentence(f, t)
            b.append({"t": "p", "text": _scrub("Exemplo: " + (f"[{t.get('target')}] " if multi else "") + ex)})
        if context:
            b.append({"t": "list", "items": [_scrub(x) for x in context[:4]]})
    if not shown_any:
        b.append({"t": "p", "text": "Nada a assinalar nos temas analisados."})

    # ---- O que recomendamos fazer
    b.append({"t": "h", "level": 1, "text": "O que recomendamos fazer"})
    actions: dict[str, tuple[int, int, str]] = {}
    for f, _t in items:
        base, owner, text = ACTIONS.get(infer_kind(f), (6, TI, "Rever e corrigir os restantes pontos técnicos."))
        score = SEV_ORDER.get(f.get("severity"), 2) * 3 + base
        if text not in actions or score < actions[text][0]:
            actions[text] = (score, base, owner)
    ordered = sorted(actions.items(), key=lambda x: (x[1][0], x[1][1]))[:8]
    chosen = [(text, owner) for text, (_s, _b, owner) in ordered]
    for _p, owner, text in FILLERS:
        if len(chosen) >= 5:
            break
        chosen.append((text, owner))
    b.append({"t": "list", "ordered": True, "items": [f"{text} (Responsável: {owner})" for text, owner in chosen]})

    # ---- Âmbito
    b.append({"t": "h", "level": 2, "text": "Âmbito desta análise"})
    b.append({"t": "p", "text": "Análise autorizada pela organização, feita só com informação pública acessível a partir "
                                "da Internet, sem explorar nenhuma falha nem entrar em sistemas internos. Mostra o que "
                                "qualquer pessoa consegue ver; alguns pontos podem ser falsos alarmes e são confirmados "
                                "pela equipa de TI no relatório detalhado."})
    return b
