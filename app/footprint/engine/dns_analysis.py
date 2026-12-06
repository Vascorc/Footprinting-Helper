"""DNS: registos públicos, DNS inverso (PTR), política de e-mail (SPF/DMARC) e teste de transferência de zona."""
from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.asyncquery
import dns.exception
import dns.resolver
import dns.zone
import dns.xfr
import dns.rdatatype

from .net import registered_domain

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME"]


async def _query(resolver: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, rtype)
        return [r.to_text().strip('"') if rtype == "TXT" else r.to_text() for r in answer]
    except (dns.exception.DNSException, OSError):
        return []


async def reverse_lookup(ips: list[str], resolver: dns.asyncresolver.Resolver | None = None,
                         timeout: float = 8.0) -> dict[str, list[str]]:
    """DNS inverso (registo PTR): o nome que cada IP tem. Muitas vezes revela o nome real da máquina
    (ex.: srv-web01.empresa.pt) ou o fornecedor de alojamento (ex.: vps123.alojamento.pt)."""
    if resolver is None:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout

    async def one(ip: str) -> tuple[str, list[str]]:
        try:
            answer = await resolver.resolve_address(ip)
            return ip, sorted({r.to_text().rstrip(".") for r in answer})
        except (dns.exception.DNSException, OSError, ValueError):
            return ip, []

    return dict(await asyncio.gather(*(one(ip) for ip in dict.fromkeys(ips))))


async def _test_zone_transfer(domain: str, ns_host: str, resolver: dns.asyncresolver.Resolver,
                              timeout: float) -> dict[str, Any]:
    """Verifica se o servidor de nomes entrega a zona inteira a qualquer cliente (AXFR aberto).

    E uma das configuracoes erradas de DNS mais graves (PTES, Intelligence Gathering):
    expoe todos os nomes internos de uma vez. O teste e um único pedido AXFR normal.
    """
    result: dict[str, Any] = {"nameserver": ns_host, "allowed": False, "records": 0, "sample": [], "detail": ""}
    ips = await _query(resolver, ns_host, "A")
    if not ips:
        result["detail"] = "não foi possível resolver o servidor de nomes"
        return result
    result["ip"] = ips[0]
    try:
        zone = dns.zone.Zone(domain)
        await asyncio.wait_for(
            dns.asyncquery.inbound_xfr(ips[0], zone, lifetime=timeout), timeout=timeout + 2)
        names = sorted(str(n) for n in zone.nodes.keys())
        result.update(allowed=True, records=len(names), sample=names[:25],
                      detail="O servidor entregou a zona completa. Restrinja o AXFR aos servidores secundarios.")
    except dns.xfr.TransferError as exc:
        result["detail"] = f"recusado ({exc})"
    except (dns.exception.DNSException, OSError, asyncio.TimeoutError, EOFError) as exc:
        result["detail"] = f"recusado ou sem resposta ({type(exc).__name__})"
    return result


def _evaluate_spf(txt: list[str]) -> dict[str, Any]:
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        return {"status": "em falta", "record": None,
                "note": "Sem SPF qualquer servidor pode enviar e-mail em nome do domínio."}
    record = spf[0]
    low = record.lower()
    if len(spf) > 1:
        return {"status": "invalido", "record": record, "note": "Existe mais de um registo SPF."}
    if "+all" in low:
        return {"status": "fraco", "record": record, "note": "+all autoriza qualquer servidor."}
    if "?all" in low:
        return {"status": "fraco", "record": record, "note": "?all e neutro; não protege."}
    if "~all" in low:
        return {"status": "aceitavel", "record": record, "note": "~all (softfail). Considere -all."}
    if "-all" in low:
        return {"status": "bom", "record": record, "note": ""}
    return {"status": "fraco", "record": record, "note": "Sem mecanismo 'all' no fim."}


def _evaluate_dmarc(txt: list[str]) -> dict[str, Any]:
    recs = [t for t in txt if t.lower().startswith("v=dmarc1")]
    if not recs:
        return {"status": "em falta", "record": None,
                "note": "Sem DMARC os recetores não sabem o que fazer a e-mails falsificados."}
    record = recs[0]
    tags = dict(p.strip().split("=", 1) for p in record.split(";") if "=" in p)
    policy = tags.get("p", "").lower()
    if policy == "none":
        return {"status": "fraco", "record": record, "note": "p=none só monitoriza; não bloqueia."}
    if policy == "quarantine":
        return {"status": "aceitavel", "record": record, "note": "p=quarantine. Considere p=reject."}
    if policy == "reject":
        return {"status": "bom", "record": record, "note": ""}
    return {"status": "invalido", "record": record, "note": "Politica 'p' em falta ou inválida."}


async def _crtsh_subdomains(client, domain: str) -> tuple[list[str], str | None]:
    """Subdomínios visiveis nos registos públicos de Certificate Transparency."""
    try:
        r = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                             timeout=25, follow_redirects=True)
        if r.status_code != 200:
            return [], f"crt.sh respondeu HTTP {r.status_code}"
        names: set[str] = set()
        for row in r.json():
            for n in row.get("name_value", "").splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain) and n != domain:
                    names.add(n)
        return sorted(names), None
    except Exception as exc:
        return [], f"crt.sh indisponível ({type(exc).__name__})"


async def analyze_dns(host: str, client=None, timeout: float = 8.0) -> dict[str, Any]:
    domain = registered_domain(host)
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout
    names = [domain] if host == domain else [domain, host]

    records: dict[str, dict[str, list[str]]] = {}
    for name in names:
        results = await asyncio.gather(*(_query(resolver, name, t) for t in RECORD_TYPES))
        records[name] = {t: v for t, v in zip(RECORD_TYPES, results) if v}

    if not any(records.values()):
        return {"domain": domain, "error": "Não foi possível resolver o domínio por DNS neste ambiente.",
                "records": records}

    base = records.get(domain, {})
    nameservers = [n.rstrip(".") for n in base.get("NS", [])]
    dmarc_txt = await _query(resolver, f"_dmarc.{domain}", "TXT")
    transfers = await asyncio.gather(*(_test_zone_transfer(domain, ns, resolver, timeout) for ns in nameservers))

    # PTR de todos os IPs dos registos A/AAAA (do domínio e do host).
    ips = [ip for recs in records.values() for t in ("A", "AAAA") for ip in recs.get(t, [])]
    ptr = await reverse_lookup(ips, resolver) if ips else {}

    subdomains, crt_error = ([], None)
    if client is not None:
        subdomains, crt_error = await _crtsh_subdomains(client, domain)

    findings = []
    if any(t["allowed"] for t in transfers):
        findings.append({"severity": "media", "kind": "axfr", "text": "Transferência de zona (AXFR) aberta em pelo menos um servidor de "
                                                      "nomes: qualquer pessoa obtém a lista completa de nomes e IPs do domínio."})
    if not base.get("CAA"):
        findings.append({"severity": "baixa", "kind": "caa", "text": "Sem registo CAA: qualquer autoridade pode emitir certificados para o domínio."})
    if len(nameservers) == 1:
        findings.append({"severity": "baixa", "kind": "single_ns", "text": "Só existe um servidor de nomes; se falhar, o domínio deixa de resolver (falta redundância)."})

    return {
        "domain": domain,
        "records": records,
        "nameservers": nameservers,
        "mail_servers": base.get("MX", []),
        "ptr": ptr,
        "spf": _evaluate_spf(base.get("TXT", [])),
        "dmarc": _evaluate_dmarc(dmarc_txt),
        "zone_transfer": list(transfers),
        "zone_transfer_open": any(t["allowed"] for t in transfers),
        "txt_services": _txt_services(base.get("TXT", [])),
        "ct_subdomains": subdomains,
        "ct_error": crt_error,
        "findings": findings,
    }


def _txt_services(txt: list[str]) -> list[str]:
    """Os registos TXT de verificação revelam os serviços externos que a organização usa."""
    known = {"google-site-verification": "Google Workspace/Search Console", "ms=": "Microsoft 365",
             "facebook-domain-verification": "Meta Business", "atlassian-domain-verification": "Atlassian",
             "docusign": "DocuSign", "apple-domain-verification": "Apple", "stripe-verification": "Stripe",
             "adobe-idp-site-verification": "Adobe", "zoom-domain-verification": "Zoom",
             "hubspot": "HubSpot", "mailchimp": "Mailchimp", "sendgrid": "SendGrid",
             "amazonses": "Amazon SES", "zoho-verification": "Zoho", "protonmail-verification": "Proton Mail"}
    found = []
    for t in txt:
        for key, label in known.items():
            if key in t.lower() and label not in found:
                found.append(label)
    return found
