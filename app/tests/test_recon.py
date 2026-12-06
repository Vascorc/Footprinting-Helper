"""WHOIS, rede (RDAP/RIPEstat), Shodan InternetDB, informação competitiva e PTR, sem Internet.

Os serviços externos são simulados com httpx.MockTransport e respostas no formato real de cada API; o WHOIS na porta
43 é simulado substituindo whois_query. A validação contra a Internet real faz-se à mão (ver README).
"""
import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from footprint.engine import competitive, network_info, search_engines, whois_lookup  # noqa: E402
from footprint.engine.dns_analysis import reverse_lookup  # noqa: E402
from footprint.engine.scan import summarize  # noqa: E402
from footprint.reports import builder  # noqa: E402

PT_WHOIS = """Domain: exemplo.pt
Domain Status: Registered
Creation Date: 15/03/2001 00:00:00
Expiration Date: 15/03/2027 23:59:00
Owner Name: Exemplo - Comércio de Testes, Lda
Owner Address: Rua das Flores, 10
Owner Locality: Leiria
Owner ZipCode: 2400
Owner Country Code: PT
Owner Email: geral@exemplo.pt
Admin Name: João Teste
Admin Email: joao.teste@exemplo.pt
Name Server: ns1.exemplo.pt | IPv4: 195.23.113.5 and IPv6:
Name Server: ns2.exemplo.pt | IPv4: 195.23.113.6 and IPv6:
"""

RDAP_COM = {
    "objectClassName": "domain", "ldhName": "EXEMPLO.COM", "status": ["client transfer prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "1999-01-02T00:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2030-01-02T00:00:00Z"},
               {"eventAction": "last changed", "eventDate": "2024-05-01T10:00:00Z"}],
    "nameservers": [{"ldhName": "NS1.EXEMPLO.COM"}, {"ldhName": "NS2.EXEMPLO.COM"}],
    "entities": [
        {"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Registrar SA"]]]},
        {"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                           ["fn", {}, "text", "REDACTED FOR PRIVACY"],
                                                           ["adr", {"cc": "PT"}, "text", ["", "", "", "", "", "", "PT"]]]]}],
}
BOOTSTRAP = {"services": [[["com", "net"], ["https://rdap.verisign.test/com/v1/"]]]}

RDAP_IP = {"startAddress": "195.23.113.0", "endAddress": "195.23.113.255", "name": "EXEMPLO-NET", "country": "PT",
           "type": "ASSIGNED PA", "port43": "whois.ripe.net",
           "cidr0_cidrs": [{"v4prefix": "195.23.113.0", "length": 24}],
           "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Exemplo Lda"]]]},
                        {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@exemplo.pt"]]]}]}
RIPESTAT = {"data": {"resource": "195.23.112.0/22", "announced": True,
                     "asns": [{"asn": 64500, "holder": "EXEMPLO-AS Exemplo Telecom"}]}}


def run(coro):
    return asyncio.run(coro)


def client_for(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class Whois(unittest.TestCase):
    def test_parse_pt_whois(self):
        info = whois_lookup.parse_whois_text(PT_WHOIS)
        # O .pt usa DD/MM/AAAA; fica em ISO 8601 como as datas do RDAP (o whois.raw não muda).
        self.assertEqual(info["created"], "2001-03-15T00:00:00")
        self.assertEqual(info["expires"], "2027-03-15T23:59:00")
        self.assertEqual(info["nameservers"], ["ns1.exemplo.pt", "ns2.exemplo.pt"])
        self.assertEqual(info["registrant"]["name"], "Exemplo - Comércio de Testes, Lda")
        self.assertEqual(info["registrant"]["email"], "geral@exemplo.pt")
        self.assertEqual(info["registrant"]["country"], "PT")
        self.assertIn("Leiria", info["registrant"]["address"])
        self.assertEqual(info["admin"]["email"], "joao.teste@exemplo.pt")

    def test_iso_date_normalization(self):
        self.assertEqual(whois_lookup.iso_date("27/12/2024 15:56:22"), "2024-12-27T15:56:22")
        self.assertEqual(whois_lookup.iso_date("15/03/2001"), "2001-03-15")
        self.assertEqual(whois_lookup.iso_date("2011-12-27T15:34:08Z"), "2011-12-27T15:34:08Z")
        self.assertEqual(whois_lookup.iso_date("05-Mar-2020"), "2020-03-05")
        self.assertEqual(whois_lookup.iso_date("data estranha"), "data estranha")
        self.assertIsNone(whois_lookup.iso_date(None))

    def test_pt_uses_port43_when_no_rdap(self):
        calls = []

        async def fake_query(server, query, timeout=12.0):
            calls.append((server, query))
            return "whois:        whois.dns.pt\n" if server == whois_lookup.IANA_WHOIS else PT_WHOIS

        def handler(request):
            return httpx.Response(200, json=BOOTSTRAP)   # o .pt não está no bootstrap do RDAP

        async def go():
            async with client_for(handler) as c:
                return await whois_lookup.lookup_domain("exemplo.pt", c)
        with mock.patch.object(whois_lookup, "whois_query", fake_query):
            r = run(go())
        self.assertEqual(calls, [("whois.iana.org", "pt"), ("whois.dns.pt", "exemplo.pt")])
        self.assertEqual(r["source"], "WHOIS (porta 43)")
        self.assertIn("geral@exemplo.pt", r["emails"])
        self.assertFalse(r["privacy"])
        self.assertTrue(any("engenharia social" in f["text"] for f in r["findings"]))

    def test_rdap_domain(self):
        def handler(request):
            if "data.iana.org" in str(request.url):
                return httpx.Response(200, json=BOOTSTRAP)
            self.assertEqual(str(request.url), "https://rdap.verisign.test/com/v1/domain/exemplo.com")
            return httpx.Response(200, json=RDAP_COM)

        async def go():
            async with client_for(handler) as c:
                return await whois_lookup.lookup_domain("exemplo.com", c)
        r = run(go())
        self.assertEqual(r["source"], "RDAP")
        self.assertEqual(r["registrar"], "Registrar SA")
        self.assertEqual(r["created"], "1999-01-02T00:00:00Z")
        self.assertEqual(r["nameservers"], ["ns1.exemplo.com", "ns2.exemplo.com"])
        self.assertTrue(r["privacy"])
        self.assertEqual(r["findings"], [])

    def test_expiring_domain(self):
        from datetime import datetime, timezone
        f = whois_lookup.findings_for({"expires": "2026-01-10T00:00:00Z"}, datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(f[0]["severity"], "media")

    def test_ip_target_is_skipped(self):
        async def go():
            async with client_for(lambda r: httpx.Response(500)) as c:
                return await whois_lookup.lookup_domain("127.0.0.1", c)
        self.assertIn("skipped", run(go()))

    def test_offline_gives_error_not_exception(self):
        async def fake_query(server, query, timeout=12.0):
            raise OSError("sem rede")

        def handler(request):
            raise httpx.ConnectError("sem rede")

        async def go():
            async with client_for(handler) as c:
                return await whois_lookup.lookup_domain("exemplo.pt", c)
        with mock.patch.object(whois_lookup, "whois_query", fake_query):
            r = run(go())
        self.assertIn("error", r)


class Network(unittest.TestCase):
    def handler(self, request):
        url = str(request.url)
        if url.startswith("https://rdap.org/ip/"):
            return httpx.Response(200, json=RDAP_IP)
        if "stat.ripe.net" in url:
            self.assertIn("sourceapp=", url)
            return httpx.Response(200, json=RIPESTAT)
        return httpx.Response(404)

    def test_network_owner_range_and_asn(self):
        async def go():
            async with client_for(self.handler) as c:
                return await network_info.analyze_network(["195.23.113.10", "10.0.0.1"], c,
                                                          {"195.23.113.10": ["srv01.exemplo.pt"]})
        r = run(go())
        pub, priv = r["ips"]
        self.assertEqual(pub["range"], "195.23.113.0 - 195.23.113.255")
        self.assertEqual(pub["cidr"], ["195.23.113.0/24"])
        self.assertEqual(pub["netname"], "EXEMPLO-NET")
        self.assertEqual(pub["org"], "Exemplo Lda")
        self.assertEqual(pub["abuse_email"], "abuse@exemplo.pt")
        self.assertIn("RIPE", pub["rir"])
        self.assertEqual(pub["asns"][0]["asn"], 64500)
        self.assertEqual(pub["ptr"], ["srv01.exemplo.pt"])
        self.assertFalse(priv["public"])
        self.assertIn("195.23.112.0/22", r["ranges"])
        self.assertEqual(r["asns"], [{"asn": "AS64500", "holder": "EXEMPLO-AS Exemplo Telecom"}])
        self.assertNotIn("error", r)

    def test_provider_hint(self):
        self.assertEqual(network_info.provider_hint("CLOUDFLARENET"), "cloudflare")
        self.assertIsNone(network_info.provider_hint("Exemplo Fundamental Lda"))


class SearchEngines(unittest.TestCase):
    def test_internetdb(self):
        def handler(request):
            if request.url.path.endswith("195.23.113.10"):
                return httpx.Response(200, json={"ip": "195.23.113.10", "ports": [443, 80, 3389], "cpes": ["cpe:/a:nginx:nginx"],
                                                 "hostnames": ["www.exemplo.pt"], "tags": [], "vulns": ["CVE-2021-23017"]})
            return httpx.Response(404, json={"detail": "No information available"})

        async def go():
            async with client_for(handler) as c:
                return await search_engines.analyze_search_engines("www.exemplo.pt", "exemplo.pt",
                                                                   ["195.23.113.10", "195.23.113.11", "192.168.1.1"], c)
        r = run(go())
        self.assertEqual(len(r["internetdb"]), 2)                  # o IP privado não é consultado
        self.assertEqual(r["internetdb"][0]["ports"], [80, 443, 3389])
        self.assertTrue(r["internetdb"][1]["not_found"])
        texts = " ".join(f["text"] for f in r["findings"])
        self.assertIn("3389 (RDP)", texts)
        self.assertIn("CVE-2021-23017", texts)
        self.assertIn("Netcraft: relatório do site", r["links"])
        self.assertIn("Censys: 195.23.113.10", r["links"])


class Competitive(unittest.TestCase):
    def test_wikidata_and_wayback(self):
        def handler(request):
            url = str(request.url)
            if "wikidata" in url:
                self.assertIn("P856", request.url.params["query"])
                self.assertIn("<https://www.exemplo.pt/>", request.url.params["query"])
                return httpx.Response(200, json={"results": {"bindings": [{
                    "item": {"value": "http://www.wikidata.org/entity/Q123"}, "itemLabel": {"value": "Exemplo SA"},
                    "itemDescription": {"value": "empresa portuguesa de testes"},
                    "inception": {"value": "1990-05-01T00:00:00Z"}, "employees": {"value": "1200"},
                    "founders": {"value": "Ana Silva; Rui Costa"}, "ceos": {"value": "Maria Lopes"}, "chairs": {"value": ""},
                    "hqs": {"value": "Leiria"}, "countries": {"value": "Portugal"}, "industries": {"value": "retalho"},
                    "legal": {"value": "sociedade anónima"}, "parents": {"value": ""},
                    "pt": {"value": "https://pt.wikipedia.org/wiki/Exemplo"}}]}})
            if "cdx" in url:
                ts = "19990210000000" if request.url.params["limit"] == "1" else "20261101000000"
                return httpx.Response(200, json=[["timestamp"], [ts]])
            return httpx.Response(404)

        async def go():
            async with client_for(handler) as c:
                return await competitive.analyze_competitive("exemplo.pt", c, {"created": "15/03/2001"})
        r = run(go())
        self.assertEqual(r["name"], "Exemplo SA")
        self.assertEqual(r["wikidata"]["employees"], "1 200")
        self.assertEqual(r["wayback"]["first_capture"], "1999-02-10")
        self.assertEqual(r["wayback"]["years"], 27)
        table = r["table"]
        self.assertTrue(any("1990-05-01" in x for x in table["Quando"]))
        self.assertTrue(any("15/03/2001" in x for x in table["Quando"]))
        self.assertTrue(any("Maria Lopes" in x for x in table["Quem"]))
        self.assertTrue(any("Leiria" in x for x in table["Onde"]))
        self.assertIn("Notícias e reputação online", r["links"])

    def test_name_falls_back_to_whois_then_domain(self):
        self.assertEqual(competitive._guess_name("exemplo.pt", {"registrant": {"name": "Exemplo Lda"}}, {}), "Exemplo Lda")
        self.assertEqual(competitive._guess_name("exemplo.pt", {"registrant": {"name": "REDACTED"}}, {}), "exemplo")


class Ptr(unittest.TestCase):
    def test_reverse_lookup(self):
        class Answer(list):
            pass

        class Rec:
            def __init__(self, t):
                self.t = t

            def to_text(self):
                return self.t

        class FakeResolver:
            async def resolve_address(self, ip):
                if ip == "195.23.113.10":
                    return Answer([Rec("srv01.exemplo.pt.")])
                import dns.resolver
                raise dns.resolver.NXDOMAIN()
        r = run(reverse_lookup(["195.23.113.10", "195.23.113.11", "195.23.113.10"], FakeResolver()))
        self.assertEqual(r, {"195.23.113.10": ["srv01.exemplo.pt"], "195.23.113.11": []})


class SummaryAndReport(unittest.TestCase):
    def test_findings_and_report_sections(self):
        target = {"target": "exemplo.pt", "url": "https://exemplo.pt", "host": "exemplo.pt", "errors": {},
                  "whois": {"domain": "exemplo.pt", "source": "WHOIS (porta 43)", "server": "whois.dns.pt",
                            "registrant": {"name": "Exemplo Lda", "email": "geral@exemplo.pt"}, "status": [],
                            "nameservers": ["ns1.exemplo.pt"], "emails": ["geral@exemplo.pt"],
                            "findings": [{"severity": "baixa", "text": "O WHOIS mostra dados de contacto do titular"}]},
                  "rede": {"ips": [{"ip": "195.23.113.10", "public": True, "ptr": ["srv01.exemplo.pt"],
                                    "range": "195.23.113.0 - 195.23.113.255", "cidr": ["195.23.113.0/24"],
                                    "asns": [{"asn": 64500, "holder": "X"}], "country": "PT", "rir": "RIPE NCC"}],
                           "ranges": ["195.23.113.0/24"], "findings": []},
                  "motores": {"internetdb": [{"ip": "195.23.113.10", "ports": [443], "cpes": [], "vulns": [], "hostnames": []}],
                              "links": {"Netcraft": "https://sitereport.netcraft.com/"},
                              "findings": [{"severity": "media", "text": "O Shodan vê em 195.23.113.10 ..."}]},
                  "competitiva": {"name": "Exemplo", "table": {"Quando": ["Fundada em 1990"], "Como": [], "Quem": [], "Onde": []},
                                  "wikidata": {"found": False}, "links": {"Notícias": {"Google": "https://news.google.com/"}}},
                  "dns": {"records": {}, "spf": {"status": "bom", "record": "v=spf1 -all", "note": ""},
                          "dmarc": {"status": "bom", "record": "v=DMARC1; p=reject", "note": ""},
                          "ptr": {"195.23.113.10": ["srv01.exemplo.pt"]}}}
        target["summary"] = summarize(target)
        areas = {f["area"] for f in target["summary"]["findings"]}
        self.assertTrue({"WHOIS", "Motores de pesquisa"} <= areas)
        md = builder.render_markdown({"scan_id": "x", "targets": [target]}, {})
        for text in ("WHOIS do domínio", "Rede: dono dos IPs", "195.23.113.0/24", "srv01.exemplo.pt",
                     "Motores de pesquisa", "Informação competitiva", "Fundada em 1990", "DNS inverso"):
            self.assertIn(text, md)


if __name__ == "__main__":
    unittest.main()
