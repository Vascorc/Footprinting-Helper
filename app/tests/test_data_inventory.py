"""Relatório "Configurações corretas e dados obtidos": a secção de dados obtidos (domínios, IPs, contactos, tecnologias)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from footprint.reports import builder  # noqa: E402
from footprint.reports.data_inventory import build_data_blocks  # noqa: E402


def make_target() -> dict:
    return {
        "target": "exemplo.pt",
        "dns": {"domain": "exemplo.pt",
                "records": {"exemplo.pt": {"A": ["192.0.2.10"], "AAAA": ["2001:db8::10"],
                                           "MX": ["10 mail.exemplo.pt."], "NS": ["ns1.exemplo.pt."],
                                           "TXT": ["v=spf1 include:_spf.google.com -all"]},
                            "www.exemplo.pt": {"CNAME": ["exemplo.pt."], "A": ["192.0.2.10"]}},
                "ptr": {"192.0.2.10": ["web01.alojamento.example."]}},
        "http": {"final_url": "https://www.exemplo.pt/"},
        "rede": {"ips": [{"ip": "192.0.2.10", "range": "192.0.2.0 - 192.0.2.255", "cidr": "192.0.2.0/24",
                          "netname": "ALOJA-NET", "org": "Alojamento Exemplo, Lda", "asn": "AS64500",
                          "country": "PT", "abuse_email": "abuse@alojamento.example"}]},
        "whois": {"registrar": "Registo Exemplo", "created": "2010-03-01", "expires": "2027-03-01"},
        "source": {"emails": [{"email": "geral@exemplo.pt", "source": "https://www.exemplo.pt/contactos"}],
                   "phones": ["+351 210 000 000"],
                   "names": [{"name": "Maria Exemplo", "source": "https://www.exemplo.pt/equipa"}]},
        "crawler": {"emails": ["rh@exemplo.pt"], "phones": ["+351 910 000 000"],
                    "names": [{"name": "João Teste", "found_on": "https://www.exemplo.pt/sobre"}],
                    "document_authors": ["jteste"]},
        "tech": {"technologies": [
            {"name": "nginx", "category": "Servidor web", "version": "1.18.0", "confidence": 100,
             "evidence": ["cabeçalho Server: nginx/1.18.0"]},
            {"name": "WordPress", "category": "CMS", "version": "6.4.2", "confidence": 100,
             "evidence": ["meta generator WordPress 6.4.2"]},
            {"name": "jQuery", "category": "Biblioteca JavaScript", "version": "", "confidence": 80,
             "evidence": ["/wp-includes/js/jquery/jquery.min.js"]}]},
    }


class DataInventoryTests(unittest.TestCase):
    def test_blocks_list_the_discovered_data(self):
        text = repr(build_data_blocks(make_target()))
        for needle in ("Dados obtidos", "www.exemplo.pt", "mail.exemplo.pt", "ns1.exemplo.pt", "192.0.2.10",
                       "2001:db8::10", "192.0.2.0/24", "AS64500", "geral@exemplo.pt", "rh@exemplo.pt",
                       "+351 210 000 000", "+351 910 000 000", "Maria Exemplo", "João Teste",
                       "WordPress", "6.4.2", "nginx", "1.18.0", "Registo Exemplo"):
            self.assertIn(needle, text, needle)
        self.assertNotIn("…", text)

    def test_sections_follow_recon_order(self):
        heads = [b["text"] for b in build_data_blocks(make_target()) if b.get("t") == "h"]
        order = [h for h in heads if h[:2] in {f"{i}." for i in range(1, 9)}]
        self.assertEqual(order, sorted(order, key=lambda h: int(h.split(".")[0])))
        self.assertTrue(any("Domínios" in h for h in heads) and any("Tecnologias" in h for h in heads))

    def test_empty_target_gives_no_crash(self):
        blocks = build_data_blocks({"target": "vazio.pt"})
        self.assertTrue(blocks and blocks[0]["text"] == "Dados obtidos")

    def test_configuracoes_report_has_new_title_and_data(self):
        result = {"scan_id": "20261207-100000", "targets": [make_target()], "config": {}}
        md = builder.render_markdown(result, {"level": "detalhado", "part": "configuracoes"}, "")
        self.assertIn("configurações corretas e dados obtidos", md)
        self.assertIn("geral@exemplo.pt", md)
        self.assertLess(md.index("Dados obtidos"), md.index("Configurações corretas\n"))


if __name__ == "__main__":
    unittest.main()
