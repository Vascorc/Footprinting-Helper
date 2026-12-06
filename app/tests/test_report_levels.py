"""Relatório detalhado (equipa de TI) e simplificado (direção e RH): conteúdo, ficheiros, CLI e diálogo da GUI."""
import copy
import os
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from unittest import mock  # noqa: E402

from footprint import storage  # noqa: E402
from footprint.engine.scan import summarize  # noqa: E402
from footprint.reports import builder  # noqa: E402

CVE = "CVE-2016-0777"

# Se outro módulo de testes já importou o footprint, o FOOTPRINT_DATA acima não chega: as definições e os
# resultados destes testes vão sempre para uma pasta temporária, nunca para app/data.
_TMP = Path(tempfile.mkdtemp(prefix="footprint-levels-"))
_PATCHES = [mock.patch.object(storage, "SETTINGS_FILE", _TMP / "settings.json"),
            mock.patch.object(storage, "RESULTS_DIR", _TMP / "results"),
            mock.patch.object(storage, "REPORTS_DIR", _TMP / "reports")]


def setUpModule():
    for d in ("results", "reports"):
        (_TMP / d).mkdir(parents=True, exist_ok=True)
    for p in _PATCHES:
        p.start()


def tearDownModule():
    for p in _PATCHES:
        p.stop()


def make_result() -> dict:
    """Uma análise de exemplo com AXFR aberto, uma porta SSH (nmap) e um CVE nessa versão."""
    vuln = {"cve": CVE, "cvss": 6.5, "affected": ["1.2.3.4:22/tcp OpenSSH 6.6.1"], "priority": 2,
            "priority_label": "P2 alta", "severity": "alta", "ease": "fácil", "kev": None, "exploit_public": True,
            "epss": {"epss": 0.12}, "risk_score": 7.5, "reasons": ["exploit público"], "description": "Fuga de memória.",
            "mitigation": "Atualizar o OpenSSH para a versão 7.1p2 ou superior.", "exploit_refs": [], "patch_refs": [],
            "links": {"nvd": f"https://nvd.nist.gov/vuln/detail/{CVE}", "cvedetails": "https://www.cvedetails.com/",
                      "vulners": "https://vulners.com/", "euvd": "https://euvd.enisa.europa.eu/",
                      "exploitdb_search": "https://www.exploit-db.com/"}}
    t = {
        "target": "exemplo.pt", "url": "https://exemplo.pt", "host": "exemplo.pt",
        "modules_run": ["http", "dns", "ports"], "errors": {},
        "http": {"final_url": "https://exemplo.pt/", "status": 200, "is_https": True, "server_ips": ["1.2.3.4"],
                 "headers": [], "redirect_chain": [], "leaking_headers": [],
                 "security_headers": [{"header": "strict-transport-security", "status": "em falta", "severity": "media",
                                       "note": "Ativar HSTS."}]},
        "dns": {"domain": "exemplo.pt", "records": {"exemplo.pt": {"A": ["1.2.3.4"], "NS": ["ns1.exemplo.pt."]}},
                "nameservers": ["ns1.exemplo.pt"], "ptr": {"1.2.3.4": ["srv.exemplo.pt"]},
                "spf": {"status": "em falta", "record": None, "note": "Sem SPF."},
                "dmarc": {"status": "ok", "record": "v=DMARC1; p=reject", "note": ""},
                "zone_transfer": [{"nameserver": "ns1.exemplo.pt", "ip": "5.6.7.8", "allowed": True, "records": 12,
                                   "sample": ["www", "intranet"], "detail": "entregou a zona"}],
                "ct_subdomains": [],
                "findings": [{"severity": "media", "kind": "axfr", "text": "Transferência de zona (AXFR) aberta em pelo "
                              "menos um servidor de nomes: qualquer pessoa obtém a lista completa de nomes e IPs do domínio."}]},
        "ports": {"engine": "nmap", "targets": ["1.2.3.4"],
                  "commands": [["nmap", "-sV", "-T2", "--script", "vulners", "-p", "22,80,443", "1.2.3.4"]],
                  "hosts": [{"ip": "1.2.3.4", "status": "up", "ports": [
                      {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH",
                       "version": "6.6.1", "scripts": []},
                      {"port": 3306, "protocol": "tcp", "state": "open", "service": "mysql", "product": "MySQL",
                       "version": "5.5", "scripts": []}]}],
                  "vulns": {"vulns": [vuln], "counts": {"1": 0, "2": 1, "3": 0, "4": 0}, "exploit_services": []},
                  "warnings": []},
    }
    t["summary"] = summarize(t)
    return {"scan_id": "20261205-120000", "started_at": "2026-12-05T12:00:00+00:00",
            "finished_at": "2026-12-05T12:05:00+00:00",
            "config": {"modules": ["http", "dns", "ports"], "preset": "completo", "port_scan": {"extra_ips": []}},
            "tool_version": "test", "targets": [t]}


COMMAND_WORDS = re.compile(r"\b(curl|dig|nmap|whois -h|exiftool|wget)\b")
HEADER_NAMES = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-powered-by", "set-cookie")


class ReportLevels(unittest.TestCase):
    def setUp(self):
        self.result = make_result()

    def test_simplified_has_no_commands_cves_or_header_names(self):
        opts = {"level": "simplificado"}
        for text in (builder.render_markdown(self.result, opts, "Org"), builder.render_html(self.result, opts, "Org")):
            self.assertNotRegex(text, COMMAND_WORDS)
            self.assertNotRegex(text, r"CVE-\d{4}-\d+")
            for h in HEADER_NAMES:
                self.assertNotIn(h, text.lower())
            self.assertIn("Nível de risco geral", text)
            self.assertIn("O que recomendamos fazer", text)
            self.assertIn("Sistemas desatualizados com falhas conhecidas", text)
            self.assertIn("Serviços expostos na Internet", text)
            self.assertIn("Responsável:", text)

    def test_detailed_axfr_and_port_findings_have_command_and_ip_origin(self):
        md = builder.render_markdown(self.result, {"level": "detalhado"}, "Org")
        self.assertIn("dig AXFR exemplo.pt @ns1.exemplo.pt", md)
        self.assertIn("servidor de nomes ns1.exemplo.pt obtido do registo NS de exemplo.pt", md)
        self.assertIn("IP 5.6.7.8 de ns1.exemplo.pt obtido do registo DNS A de ns1.exemplo.pt", md)
        self.assertIn("nmap -sV -T2 --script vulners -p 22,80,443 1.2.3.4", md)
        self.assertIn("IP 1.2.3.4 obtido do registo DNS A de exemplo.pt", md)
        self.assertIn("porta 3306/tcp encontrada pelo nmap", md)
        self.assertIn("versão OpenSSH 6.6.1 detetada pelo nmap -sV", md)
        self.assertIn("Ferramentas e comandos usados", md)
        for label in ("O que é e porque é um risco", "Ferramenta", "Comando usado para a descoberta", "Origem dos dados",
                      "Como corrigir"):
            self.assertIn(label, md)

    def test_findings_get_structured_fields(self):
        axfr = next(f for f in self.result["targets"][0]["summary"]["findings"] if f["kind"] == "axfr")
        for key in ("explanation", "tool", "command", "origin"):
            self.assertTrue(axfr[key], key)

    def test_old_findings_without_fields_still_work(self):
        old = copy.deepcopy(self.result)
        keep = {"severity", "area", "text", "fix", "rank"}
        t = old["targets"][0]
        t["summary"]["findings"] = [{k: v for k, v in f.items() if k in keep} for f in t["summary"]["findings"]]
        md = builder.render_markdown(old, {"level": "detalhado"}, "")
        self.assertIn("dig AXFR exemplo.pt @ns1.exemplo.pt", md)
        self.assertIn("IP 1.2.3.4 obtido", md)
        simple = builder.render_markdown(old, {"level": "simplificado"}, "")
        self.assertNotRegex(simple, r"CVE-\d{4}-\d+")

    def test_files_have_level_suffix_and_pdf_renders(self):
        out = Path(tempfile.mkdtemp())
        for level in ("detalhado", "simplificado"):
            paths = builder.generate_reports(self.result, {"formats": ["pdf", "html", "md"], "level": level}, "Org", out)
            for key, path in paths.items():
                fmt = key.split("_")[0]
                suffix = {"detalhado": "_detalhado_configuracoes-corretas" if key.endswith("_configuracoes")
                          else "_detalhado_falhas", "simplificado": "_simplificado"}[level]
                self.assertTrue(path.endswith(f"{suffix}.{fmt}"), path)
                self.assertGreater(Path(path).stat().st_size, 500)
            # O detalhado gera 2 relatórios (falhas e configurações corretas); o simplificado, 1.
            self.assertEqual(len(paths), 6 if level == "detalhado" else 3)

    def test_simplified_pdf_is_short(self):
        from pypdf import PdfReader
        path = Path(tempfile.mkdtemp()) / "s.pdf"
        builder.render_pdf(self.result, {"level": "simplificado"}, path, "Org")
        self.assertLessEqual(len(PdfReader(str(path)).pages), 4)

    def test_cli_level_is_respected(self):
        from footprint import cli
        storage.save_result(self.result)
        out = Path(tempfile.mkdtemp())
        self.assertEqual(cli.cmd_report([self.result["scan_id"], "--formats", "md", "--nivel", "simplificado",
                                         "-o", str(out)]), 0)
        files = list(out.glob("*.md"))
        self.assertEqual([f.name for f in files], [f"{self.result['scan_id']}_simplificado.md"])
        self.assertNotRegex(files[0].read_text(encoding="utf-8"), r"CVE-\d{4}-\d+")
        self.assertEqual(cli.cmd_report([self.result["scan_id"], "--formats", "md", "--nivel", "detalhado",
                                         "-o", str(out)]), 0)
        self.assertIn(CVE, (out / f"{self.result['scan_id']}_detalhado_falhas.md").read_text(encoding="utf-8"))
        self.assertTrue((out / f"{self.result['scan_id']}_detalhado_configuracoes-corretas.md").exists())
        self.assertEqual(cli.scan_parser().parse_args(["--nivel", "simplificado", "x.pt"]).nivel, "simplificado")
        with self.assertRaises(SystemExit):
            cli.scan_parser().parse_args(["--nivel", "outro", "x.pt"])


LONG_TEXT = ("O cabeçalho x-powered-by revela: " + "PHP/5.4.16 com módulos internos " * 8 +
             "(ajuda um atacante a saber que software e versão procurar). Segunda frase com mais pormenores "
             "que também tem de aparecer inteira no relatório, sem cortes nem reticências no fim.")
LONG_TXT_RECORD = "v=spf1 " + " ".join(f"include:_spf{i}.servico-muito-comprido-de-email.exemplo.pt" for i in range(12)) + " -all"


class NoTruncation(unittest.TestCase):
    """Os relatórios mostram sempre o texto todo, com quebra de linha, e nunca cortam um título com "…"."""

    def setUp(self):
        self.result = make_result()
        t = self.result["targets"][0]
        t["http"]["leaking_headers"] = [{"name": "x-powered-by", "value": "PHP/5.4.16"}]
        t["dns"]["records"]["exemplo.pt"]["TXT"] = [LONG_TXT_RECORD]
        t["summary"] = summarize(t)
        for f in t["summary"]["findings"]:
            if f["kind"] == "header_leak":                  # tipo sem cálculo: fica o texto guardado
                f.update(kind="outro", text=LONG_TEXT, found=LONG_TEXT)

    def _renders(self):
        for level in ("detalhado", "simplificado"):
            opts = {"level": level}
            yield level, "md", builder.render_markdown(self.result, opts, "Org")
            yield level, "html", builder.render_html(self.result, opts, "Org")

    def test_no_heading_ends_with_ellipsis(self):
        for level, fmt, text in self._renders():
            if fmt == "md":
                heads = [l for l in text.splitlines() if l.startswith("#")]
            else:
                heads = [re.sub(r"<[^>]+>", "", h) for h in re.findall(r"<h[1-6]>(.*?)</h[1-6]>", text)]
            self.assertTrue(heads)
            for h in heads:
                self.assertFalse(h.rstrip().endswith(("…", "...")), f"{level}/{fmt}: {h}")
        md = builder.render_markdown(self.result, {"level": "detalhado"}, "")
        self.assertIn("Cabeçalhos de segurança: strict-transport-security em falta", md)

    def test_long_finding_and_long_values_appear_in_full(self):
        import html as _html
        for level, fmt, text in self._renders():
            if level != "detalhado":
                continue
            plain = _html.unescape(text) if fmt == "html" else text.replace("\\|", "|")
            self.assertIn(LONG_TEXT, plain, fmt)
            self.assertIn(LONG_TXT_RECORD, plain, fmt)
            self.assertNotIn("procurar). Segunda frase com mais pormenores que também tem de aparecer inteira no "
                             "relatório, sem cortes nem reticências no fim.…", plain)


def make_big_result() -> dict:
    """Um alvo com quase todos os tipos de achado (cabeçalhos, versões, código-fonte, DNS, WHOIS, rede, Shodan...)."""
    r = make_result()
    t = r["targets"][0]
    t["http"].update(is_https=False, final_url="http://exemplo.pt/",
                     leaking_headers=[{"name": "server", "value": "nginx/1.18.0"},
                                      {"name": "x-powered-by", "value": "PHP/5.4.16"}],
                     headers=[{"name": n, "value": v, "leaks_info": leak, "explanation": "Cabeçalho da resposta."}
                              for n, v, leak in (("server", "nginx/1.18.0", True), ("x-powered-by", "PHP/5.4.16", True),
                                                 ("content-security-policy", "default-src *", False))],
                     security_headers=[{"header": h, "status": st, "severity": "baixa", "note": "Corrigir."}
                                       for h, st in (("strict-transport-security", "em falta"), ("x-frame-options", "em falta"),
                                                     ("content-security-policy", "fraco"), ("referrer-policy", "em falta"),
                                                     ("x-content-type-options", "em falta"), ("permissions-policy", "em falta"))])
    t["tech"] = {"versions_exposed": [{"name": "WordPress", "version": "6.0.19", "category": "CMS"}],
                 "technologies": [{"name": "WordPress", "version": "6.0.19", "category": "CMS", "confidence": 100,
                                   "evidence": ["meta generator WordPress 6.0.19"]}], "warnings": []}
    t["source"] = {"comments": [{"text": "TODO password=admin123", "alerts": [{"type": "Credencial", "severity": "alta"}]}],
                   "forms": [{"action": "/login", "method": "get", "fields": [{"name": "pass", "type": "password"}],
                              "issues": ["envia a palavra-passe por GET"]}],
                   "cookies": [{"name": "PHPSESSID", "secure": False, "httponly": False, "samesite": None,
                                "issues": ["sem Secure", "sem HttpOnly"]}],
                   "scripts": {"external": [{"src": "https://cdn.exemplo.com/a.js", "missing_sri": True}],
                               "third_party_without_sri": 1, "source_maps": ["app.js.map"]},
                   "emails": [{"email": f"pessoa{i}@exemplo.pt", "source": "texto"} for i in range(7)]}
    t["crawler"] = {"emails": [], "document_authors": ["Ana Silva"], "users_in_paths": ["asilva"],
                    "document_software": ["Microsoft Word 2010"], "documents": []}
    t["urls"] = {"sensitive_files": ["http://exemplo.pt/backup.zip"], "interesting_parameters": ["redirect", "file"]}
    t["dns"]["ct_subdomains"] = ["vpn.exemplo.pt", "intranet.exemplo.pt"]
    t["dns"]["nameservers"] = ["ns1.exemplo.pt"]
    t["dns"]["findings"] += [{"severity": "baixa", "kind": "caa", "text": "Sem registo CAA: qualquer autoridade pode "
                              "emitir certificados para o domínio."},
                             {"severity": "baixa", "kind": "single_ns", "text": "Só existe um servidor de nomes; se "
                              "falhar, o domínio deixa de resolver (falta redundância)."}]
    t["dns"]["dmarc"] = {"status": "fraco", "record": "v=DMARC1; p=none", "note": "p=none não protege."}
    t["active"] = {"files": {"robots.txt": {"found": True, "status": 200, "sensitive_paths": ["/wp-admin/"]}},
                   "error_page": {"signature": "Apache", "version": "2.4.6"},
                   "findings": [{"severity": "baixa", "kind": "security_txt", "text": "Sem security.txt: quem encontra "
                                 "uma falha não sabe a quem a reportar."},
                                {"severity": "baixa", "kind": "robots", "text": "O robots.txt lista caminhos sensíveis "
                                 "(dá pistas a quem procura): /wp-admin/"},
                                {"severity": "baixa", "kind": "error_page", "text": "A página de erro revela Apache 2.4.6."}]}
    t["whois"] = {"domain": "exemplo.pt", "source": "WHOIS (porta 43)", "server": "whois.dns.pt",
                  "findings": [{"severity": "baixa", "kind": "whois_contacts", "text": "O WHOIS mostra dados de contacto "
                                "do titular ou dos contactos do domínio (nome, morada): úteis para engenharia social e phishing."},
                               {"severity": "media", "kind": "whois_expiry", "text": "O domínio expira daqui a 10 dias "
                                "(2026-12-15). Se não for renovado, qualquer pessoa o pode registar."}]}
    t["rede"] = {"ips": [{"ip": "1.2.3.4", "provider_hint": "ovh"}],
                 "findings": [{"severity": "baixa", "kind": "provider", "text": "Parte dos IPs pertence a um fornecedor "
                               "externo (ovh): o alojamento, a CDN ou a nuvem também fazem parte da superfície de ataque "
                               "e dos contactos a envolver num incidente."}]}
    t["motores"] = {"internetdb": [{"ip": "1.2.3.4"}],
                    "findings": [{"severity": "media", "kind": "shodan_ports", "ip": "1.2.3.4", "text": "O Shodan vê em "
                                  "1.2.3.4 serviços sensíveis abertos para a Internet: 3306 (MySQL)."},
                                 {"severity": "media", "kind": "shodan_cves", "ip": "1.2.3.4", "text": "O Shodan associa 3 "
                                  "CVE ao IP 1.2.3.4 (ex.: CVE-2016-0777). Qualquer pessoa vê isto sem tocar no servidor; "
                                  "a correspondência é pela versão anunciada e pode ter falsos positivos."}]}
    t["summary"] = summarize(t)
    return r


class FoundVsExplanation(unittest.TestCase):
    """ "O que foi encontrado" (o facto) e "O que é e porque é um risco" (a explicação) não se repetem."""

    def _results(self):
        yield "exemplo", make_big_result()
        import glob
        import json
        here = Path(__file__).resolve().parent.parent.parent / "validacao"
        for fn in sorted(glob.glob(str(here / "**" / "*.json"), recursive=True)):
            data = json.loads(Path(fn).read_text(encoding="utf-8"))
            for t in data.get("targets", []):
                t["summary"] = summarize(t)
            yield Path(fn).name, data

    def test_found_and_explanation_differ(self):
        from difflib import SequenceMatcher
        kinds = set()
        for name, result in self._results():
            for t in result["targets"]:
                for f in t["summary"]["findings"]:
                    kinds.add(f["kind"])
                    found, why = f["found"], f["explanation"]
                    self.assertTrue(found, (name, f["kind"]))
                    self.assertNotIn("O que está em causa", found)
                    ratio = SequenceMatcher(None, found.lower(), why.lower()).ratio()
                    self.assertLess(ratio, 0.5, (name, f["kind"], found, why))
                    for sentence in re.split(r"(?<=[.!?])\s+", found):
                        if len(sentence) > 12:
                            self.assertNotIn(sentence, why, (name, f["kind"]))
        self.assertGreaterEqual(len(kinds), 25)          # cobre quase todos os tipos de achado

    def test_examples_and_old_findings(self):
        t = make_big_result()["targets"][0]
        by_kind = {f["kind"]: f for f in t["summary"]["findings"]}
        leaks = [f["found"] for f in t["summary"]["findings"] if f["kind"] == "header_leak"]
        self.assertTrue(any("«nginx/1.18.0»" in x for x in leaks), leaks)
        self.assertIn("entregou a zona completa de exemplo.pt: 12 nomes", by_kind["axfr"]["found"])
        hsts = next(f for f in t["summary"]["findings"] if f.get("header") == "strict-transport-security")
        self.assertTrue(hsts["found"].startswith("A resposta de http://exemplo.pt/ não inclui o cabeçalho "
                                                 "strict-transport-security."), hsts["found"])
        self.assertIn("SSL stripping", hsts["explanation"])
        # Achado antigo, sem "found": o facto é o texto até "O que está em causa".
        from footprint.engine.provenance import legacy_found
        self.assertEqual(legacy_found("x-frame-options: em falta. O que está em causa: clickjacking."),
                         "x-frame-options: em falta.")
        md = builder.render_markdown(make_big_result(), {"level": "detalhado"}, "")
        self.assertNotIn("O que está em causa", md.split("### Achados em detalhe")[1].split("### Cabeçalhos HTTP")[0])
        t2 = make_big_result()["targets"][0]
        t2["summary"]["findings"] = [{"severity": "baixa", "area": "Cabeçalhos de segurança", "kind": "sec_header",
                                      "text": "referrer-policy: em falta. O que está em causa: o URL vai para outros sites."}]
        md2 = builder.render_markdown({"targets": [t2]}, {"level": "detalhado"}, "")
        self.assertIn("| Baixa | Cabeçalhos de segurança | A resposta de http://exemplo.pt/ não inclui o cabeçalho "
                      "referrer-policy. |", md2)          # achado antigo: o facto é recalculado
        self.assertNotIn("O que está em causa", md2)
        resumo = md.split("### Achados em detalhe")[0]
        self.assertNotIn("O que está em causa", resumo)
        self.assertIn(hsts["found"], resumo)


class OldFindingsRefreshed(unittest.TestCase):
    """Análises antigas: ao gerar o relatório de novo, os textos dos achados são recalculados na hora."""

    def _old_result(self):
        r = make_big_result()
        t = r["targets"][0]
        hsts = {"severity": "media", "area": "Cabeçalhos de segurança", "kind": "sec_header",
                "header": "strict-transport-security", "fix": "Ativar HSTS.",
                "text": "strict-transport-security: em falta. O que está em causa: sem HSTS o browser pode usar HTTP.",
                "explanation": "O cabeçalho strict-transport-security pede ao browser uma proteção extra. Sem ele "
                               "(ou fraco): sem HSTS o browser pode usar HTTP.",
                "tool": "ferramenta antiga", "command": "comando antigo", "origin": ["origem antiga"]}
        sem_kind = {"severity": "baixa", "area": "Cabeçalhos de segurança",
                    "text": "x-frame-options: em falta. O que está em causa: clickjacking."}
        desconhecido = {"severity": "baixa", "area": "Outra", "kind": "coisa_nova", "text": "Facto antigo.",
                        "explanation": "Explicação guardada."}
        t["summary"]["findings"] = [hsts, sem_kind, desconhecido]
        return r, t

    def test_old_finding_gets_current_texts(self):
        from footprint.engine.provenance import refresh_findings
        r, t = self._old_result()
        stored = json.dumps(t["summary"]["findings"], sort_keys=True)
        hsts, xfo, other = refresh_findings(t)
        self.assertEqual(json.dumps(t["summary"]["findings"], sort_keys=True), stored)   # o guardado não muda
        self.assertTrue(hsts["found"].startswith("A resposta de http://exemplo.pt/ não inclui o cabeçalho "
                                                 "strict-transport-security."))
        self.assertIn("SSL stripping", hsts["explanation"])
        self.assertNotIn("proteção extra", hsts["explanation"])
        self.assertNotEqual(hsts["tool"], "ferramenta antiga")
        self.assertIn("curl -sI http://exemplo.pt/", hsts["command"])
        self.assertNotEqual(hsts["origin"], ["origem antiga"])
        self.assertEqual(xfo["header"], "x-frame-options")
        self.assertIn("clickjacking", xfo["explanation"])
        self.assertIn("não inclui o cabeçalho x-frame-options", xfo["found"])
        self.assertEqual((other["found"], other["explanation"]), ("Facto antigo.", "Explicação guardada."))

    def test_report_of_old_analysis_uses_new_texts(self):
        r, _ = self._old_result()
        md = builder.render_markdown(r, {"level": "detalhado"}, "")
        self.assertIn("SSL stripping", md)
        self.assertNotIn("proteção extra", md)
        self.assertNotIn("O que está em causa", md)
        self.assertNotIn("comando antigo", md)


NMAP_OUT = """Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-05 12:01 +0000
Nmap scan report for srv.exemplo.pt (9.8.7.6)
Host is up (0.020s latency).
Not shown: 995 closed tcp ports (reset)
PORT     STATE    SERVICE VERSION
22/tcp   open     ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13
80/tcp   open     http    nginx 1.24.0
443/tcp  filtered https
3389/tcp filtered ms-wbt-server
445/tcp  filtered microsoft-ds

Nmap done: 1 IP address (1 host up) scanned in 30.12 seconds"""


def make_good_result() -> dict:
    """Um alvo bem configurado: HTTPS com HSTS, AXFR recusado, SPF/DMARC fortes e portas sensíveis filtradas."""
    cmd = ["nmap", "-Pn", "-T2", "-sV", "--script=vulners", "-p", "22,80,443,445,3306,3389", "9.8.7.6"]
    hdrs = [{"name": "strict-transport-security", "value": "max-age=31536000; includeSubDomains"},
            {"name": "x-content-type-options", "value": "nosniff"},
            {"name": "set-cookie", "value": "sessao=abc123segredo; Path=/; Secure; HttpOnly; SameSite=Lax"}]
    t = {"target": "bom.pt", "url": "https://bom.pt", "host": "bom.pt", "errors": {},
         "modules_run": ["http", "source", "dns", "ports"],
         "http": {"url": "https://bom.pt", "final_url": "https://bom.pt/", "status": 200, "protocol": "HTTP/2",
                  "is_https": True, "server_ips": ["9.8.7.6"], "leaking_headers": [],
                  "redirect_chain": [{"url": "http://bom.pt/", "status": 301, "protocol": "HTTP/1.1",
                                      "headers": [{"name": "location", "value": "https://bom.pt/"}]},
                                     {"url": "https://bom.pt/", "status": 200, "protocol": "HTTP/2", "headers": hdrs}],
                  "headers": [dict(h, explanation="", leaks_info=False) for h in hdrs],
                  "security_headers": [{"header": "strict-transport-security", "status": "presente", "severity": "media",
                                        "value": hdrs[0]["value"], "note": ""},
                                       {"header": "x-content-type-options", "status": "presente", "severity": "baixa",
                                        "value": "nosniff", "note": ""}]},
         "source": {"comments": [], "forms": [], "emails": [], "scripts": {"external": [], "source_maps": []},
                    "cookies": [{"name": "sessao", "secure": True, "httponly": True, "samesite": "Lax", "issues": []}]},
         "dns": {"domain": "bom.pt", "nameservers": ["ns1.bom.pt", "ns2.bom.pt"],
                 "records": {"bom.pt": {"A": ["9.8.7.6"], "NS": ["ns1.bom.pt.", "ns2.bom.pt."],
                                        "CAA": ['0 issue "letsencrypt.org"']}},
                 "spf": {"status": "bom", "record": "v=spf1 include:_spf.bom.pt -all", "note": ""},
                 "dmarc": {"status": "bom", "record": "v=DMARC1; p=reject", "note": ""},
                 "zone_transfer": [{"nameserver": "ns1.bom.pt", "ip": "9.8.7.1", "allowed": False, "records": 0,
                                    "sample": [], "detail": "recusado (Zone transfer error: REFUSED)"},
                                   {"nameserver": "ns2.bom.pt", "ip": "9.8.7.2", "allowed": False, "records": 0,
                                    "sample": [], "detail": "recusado (Zone transfer error: REFUSED)"}],
                 "zone_transfer_open": False, "ct_subdomains": [], "findings": []},
         "ports": {"engine": "nmap", "targets": ["9.8.7.6"], "commands": [cmd], "warnings": [],
                   "raw_outputs": [{"command": cmd, "output": NMAP_OUT}],
                   "hosts": [{"ip": "9.8.7.6", "status": "up", "ports": [
                       {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH",
                        "version": "9.6p1", "scripts": []},
                       {"port": 443, "protocol": "tcp", "state": "filtered", "service": "https"},
                       {"port": 445, "protocol": "tcp", "state": "filtered", "service": "microsoft-ds"},
                       {"port": 3389, "protocol": "tcp", "state": "filtered", "service": "ms-wbt-server"}]}]}}
    t["summary"] = summarize(t)
    return {"scan_id": "20261205-130000", "started_at": "2026-12-05T13:00:00+00:00",
            "finished_at": "2026-12-05T13:05:00+00:00", "tool_version": "test",
            "config": {"modules": ["http", "source", "dns", "ports"], "preset": "completo", "port_scan": {"extra_ips": []}},
            "targets": [t]}


class GoodPracticesReport(unittest.TestCase):
    """2.º relatório do detalhado: o que está bem configurado, com comando, excerto do output e origem."""

    def setUp(self):
        from footprint.reports.good_practices import good_checks
        self.result = make_good_result()
        self.checks = {c["title"]: c for c in good_checks(self.result["targets"][0])}
        self.md = builder.render_markdown(self.result, {"level": "detalhado", "part": "configuracoes"}, "")

    def _find(self, start: str) -> dict:
        return next(c for t, c in self.checks.items() if t.startswith(start))

    def test_axfr_refused_with_dig_excerpt_and_ns_origin(self):
        c = self._find("Transferência de zona (AXFR) recusada")
        self.assertIn("dig AXFR bom.pt @ns1.bom.pt", c["command"])
        self.assertIn("dig AXFR bom.pt @ns2.bom.pt", c["command"])
        self.assertTrue(any("Transfer failed" in ln and "REFUSED" in ln for ln in c["output"]))
        self.assertIn("servidor de nomes ns1.bom.pt obtido do registo NS de bom.pt", c["origin"])
        self.assertIn("IP 9.8.7.1 de ns1.bom.pt obtido do registo DNS A de ns1.bom.pt", c["origin"])
        self.assertIn("dig AXFR bom.pt @ns1.bom.pt", self.md)

    def test_filtered_ports_with_exact_nmap_command_and_output_lines(self):
        c = self._find("Portas sensíveis fechadas ou filtradas em 9.8.7.6")
        self.assertEqual(c["command"], ["nmap -Pn -T2 -sV --script=vulners -p 22,80,443,445,3306,3389 9.8.7.6"])
        self.assertIn("Not shown: 995 closed tcp ports (reset)", c["output"])
        self.assertIn("3389/tcp filtered ms-wbt-server", c["output"])
        self.assertIn("445/tcp  filtered microsoft-ds", c["output"])
        self.assertTrue(any(o.startswith("IP 9.8.7.6 obtido do registo DNS A de bom.pt") for o in c["origin"]))
        self.assertIn("3389 (RDP)", c["what"])
        self.assertIn("3306 (MySQL/MariaDB)", c["what"])        # testada e não aparece aberta
        v = self._find("Serviços abertos sem CVE conhecidos em 9.8.7.6")
        self.assertIn("22/tcp   open     ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13", v["output"])

    def test_hsts_header_line_https_redirect_and_cookie_masked(self):
        c = self._find("HSTS ativo")
        self.assertIn("365 dias", c["title"])
        self.assertEqual(c["output"], ["strict-transport-security: max-age=31536000; includeSubDomains"])
        self.assertIn("curl -sI https://bom.pt/ | grep -i '^strict-transport-security:'", c["command"])
        h = self._find("HTTPS ativo, com redirecionamento")
        self.assertIn("  location: https://bom.pt/", h["output"])
        ck = self._find("Cookies com Secure")
        self.assertEqual(ck["output"], ["set-cookie: sessao=****; Path=/; Secure; HttpOnly; SameSite=Lax"])
        self.assertNotIn("abc123segredo", self.md)
        for start in ("SPF restritivo", "DMARC com p=reject", "Registo CAA presente", "2 servidores de nomes"):
            self._find(start)

    def test_only_modules_that_ran(self):
        areas = {c["area"] for c in self.checks.values()}
        self.assertFalse(areas & {"WHOIS", "Shodan", "Ficheiros públicos", "URLs e ficheiros"})
        tail = self.md.split("## Não verificado nesta análise")[1] if "## Não" in self.md else \
            self.md.split("### Não verificado nesta análise")[1]
        for name in ("WHOIS", "Motores de pesquisa (Shodan)", "Verificação ativa (ficheiros públicos)"):
            self.assertIn(name, tail)
        self.assertNotIn("HTTP (cabeçalhos e HTTPS)", tail)
        # Um alvo com falhas não ganha positivos contraditórios (AXFR aberto, HSTS em falta).
        bad = builder.render_markdown(make_result(), {"level": "detalhado", "part": "configuracoes"}, "")
        self.assertNotIn("AXFR) recusada", bad)
        self.assertNotIn("HSTS ativo", bad)
        self.assertNotIn("Serviços abertos sem CVE", bad)

    def test_strip_private_accepts_non_text_keys(self):
        # As contagens de CVE por prioridade têm chaves inteiras: uma análise com CVE não pode falhar por isso.
        from footprint.engine.scan import _strip_private
        self.assertEqual(_strip_private({"vulns": {"counts": {1: 0, 2: 3}}, "_raw": 1, "x": [{"_y": 1, "z": 2}]}),
                         {"vulns": {"counts": {1: 0, 2: 3}}, "x": [{"z": 2}]})

    def test_two_files_with_suffixes_and_pdf_inside_margins(self):
        out = Path(tempfile.mkdtemp())
        paths = builder.generate_reports(self.result, {"formats": ["pdf", "md"], "level": "detalhado"}, "Org", out)
        names = sorted(Path(p).name for p in paths.values())
        self.assertEqual(names, ["20261205-130000_detalhado_configuracoes-corretas.md",
                                 "20261205-130000_detalhado_configuracoes-corretas.pdf",
                                 "20261205-130000_detalhado_falhas.md", "20261205-130000_detalhado_falhas.pdf"])
        md = Path(paths["md_configuracoes"]).read_text(encoding="utf-8")
        self.assertIn("Relatório detalhado: configurações corretas", md)
        self.assertRegex(md, r"\d+ verificações bem configuradas em \d+ áreas")
        self.assertIn("Índice por área", md)
        from pypdf import PdfReader
        text = "".join(pg.extract_text() for pg in PdfReader(paths["pdf_configuracoes"]).pages)
        self.assertIn("Not shown: 995 closed tcp ports", text)
        simple = builder.generate_reports(self.result, {"formats": ["pdf"], "level": "simplificado"}, "Org", out)
        self.assertEqual(list(simple), ["pdf"])


class WebReportLevel(unittest.TestCase):
    def test_web_level_selector(self):
        from fastapi.testclient import TestClient
        from footprint.web.app import app
        result = make_result()
        storage.save_result(result)
        client = TestClient(app, base_url="http://127.0.0.1")
        self.assertIn("simplificado", client.get("/api/meta").json()["report_levels"])
        r = client.get(f"/api/results/{result['scan_id']}/report.md?download=1&nivel=simplificado")
        self.assertEqual(r.status_code, 200)
        self.assertIn("_simplificado.md", r.headers["content-disposition"])
        self.assertNotRegex(r.text, r"CVE-\d{4}-\d+")
        r = client.get(f"/api/results/{result['scan_id']}/report.md?download=1&nivel=detalhado")
        self.assertIn("_detalhado_falhas.md", r.headers["content-disposition"])
        self.assertIn("Comando usado para a descoberta", r.text)
        r = client.get(f"/api/results/{result['scan_id']}/report.md?download=1&nivel=detalhado&parte=configuracoes")
        self.assertIn("_detalhado_configuracoes-corretas.md", r.headers["content-disposition"])
        self.assertIn("configurações corretas", r.text)
        page = client.get("/").text
        self.assertIn('id="res-level"', page)      # seletor nos Resultados
        self.assertIn('id="rp-level"', page)       # tipo por omissão no separador Relatório


try:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication
    HAVE_QT = True
except ImportError:
    HAVE_QT = False


@unittest.skipUnless(HAVE_QT, "PySide6 indisponivel neste sistema")
class ReportLevelDialogTest(unittest.TestCase):
    def test_dialog_choices_and_cancel(self):
        from footprint.desktop import app as desktop
        QApplication.instance() or QApplication([])

        def click(key):
            def go():
                dlg = QApplication.activeModalWidget()
                (dlg.cancel if key is None else dlg.buttons[key]).click()
            QTimer.singleShot(50, go)

        click("simplificado")
        self.assertEqual(desktop.ReportLevelDialog.ask(None, "detalhado"), "simplificado")
        click("detalhado")
        self.assertEqual(desktop.ReportLevelDialog.ask(None, "simplificado"), "detalhado")
        click(None)
        self.assertIsNone(desktop.ReportLevelDialog.ask(None))
        dlg = desktop.ReportLevelDialog(None)
        self.assertEqual(dlg.windowTitle(), "Que relatório quer gerar?")
        self.assertIn("Detalhado: para a equipa de TI", dlg.buttons["detalhado"].text())
        self.assertIn("Simplificado: para a direção e os RH", dlg.buttons["simplificado"].text())
        self.assertTrue(dlg.buttons["simplificado"].description())

    def test_findings_list_shows_only_the_fact(self):
        from footprint.desktop import app as desktop
        QApplication.instance() or QApplication([])
        old = {"severity": "baixa", "area": "Cabeçalhos de segurança",
               "text": "x-frame-options: em falta. O que está em causa: clickjacking.", "fix": "Pôr DENY."}
        new = make_big_result()["targets"][0]["summary"]["findings"][0]
        view = desktop.FindingsView()
        view.set_findings([old, new])
        cells = [view.table.item(r, 2).text() for r in range(view.table.rowCount())]
        self.assertIn("x-frame-options: em falta.", cells)
        self.assertIn(new["found"], cells)
        self.assertFalse(any("O que está em causa" in c for c in cells))
        row = next(r for r, f in enumerate(view.findings) if f is old)
        view.table.selectRow(row)
        self.assertIn("Porque é um risco", view.detail.text())
        self.assertIn("clickjacking", view.detail.text())

    def test_settings_default_level_and_results_selector(self):
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        window = desktop.MainWindow(qa)
        window.timer.stop()
        window.rep_level.setCurrentIndex(window.rep_level.findData("simplificado"))
        window.rep_ask_level.setChecked(False)
        self.assertTrue(window.save_settings_form())
        rep = storage.load_settings()["report"]
        self.assertEqual((rep["level"], rep["ask_level"]), ("simplificado", False))
        self.assertEqual(window.ask_report_level(), "simplificado")     # sem perguntar: o por omissão
        window.show_result(make_result())
        window.set_report_level("simplificado")
        self.assertIn("Nível de risco geral", window.res_report.toPlainText())
        window.set_report_level("detalhado")
        self.assertIn("Comando usado para a descoberta", window.res_report.toPlainText())
        window.rep_ask_level.setChecked(True)
        window.rep_level.setCurrentIndex(window.rep_level.findData("detalhado"))
        window.save_settings_form()
        window.settings_dialog.close()


if __name__ == "__main__":
    unittest.main()
