"""Validacao repetivel: corre a ferramenta contra o site de laboratorio e confirma que
encontra todas as fugas de informacao la plantadas (lab/lab_server.py: EXPECTED).

Uso:  python -m unittest discover -s tests -v
"""
import asyncio
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["FOOTPRINT_DATA"] = tempfile.mkdtemp(prefix="footprint-test-")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab"))

import lab_server  # noqa: E402
from footprint.config import ScanConfig  # noqa: E402
from footprint.engine.scan import run_scan  # noqa: E402

PORT = 8097
URL = f"http://127.0.0.1:{PORT}"


class LabScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = lab_server.serve(PORT)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        lab_server.Handler.visited.clear()
        # Sem varrimento de portas: o laboratório testa a análise do site (as portas têm testes próprios).
        # Fluxo "ataque" = Completo + sondas de atacante, para testar também a leitura das páginas de erro.
        cls.result = asyncio.run(run_scan(ScanConfig.from_preset([URL], "ataque", port_scan={"enabled": False})))
        cls.t = cls.result["targets"][0]
        cls.exp = lab_server.EXPECTED

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def tech(self, name):
        return next((x for x in self.t["tech"]["technologies"] if x["name"] == name), None)

    def test_all_modules_ran_without_errors(self):
        self.assertEqual(self.t["errors"], {})
        self.assertEqual(set(self.t["modules_run"]), {"http", "tech", "source", "urls", "crawler", "dns", "active",
                                                         "whois", "rede", "motores", "competitiva"})

    def test_leaking_headers(self):
        leaks = {h["name"].lower(): h["value"] for h in self.t["http"]["leaking_headers"]}
        self.assertEqual(leaks["server"], self.exp["server_header"])
        self.assertEqual(leaks["x-powered-by"], self.exp["powered_by"])

    def test_missing_security_headers(self):
        status = {s["header"]: s["status"] for s in self.t["http"]["security_headers"]}
        self.assertEqual(status["content-security-policy"], "em falta")
        self.assertEqual(status["x-frame-options"], "em falta")

    def test_technology_versions(self):
        self.assertEqual(self.tech("Apache")["version"], "2.4.41")
        self.assertEqual(self.tech("PHP")["version"], "7.4.3")
        cms, version = self.exp["cms"]
        self.assertEqual(self.tech(cms)["version"], version)
        self.assertEqual(self.tech("jQuery")["version"], "3.5.1")

    def test_os_inferred_from_package(self):
        name, version = self.exp["os_inference"]
        self.assertEqual((self.t["tech"]["os_inference"]["name"], self.t["tech"]["os_inference"]["version"]), (name, version))

    def test_emails_including_obfuscated_and_cloudflare(self):
        found = {e["email"]: e["source"] for e in self.t["crawler"]["emails"]}
        self.assertEqual(set(found), self.exp["emails"])
        self.assertEqual(found["suporte@empresa-lab.pt"], "ofuscado")
        self.assertEqual(found["rh@empresa-lab.pt"], "protegido pelo Cloudflare")

    def test_comment_alerts(self):
        kinds = {a["type"] for c in self.t["source"]["comments"] for a in c["alerts"]}
        self.assertTrue({"Credenciais", "Endereco IP", "Caminho interno"} <= kinds or
                        {"Credenciais", "Endereço IP", "Caminho interno"} <= kinds, kinds)

    def test_document_metadata(self):
        self.assertEqual(set(self.t["crawler"]["document_authors"]), self.exp["doc_authors"])
        self.assertEqual(set(self.t["crawler"]["users_in_paths"]), self.exp["users_in_paths"])

    def test_sensitive_files_and_parameters(self):
        files = {u.replace(URL, "") for u in self.t["urls"]["sensitive_files"]}
        self.assertEqual(files, self.exp["sensitive_files"])
        self.assertEqual(self.t["urls"]["interesting_parameters"], ["id", "redirect"])
        self.assertIn(f"{URL}/api/v1/utilizadores", self.t["urls"]["endpoints"])

    def test_active_checks(self):
        self.assertEqual(set(self.t["active"]["files"]["robots.txt"]["sensitive_paths"]), self.exp["robots_sensitive"])
        self.assertEqual(self.t["active"]["error_page"]["version"], "2.4.41")
        self.assertFalse(self.t["active"]["has_security_txt"])

    def test_crawler_respects_robots_txt(self):
        self.assertNotIn("/admin-interno/painel.html", lab_server.Handler.visited)
        self.assertTrue(any("admin-interno" in u for u in self.t["crawler"]["skipped_by_robots"]))

    def test_insecure_password_form_is_high_severity(self):
        texts = [f["text"] for f in self.t["summary"]["findings"] if f["severity"] == "alta"]
        self.assertTrue(any("palavra-passe" in x for x in texts))

    def test_reports_respect_selected_sections(self):
        from footprint.reports import builder
        full = builder.render_markdown(self.result, {"sections": ["resumo", "tech", "dns"]})
        only = builder.render_markdown(self.result, {"sections": ["tech"]})
        self.assertIn("Tecnologias detetadas", full)
        self.assertIn("Resumo", full)
        self.assertNotIn("Resumo", only)
        self.assertNotIn("ana.silva@empresa-lab.pt", only)
        out = Path(os.environ["FOOTPRINT_DATA"]) / "t.pdf"
        builder.render_pdf(self.result, {"sections": list(builder.REPORT_SECTIONS)}, out)
        self.assertEqual(out.read_bytes()[:4], b"%PDF")
        import json
        data = json.loads(builder.render_json(self.result, {"sections": ["tech"]}))
        self.assertIn("tech", data["targets"][0])
        self.assertNotIn("source", data["targets"][0])


class Units(unittest.TestCase):
    def test_spf_and_dmarc_evaluation(self):
        from footprint.engine.dns_analysis import _evaluate_dmarc, _evaluate_spf
        self.assertEqual(_evaluate_spf([])["status"], "em falta")
        self.assertEqual(_evaluate_spf(["v=spf1 include:_spf.google.com -all"])["status"], "bom")
        self.assertEqual(_evaluate_spf(["v=spf1 +all"])["status"], "fraco")
        self.assertEqual(_evaluate_dmarc(["v=DMARC1; p=none"])["status"], "fraco")
        self.assertEqual(_evaluate_dmarc(["v=DMARC1; p=reject; rua=mailto:a@b.pt"])["status"], "bom")

    def test_schedule_every_monday_at_20h(self):
        from footprint.scheduler.scheduler import trigger_for, validate
        item = validate({"targets": ["exemplo.pt"], "kind": "weekly", "weekdays": [0], "time": "20:00"})
        trigger = str(trigger_for(item))
        self.assertIn("day_of_week='mon'", trigger)
        self.assertIn("hour='20'", trigger)
        with self.assertRaises(ValueError):
            validate({"targets": ["exemplo.pt"], "kind": "weekly", "weekdays": [], "time": "20:00"})
        with self.assertRaises(ValueError):
            validate({"targets": [], "kind": "daily", "time": "20:00"})

    def test_email_header_analysis(self):
        from footprint.engine.email_analysis import analyze_email
        raw = ("Return-Path: <bounce@outro-dominio.com>\n"
               "Received: from mx.destino.pt (mx.destino.pt [198.51.100.7]) by caixa.destino.pt; Mon, 9 Nov 2026 10:00:20 +0000\n"
               "Received: from mail.origem.com (mail.origem.com [8.8.4.4]) by mx.destino.pt; Mon, 9 Nov 2026 10:00:05 +0000\n"
               "Authentication-Results: mx.destino.pt; spf=softfail smtp.mailfrom=outro-dominio.com; dkim=pass; dmarc=fail\n"
               "From: Banco <aviso@banco.pt>\nReply-To: apoio@fraude.example\nTo: ana@destino.pt\n"
               "Subject: Teste\nX-Mailer: PHPMailer 6.1\nContent-Type: text/html\n\n"
               '<a href="https://click.example/track?u=1">x</a><img src="https://t.example/p.gif" width="1" height="1">')
        r = asyncio.run(analyze_email(raw, geo=False))
        self.assertEqual(r["from"]["address"], "aviso@banco.pt")
        self.assertEqual(r["origin_ip"], "8.8.4.4")
        self.assertEqual((r["spf"], r["dkim"], r["dmarc"]), ("softfail", "pass", "fail"))
        self.assertEqual(r["hops"][1]["delay_seconds"], 15)
        self.assertEqual(r["sending_software"], "PHPMailer 6.1")
        self.assertEqual(len(r["tracking"]["pixels"]), 1)
        self.assertTrue(any("Reply-To" in a["text"] for a in r["alerts"]))

    def test_email_is_sent_with_report_attached(self):
        """Usa um servidor SMTP falso local para confirmar o envio sem depender de rede."""
        import socketserver
        from footprint.reports.mailer import send_report
        received = {}

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                w = lambda s: self.wfile.write(s.encode() + b"\r\n")
                w("220 lab ESMTP")
                data, in_data = [], False
                for line in self.rfile:
                    text = line.decode(errors="replace").rstrip("\r\n")
                    if in_data:
                        if text == ".":
                            in_data = False
                            received["data"] = "\n".join(data)
                            w("250 ok")
                        else:
                            data.append(text)
                    elif text.upper().startswith(("EHLO", "HELO")):
                        w("250 lab")
                    elif text.upper().startswith("RCPT"):
                        received["rcpt"] = text
                        w("250 ok")
                    elif text.upper() == "DATA":
                        in_data = True
                        w("354 go")
                    elif text.upper() == "QUIT":
                        w("221 bye")
                        return
                    else:
                        w("250 ok")

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        att = Path(os.environ["FOOTPRINT_DATA"]) / "anexo.pdf"
        att.write_bytes(b"%PDF-1.4 teste")
        smtp = {"host": "127.0.0.1", "port": srv.server_address[1], "security": "none", "sender": "footprint@lab.pt"}
        result = {"scan_id": "x", "targets": [{"target": "lab.pt", "summary": {"exposure_score": 40, "counts": {"alta": 1, "media": 2, "baixa": 3}}}]}
        sent = send_report(smtp, "seguranca@lab.pt", result, [str(att)])
        srv.shutdown()
        srv.server_close()
        self.assertEqual(sent, ["seguranca@lab.pt"])
        self.assertIn("seguranca@lab.pt", received["rcpt"])
        self.assertIn("anexo.pdf", received["data"])



class LabCompletoSemSondas(unittest.TestCase):
    """O Completo não faz sondas de atacante (variantes .php/.aspx/.jsp, caminhos de CMS); só a página de erro genérica."""

    def test_completo_does_not_probe(self):
        server = lab_server.serve(PORT + 1)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            lab_server.Handler.visited.clear()
            url = f"http://127.0.0.1:{PORT + 1}"
            result = asyncio.run(run_scan(ScanConfig.from_preset([url], "completo", port_scan={"enabled": False})))
        finally:
            server.shutdown()
            server.server_close()
        t = result["targets"][0]
        visited = list(lab_server.Handler.visited)
        # Uma página de erro genérica (footprinting passivo) sim; as variantes .php/.aspx/.jsp (sondas) não.
        errors = [u for u in visited if "nao-existe" in u]
        self.assertEqual(len(errors), 1, visited)
        self.assertFalse([u for u in errors if u.rsplit(".", 1)[-1] in ("php", "aspx", "jsp")], visited)
        # Sondas de CMS do tech_fetch (ficam fora do Completo). O /wp-json/ é à parte: é a enumeração da API REST,
        # que o Completo faz de propósito (um pedido ao índice público) quando deteta WordPress.
        self.assertFalse([u for u in visited if any(x in u for x in ("CHANGELOG", "readme.html", "joomla.xml", "readme.txt"))])
        self.assertEqual(t["active"]["error_page"]["version"], "2.4.41")    # a página de erro continua a ser lida
        self.assertIn("robots.txt", t["active"]["files"])                 # os ficheiros públicos continuam


if __name__ == "__main__":
    unittest.main()
