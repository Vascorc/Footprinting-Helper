"""E-mail do relatório: HTML com as cores da app, texto simples, os 3 PDF em anexo e o limite de tamanho."""
import email
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))  # nunca escrever no app\data real
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from footprint.reports import builder, email_body, mailer  # noqa: E402

RESULT = {"scan_id": "20261206-100000", "started_at": "2026-12-06T10:00:00", "finished_at": "2026-12-06T10:04:00",
          "targets": [{"target": "exemplo.pt<script>alert(1)</script>", "modules_run": ["http"],
                       "summary": {"exposure_score": 47, "exposure_level": "media",
                                   "counts": {"alta": 1, "media": 2, "baixa": 4},
                                   "findings": [
                                       {"severity": "baixa", "area": "Cabeçalhos", "text": "x-frame-options: em falta."},
                                       {"severity": "alta", "area": "TLS", "text": "Certificado <b>expirado</b>. Detalhe."},
                                       {"severity": "media", "area": "DNS", "text": "Sem DMARC. O que está em causa..."},
                                   ]}}]}
NAMES = ["20261206-100000_detalhado_falhas.pdf", "20261206-100000_detalhado_configuracoes-corretas.pdf",
         "20261206-100000_simplificado.pdf"]


def pdfs(size: int = 20) -> list[str]:
    d = Path(tempfile.mkdtemp())
    out = []
    for n in NAMES:
        (d / n).write_bytes(b"%PDF-1.4 " + b"x" * size)
        out.append(str(d / n))
    return out


class Template(unittest.TestCase):
    def test_html_has_theme_summary_findings_and_attachments(self):
        files = [Path(p) for p in pdfs()]
        h = email_body.render_html(RESULT, files, "Empresa & Filhos")
        self.assertIn("#12302f", h)                      # cabeçalho com a cor da barra lateral da app
        self.assertIn("#0b7a75", h)                      # azul-petróleo (acento) da app
        self.assertIn("Risco moderado", h)
        self.assertIn("47/100", h)
        self.assertIn("O que vai em anexo", h)
        for title in ("Possíveis falhas", "Configurações corretas", "Simplificado"):
            self.assertIn(title, h)
        self.assertIn("Documento confidencial", h)
        self.assertIn("Gerado pelo Footprinting Helper", h)
        self.assertLess(h.index("expirado"), h.index("Sem DMARC"))     # a alta aparece primeiro
        self.assertNotIn("<script>", h)                                # tudo o que vem da análise é escapado
        self.assertNotIn("<b>expirado</b>", h)
        self.assertIn("exemplo.pt&lt;script&gt;", h)
        self.assertIn("Empresa &amp; Filhos", h)
        self.assertNotIn("<img", h)                                    # sem imagens externas
        self.assertNotIn("<link", h)

    def test_text_version(self):
        t = email_body.render_text(RESULT, [Path(p) for p in pdfs()])
        self.assertIn("risco moderado, exposição 47/100 (1 alta, 2 média, 4 baixa)", t)
        self.assertIn("[Alta]", t)
        self.assertIn("_simplificado.pdf: Simplificado (para a direção e RH)", t)
        self.assertIn("Documento confidencial", t)

    def test_test_email_without_targets(self):
        fake = {"scan_id": "teste", "started_at": "-", "finished_at": "-", "targets": []}
        self.assertIn("e-mail de teste", email_body.subject_for(fake))
        self.assertIn("E-mail de teste", email_body.render_html(fake, []))
        self.assertIn("bem configurado", email_body.render_text(fake, []))


class Transports(unittest.TestCase):
    def test_smtp_multipart_alternative_with_3_pdfs(self):
        with mock.patch("smtplib.SMTP") as smtp:
            mailer.send_report({"host": "smtp.exemplo.pt", "sender": "x@exemplo.pt", "security": "none"},
                               "a@exemplo.pt", RESULT, pdfs())
        msg = smtp.return_value.send_message.call_args[0][0]
        parsed = email.message_from_bytes(msg.as_bytes())
        self.assertEqual(parsed.get_content_type(), "multipart/mixed")
        types = [p.get_content_type() for p in parsed.walk()]
        self.assertIn("multipart/alternative", types)
        self.assertIn("text/plain", types)
        self.assertIn("text/html", types)
        self.assertEqual([p.get_filename() for p in parsed.walk() if p.get_filename()], NAMES)

    def test_size_limit(self):
        files = pdfs()
        Path(files[0]).write_bytes(b"x" * 2000)
        with mock.patch.object(mailer, "SIZE_LIMIT", 1000), \
                mock.patch("smtplib.SMTP", side_effect=AssertionError("não devia tentar enviar")):
            with self.assertRaisesRegex(mailer.MailError, "limite da maioria dos servidores"):
                mailer.send_report({"host": "h", "sender": "x@e.pt", "security": "none"}, "a@e.pt", RESULT, files)


class OnlySmtp(unittest.TestCase):
    """Só há envio por servidor SMTP: definições antigas do serviço Brevo carregam e são ignoradas."""

    def setUp(self):
        from footprint import storage
        self.storage = storage
        self.patch = mock.patch.object(storage, "SETTINGS_FILE", Path(tempfile.mkdtemp()) / "settings.json")
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_old_brevo_settings_load_as_smtp_and_are_not_saved_again(self):
        self.storage.SETTINGS_FILE.write_text(
            '{"smtp": {"mode": "brevo", "api_key": "xkeysib-antiga", "sender_name": "X", "host": "smtp.velho.pt"}}',
            encoding="utf-8")
        smtp = self.storage.load_settings()["smtp"]
        self.assertEqual(smtp["host"], "smtp.velho.pt")
        for key in ("mode", "api_key", "sender_name"):
            self.assertNotIn(key, smtp)
        self.storage.save_settings(self.storage.load_settings())
        self.assertNotIn("xkeysib", self.storage.SETTINGS_FILE.read_text(encoding="utf-8"))
        with mock.patch("smtplib.SMTP") as server, mock.patch.object(httpx, "Client", side_effect=AssertionError):
            mailer.send_report({**smtp, "sender": "x@velho.pt", "security": "none"}, "a@e.pt", RESULT, [])
        server.return_value.send_message.assert_called_once()

    def test_no_brevo_left_in_mailer_web_or_desktop(self):
        root = Path(__file__).resolve().parent.parent / "footprint"
        for rel in ("reports/mailer.py", "web/app.py", "web/templates/index.html", "desktop/app.py"):
            self.assertNotIn("brevo", (root / rel).read_text(encoding="utf-8").lower(), rel)
        from footprint.web.app import app
        self.assertNotIn("/api/settings/test-brevo", [r.path for r in app.routes])

    def test_desktop_email_page_has_only_smtp_fields(self):
        from PySide6.QtWidgets import QApplication
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        window = desktop.MainWindow(qa)
        window.timer.stop()
        window.open_settings("E-mail", reload=True)
        try:
            self.assertFalse(hasattr(window, "mail_mode_buttons"))
            self.assertTrue(window.set_host.isVisibleTo(window.settings_dialog))
            window.set_host.setText("smtp.exemplo.pt")
            window.set_from.setText("seguranca@exemplo.pt")
            self.assertTrue(window.save_settings_form())
            smtp = self.storage.load_settings()["smtp"]
            self.assertEqual((smtp["host"], smtp["sender"]), ("smtp.exemplo.pt", "seguranca@exemplo.pt"))
            self.assertNotIn("api_key", smtp)
            self.assertIn("smtp.exemplo.pt", window.rep_smtp_hint.text())
        finally:
            window.settings_dialog.close()
            window.close()


class ThreePdfs(unittest.TestCase):
    def test_email_pdfs_generates_two_detailed_and_simplified(self):
        out = Path(tempfile.mkdtemp())
        with mock.patch.object(builder, "render_pdf", side_effect=lambda r, o, p, org="": Path(p).write_bytes(b"%PDF")):
            paths = builder.email_pdfs(RESULT, {"level": "simplificado", "part": "configuracoes",
                                                "formats": ["md", "json"]}, "", out)
        self.assertEqual([Path(p).name for p in paths], NAMES)
        self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(NAMES))    # nada de .md nem .json

    def test_every_send_path_uses_the_3_pdfs(self):
        root = Path(__file__).resolve().parent.parent / "footprint"
        for rel in ("pipeline.py", "cli.py", "web/app.py", "desktop/app.py"):
            src = (root / rel).read_text(encoding="utf-8")
            self.assertIn("email_pdfs(", src, rel)


if __name__ == "__main__":
    unittest.main()
