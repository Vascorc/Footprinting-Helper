"""Envio de e-mail: servidor pessoal (SMTP) ou serviço limitado (Brevo, pela API). Sem envios reais."""
import base64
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

from footprint import storage  # noqa: E402
from footprint.reports import mailer  # noqa: E402

_TMP = Path(tempfile.mkdtemp(prefix="footprint-mail-"))
_PATCHES = [mock.patch.object(storage, "SETTINGS_FILE", _TMP / "settings.json")]
RESULT = {"scan_id": "20261206-100000", "started_at": "a", "finished_at": "b",
          "targets": [{"target": "exemplo.pt", "summary": {"exposure_score": 40, "counts": {"alta": 1}}}]}
BREVO = {"mode": "brevo", "api_key": "xkeysib-teste", "sender": "seguranca@exemplo.pt", "sender_name": ""}


def setUpModule():
    for p in _PATCHES:
        p.start()


def tearDownModule():
    for p in _PATCHES:
        p.stop()


class FakeClient:
    """Substitui o httpx.Client: regista o pedido e devolve a resposta escolhida."""
    calls: list = []
    response = httpx.Response(201, json={"messageId": "<1@brevo>"})
    by_url: dict = {}        # respostas específicas por URL (as restantes usam "response")

    def __init__(self, *a, **kw):
        self.kw = kw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def request(self, method, url, json=None, headers=None):
        FakeClient.calls.append({"method": method, "url": url, "json": json, "headers": headers})
        return FakeClient.by_url.get(url, FakeClient.response)


SENDERS = {"senders": [{"id": 1, "email": "inativo@exemplo.pt", "active": False},
                       {"id": 2, "email": "seguranca@exemplo.pt", "active": True},
                       {"id": 3, "email": "ti@exemplo.pt", "active": True}]}


class BrevoTransport(unittest.TestCase):
    def setUp(self):
        FakeClient.calls = []
        FakeClient.by_url = {}
        FakeClient.response = httpx.Response(201, json={"messageId": "<1@brevo>"})
        self.patch = mock.patch.object(httpx, "Client", FakeClient)
        self.patch.start()
        self.smtp = mock.patch("smtplib.SMTP", side_effect=AssertionError("não devia usar SMTP"))
        self.smtp.start()

    def tearDown(self):
        self.patch.stop()
        self.smtp.stop()

    def test_payload_has_sender_recipients_and_base64_attachments(self):
        d = Path(tempfile.mkdtemp())
        pdf, md = d / "r_detalhado_falhas.pdf", d / "r_detalhado_falhas.md"
        pdf.write_bytes(b"%PDF-1.4 teste")
        md.write_text("# relatório", encoding="utf-8")
        sent = mailer.send_report(BREVO, "a@exemplo.pt; b@exemplo.pt", RESULT, [str(pdf), str(md), str(d / "nao-existe.pdf")])
        self.assertEqual(sent, ["a@exemplo.pt", "b@exemplo.pt"])
        call = FakeClient.calls[0]
        self.assertEqual((call["method"], call["url"]), ("POST", "https://api.brevo.com/v3/smtp/email"))
        self.assertEqual(call["headers"]["api-key"], "xkeysib-teste")
        body = call["json"]
        self.assertEqual(body["sender"], {"email": "seguranca@exemplo.pt", "name": "Footprinting Helper"})
        self.assertEqual(body["to"], [{"email": "a@exemplo.pt"}, {"email": "b@exemplo.pt"}])
        self.assertIn("exemplo.pt", body["subject"])
        self.assertIn("exposição 40/100", body["textContent"])
        names = [a["name"] for a in body["attachment"]]
        self.assertEqual(names, ["r_detalhado_falhas.pdf", "r_detalhado_falhas.md.txt"])   # .md vai como .txt
        self.assertEqual(base64.b64decode(body["attachment"][0]["content"]), b"%PDF-1.4 teste")

    def test_error_mapping(self):
        for status, words in ((401, "Chave da API do Brevo inválida"), (402, "300 e-mails por dia"),
                              (429, "300 e-mails por dia"), (400, "remetente está verificado")):
            FakeClient.response = httpx.Response(status, json={"code": "x", "message": "detalhe"})
            with self.assertRaises(mailer.MailError) as ctx:
                mailer.send_report(BREVO, "a@exemplo.pt", RESULT, [])
            self.assertIn(words, str(ctx.exception))

    def test_missing_key(self):
        with self.assertRaisesRegex(mailer.MailError, "Chave da API do Brevo"):
            mailer.send_report({**BREVO, "api_key": ""}, "a@exemplo.pt", RESULT, [])
        self.assertEqual(FakeClient.calls, [])

    def test_sender_read_from_account_when_not_chosen(self):
        FakeClient.by_url = {mailer.BREVO_SENDERS_API: httpx.Response(200, json=SENDERS)}
        mailer.send_report({**BREVO, "sender": ""}, "a@exemplo.pt", RESULT, [])
        self.assertEqual([c["url"] for c in FakeClient.calls], [mailer.BREVO_SENDERS_API, mailer.BREVO_API])
        self.assertEqual(FakeClient.calls[-1]["json"]["sender"]["email"], "seguranca@exemplo.pt")   # o 1.º ativo

    def test_account_without_verified_sender(self):
        FakeClient.by_url = {mailer.BREVO_SENDERS_API: httpx.Response(200, json={"senders": [SENDERS["senders"][0]]})}
        with self.assertRaisesRegex(mailer.MailError, "nenhum remetente verificado"):
            mailer.send_report({**BREVO, "sender": ""}, "a@exemplo.pt", RESULT, [])
        with self.assertRaisesRegex(mailer.MailError, "A chave funciona, mas a conta"):
            mailer.test_brevo("xkeysib-teste")
        self.assertNotIn(mailer.BREVO_API, [c["url"] for c in FakeClient.calls])

    def test_connection_test(self):
        FakeClient.response = httpx.Response(200, json=SENDERS)
        res = mailer.test_brevo("xkeysib-teste")
        self.assertEqual(FakeClient.calls[-1]["url"], "https://api.brevo.com/v3/senders")
        self.assertEqual(res["senders"], ["seguranca@exemplo.pt", "ti@exemplo.pt"])
        self.assertEqual(res["sender"], "seguranca@exemplo.pt")
        self.assertIn("vai enviar como seguranca@exemplo.pt", res["message"])
        self.assertEqual(mailer.test_brevo("xkeysib-teste", "ti@exemplo.pt")["sender"], "ti@exemplo.pt")
        self.assertEqual(mailer.test_brevo("xkeysib-teste", "antigo@exemplo.pt")["sender"], "seguranca@exemplo.pt")
        FakeClient.response = httpx.Response(401, json={"message": "Key not found"})
        with self.assertRaisesRegex(mailer.MailError, "inválida"):
            mailer.test_brevo("errada")


class ModeAndSettings(unittest.TestCase):
    def test_smtp_mode_still_uses_smtp(self):
        with mock.patch("smtplib.SMTP") as smtp, mock.patch.object(httpx, "Client", side_effect=AssertionError):
            sent = mailer.send_report({"host": "smtp.exemplo.pt", "port": 587, "sender": "x@exemplo.pt",
                                       "security": "none"}, "a@exemplo.pt", RESULT, [])
        self.assertEqual(sent, ["a@exemplo.pt"])
        smtp.return_value.send_message.assert_called_once()
        self.assertEqual(mailer.mail_mode({}), "pessoal")
        self.assertEqual(mailer.mail_mode({"mode": "brevo"}), "brevo")

    def test_old_settings_file_loads_with_defaults(self):
        storage.SETTINGS_FILE.write_text('{"smtp": {"host": "smtp.velho.pt", "sender": "x@velho.pt"}}', encoding="utf-8")
        s = storage.load_settings()["smtp"]
        self.assertEqual((s["mode"], s["host"], s["api_key"], s["sender_name"]), ("pessoal", "smtp.velho.pt", "", ""))
        self.assertEqual(mailer.describe_sender(s), "smtp.velho.pt")
        self.assertIn("Brevo", mailer.describe_sender({"mode": "brevo", "api_key": "k"}))


class WebBrevo(unittest.TestCase):
    def test_test_endpoint_returns_verified_senders_and_saves_choice(self):
        from fastapi.testclient import TestClient
        from footprint.web.app import app
        client = TestClient(app, base_url="http://127.0.0.1")
        storage.save_settings({**storage.load_settings(), "smtp": {**storage.DEFAULT_SETTINGS["smtp"], **BREVO, "sender": ""}})
        FakeClient.calls, FakeClient.by_url = [], {}
        FakeClient.response = httpx.Response(200, json=SENDERS)
        with mock.patch.object(httpx, "Client", FakeClient):
            r = client.post("/api/settings/test-brevo", json={"api_key": "", "sender": "ti@exemplo.pt"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["sender"], len(r.json()["senders"])), ("ti@exemplo.pt", 2))
        self.assertEqual(FakeClient.calls[0]["headers"]["api-key"], "xkeysib-teste")   # chave guardada (campo mascarado)
        FakeClient.response = httpx.Response(401, json={"message": "Key not found"})
        with mock.patch.object(httpx, "Client", FakeClient):
            self.assertEqual(client.post("/api/settings/test-brevo", json={"api_key": "errada"}).status_code, 400)


class DesktopSelector(unittest.TestCase):
    def test_selector_shows_only_the_chosen_fields(self):
        from PySide6.QtWidgets import QApplication
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        window = desktop.MainWindow(qa)
        window.timer.stop()
        window.open_settings("E-mail", reload=True)
        try:
            self.assertEqual(window.mail_mode, "pessoal")
            self.assertTrue(window.smtp_panel.isVisibleTo(window.settings_dialog))
            self.assertFalse(window.brevo_panel.isVisibleTo(window.settings_dialog))
            window.mail_mode_buttons["brevo"].click()
            self.assertEqual(window.mail_mode, "brevo")
            self.assertFalse(window.smtp_panel.isVisibleTo(window.settings_dialog))
            self.assertTrue(window.brevo_panel.isVisibleTo(window.settings_dialog))
            self.assertIn("app.brevo.com/settings/keys/api", window.brevo_links.text())
            # Sem campo para escrever o remetente: vem da conta; a lista só aparece com mais de um.
            form = window.brevo_form
            self.assertFalse(form.isRowVisible(window.set_brevo_from))
            window.set_brevo_senders(["seguranca@exemplo.pt", "ti@exemplo.pt"], "ti@exemplo.pt")
            self.assertTrue(form.isRowVisible(window.set_brevo_from))
            self.assertIn("ti@exemplo.pt", window.brevo_sender.text())
            window.set_brevo_senders(["seguranca@exemplo.pt"], "seguranca@exemplo.pt")
            self.assertFalse(form.isRowVisible(window.set_brevo_from))
            self.assertIn("Vai enviar como seguranca@exemplo.pt", window.brevo_sender.text())
            window.set_brevo_key.setText("xkeysib-guardada")
            self.assertTrue(window.save_settings_form())
            smtp = storage.load_settings()["smtp"]
            self.assertEqual((smtp["mode"], smtp["api_key"], smtp["sender"]),
                             ("brevo", "xkeysib-guardada", "seguranca@exemplo.pt"))
            window.load_report_options()
            self.assertIn("Brevo", window.rep_smtp_hint.text())
            window.load_settings_form()          # ao reabrir, o remetente guardado volta a aparecer
            self.assertEqual(window.set_brevo_from.currentText(), "seguranca@exemplo.pt")
            window.mail_mode_buttons["pessoal"].click()
            self.assertTrue(window.save_settings_form())
            self.assertEqual(storage.load_settings()["smtp"]["mode"], "pessoal")
        finally:
            window.settings_dialog.close()
            window.close()


if __name__ == "__main__":
    unittest.main()
