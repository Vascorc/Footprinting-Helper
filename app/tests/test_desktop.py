"""Teste de fumo da aplicacao de janela: abre-a sem ecra e percorre os separadores."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from PySide6.QtWidgets import QApplication
    HAVE_QT = True
except ImportError:  # sem Qt ou sem as bibliotecas de sistema
    HAVE_QT = False


@unittest.skipUnless(HAVE_QT, "PySide6 indisponivel neste sistema")
class DesktopSmoke(unittest.TestCase):
    def test_window_opens_with_all_tabs(self):
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        desktop.apply_theme(qa, False)
        window = desktop.MainWindow(qa)
        names = [window.tabs.tabText(i) for i in range(window.tabs.count())]
        self.assertEqual(names, ["Início", "Analisar", "Resultados", "Agendamento", "Fluxos de procura",
                                 "Analisar e-mail"])
        for i in range(window.tabs.count()):
            window.tabs.setCurrentIndex(i)
        self.assertGreaterEqual(len(window.flow_card_widgets), 4)   # fluxos de origem
        self.assertEqual(window.selected_flow(), "completo")         # o predefinido
        window.pick_flow("rapido")
        self.assertEqual(window.selected_flow(), "rapido")
        self.assertTrue(window.sched_days[0].isChecked())           # segunda
        self.assertEqual(window.sched_time.time().toString("HH:mm"), "20:00")
        window.toggle_theme()
        window.timer.stop()

    def test_account_menu_theme_and_settings_window(self):
        from footprint import storage
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        window = desktop.MainWindow(qa)
        window.timer.stop()
        for pref in ("light", "dark", "system"):
            window.set_theme(pref)
            self.assertEqual(storage.load_settings()["theme"], pref)
            self.assertTrue(window.account_menu.theme_buttons[pref].isChecked())
            self.assertTrue(next(c for c in window.theme_cards if c.key == pref).isChecked())
        window.toggle_account_menu()
        self.assertTrue(window.account_menu.isVisible())
        self.assertTrue(window.account_btn.isChecked())
        window.toggle_account_menu()
        self.assertFalse(window.account_menu.isVisible())
        self.assertFalse(window.account_btn.isChecked())
        window.open_settings("Vulnerabilidades")
        self.assertTrue(window.settings_dialog.isVisible())
        self.assertEqual(window.settings_nav.currentItem().text(), "Vulnerabilidades")
        window.set_org.setText("Org Teste")
        window.save_settings_form()
        self.assertIn("Org Teste", window.home_hello.text())
        self.assertEqual(window.account_btn.avatar.text(), "O")
        window.settings_dialog.close()

    def test_home_lists_saved_results(self):
        from footprint import storage
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        storage.save_result({"scan_id": "20260101-000000-home", "started_at": "2026-01-01T10:00:00",
                             "targets": [{"target": "exemplo.pt", "summary": {"exposure_score": 40, "counts":
                                          {"alta": 1, "media": 2, "baixa": 3}, "findings": []}}]})
        window = desktop.MainWindow(qa)
        window.timer.stop()
        window.refresh_home()
        rows = [window.home_results_box.itemAt(i).widget() for i in range(window.home_results_box.count())]
        self.assertTrue(any(isinstance(r, desktop.ClickableRow) for r in rows))
        window.home_target.setText("exemplo.pt")
        window.home_scan()                       # sem autorização não arranca
        self.assertIn("autorização", window.home_msg.text())

    def test_port_scan_intensities(self):
        from footprint.desktop.app import INTENSITIES, PortScanFieldSet, intensity_of
        QApplication.instance() or QApplication([])
        f = PortScanFieldSet()
        self.assertEqual(intensity_of(f.values()), "normal")       # o que o fluxo Completo usa
        for key in INTENSITIES:
            f.apply_intensity(key)
            self.assertEqual(intensity_of(f.values()), key)
            self.assertTrue(f.intensity_cards[key].isChecked())
            f.set_values(vars(f.values()))                       # ida e volta
            self.assertEqual(intensity_of(f.values()), key)
        f.max_rate.setValue(50)                                  # mexer numa opção torna-a personalizada
        self.assertIsNone(intensity_of(f.values()))
        self.assertFalse(any(c.isChecked() for c in f.intensity_cards.values()))
        self.assertTrue(f.custom.is_expanded())
        f.set_values({"spoof_ip": "10.0.0.9"})                   # red-team abre a sua secção
        self.assertTrue(f.red.is_expanded())

    def test_authorization_is_remembered_per_target(self):
        from footprint import storage
        from footprint.desktop.app import AuthCheck
        QApplication.instance() or QApplication([])
        s = storage.load_settings(); s["authorized_targets"] = []; storage.save_settings(s)
        a = AuthCheck()
        a.set_targets(["https://Lembrar.Exemplo.pt/x"])
        self.assertFalse(a.ok())
        a.box.setChecked(True)
        self.assertTrue(a.ok())
        a.remember()
        self.assertIn("lembrar.exemplo.pt", storage.load_settings()["authorized_targets"])
        b = AuthCheck()
        b.set_targets(["lembrar.exemplo.pt"])
        self.assertTrue(b.ok() and b.ask.isHidden())
        b.set_targets(["lembrar.exemplo.pt", "outro.exemplo.pt"])
        self.assertFalse(b.ok())

    def test_findings_filter_and_report_options_in_settings(self):
        from footprint import storage
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        v = desktop.FindingsView()
        v.set_findings([{"severity": "baixa", "area": "a", "text": "x"}, {"severity": "alta", "area": "b", "text": "y", "fix": "z"},
                        {"severity": "alta", "area": "c", "text": "w"}])
        self.assertEqual(v.findings[0]["severity"], "alta")    # alta primeiro
        v.set_filter("alta")
        self.assertEqual(v.visible_count(), 2)
        self.assertIn("Como corrigir", v.detail.text())
        self.assertFalse(v.filters["media"].isEnabled())
        window = desktop.MainWindow(qa)
        window.timer.stop()
        window.rep_formats["md"].setChecked(True)
        window.rep_mail.setChecked(True)
        window.rep_to.setText("")
        self.assertFalse(window.save_settings_form())             # pede o destinatário, inline
        window.rep_to.setText("seg@exemplo.pt")
        self.assertTrue(window.save_settings_form())
        rep = storage.load_settings()["report"]
        self.assertIn("md", rep["formats"])
        self.assertEqual(rep["email_to"], "seg@exemplo.pt")
        self.assertEqual(desktop.MainWindow.flow_key_for("Site da Loja!", {"site-da-loja"}), "site-da-loja-2")
        window.settings_dialog.close()

    def test_port_scan_fieldset_round_trips_options(self):
        from footprint.desktop.app import PortScanFieldSet
        QApplication.instance() or QApplication([])
        f = PortScanFieldSet()
        defaults = f.values()
        self.assertEqual(defaults.mode, "furtivo")
        self.assertTrue(defaults.randomize_hosts and defaults.service_version)
        f.set_values({"mode": "rajada", "preset": "personalizado", "custom_ports": "22,80", "os_detection": True,
                      "spoof_mac": "AA:BB:CC:DD:EE:FF", "decoys": ["RND:5", "ME"], "spoof_ip": "10.0.0.9",
                      "interface": "eth0"})
        v = f.values()
        self.assertEqual((v.mode, v.preset, v.custom_ports), ("rajada", "personalizado", "22,80"))
        self.assertTrue(v.os_detection)
        self.assertEqual(v.spoof_mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(v.decoys, ["RND:5", "ME"])
        self.assertEqual((v.spoof_ip, v.interface), ("10.0.0.9", "eth0"))
        self.assertFalse(f.custom_ports.isHidden())  # preset "personalizado" mostra a lista
        f.set_values({"preset": "conhecidas"})
        self.assertTrue(f.custom_ports.isHidden())

    def test_flow_editor_toggles_and_saves_port_scan_options(self):
        from footprint import storage
        from footprint.desktop import app as desktop
        qa = QApplication.instance() or QApplication([])
        window = desktop.MainWindow(qa)
        window.new_flow()
        window.flow_label.setText("Teste smoke ports")      # o identificador sai do nome
        window.flow_mods["ports"].setChecked(False)
        self.assertTrue(window.flow_ports_box.isHidden())
        window.flow_mods["ports"].setChecked(True)
        self.assertFalse(window.flow_ports_box.isHidden())
        window.flow_ports.set_values({"mode": "rajada", "preset": "top100"})
        window.save_flow()
        saved = storage.load_settings()["flows"]["teste-smoke-ports"]
        self.assertTrue(saved["port_scan"]["enabled"])
        self.assertEqual((saved["port_scan"]["mode"], saved["port_scan"]["preset"]), ("rajada", "top100"))
        window.timer.stop()


if __name__ == "__main__":
    unittest.main()
