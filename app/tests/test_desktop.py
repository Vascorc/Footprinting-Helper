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
        self.assertEqual(names, ["Analisar", "Fluxo de procura", "Agendamento", "Relatório", "Resultados",
                                 "Analisar e-mail", "Definições"])
        for i in range(window.tabs.count()):
            window.tabs.setCurrentIndex(i)
        self.assertGreaterEqual(window.scan_flow.count(), 4)       # fluxos de origem
        self.assertEqual(window.scan_flow.currentData(), "completo")  # o predefinido
        self.assertTrue(window.sched_days[0].isChecked())           # segunda
        self.assertEqual(window.sched_time.time().toString("HH:mm"), "20:00")
        window.toggle_theme()
        window.timer.stop()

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
        window.flow_key.setText("teste-smoke-ports")
        window.flow_label.setText("Teste")
        window.flow_mods["ports"].setChecked(False)
        self.assertFalse(window.flow_ports_box.isEnabled())
        window.flow_mods["ports"].setChecked(True)
        self.assertTrue(window.flow_ports_box.isEnabled())
        window.flow_ports.set_values({"mode": "rajada", "preset": "top100"})
        window.save_flow()
        saved = storage.load_settings()["flows"]["teste-smoke-ports"]
        self.assertTrue(saved["port_scan"]["enabled"])
        self.assertEqual((saved["port_scan"]["mode"], saved["port_scan"]["preset"]), ("rajada", "top100"))
        window.timer.stop()


if __name__ == "__main__":
    unittest.main()
