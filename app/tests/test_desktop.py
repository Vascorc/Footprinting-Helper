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


if __name__ == "__main__":
    unittest.main()
