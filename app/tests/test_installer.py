"""Testes do instalador gráfico (a parte sem janela)."""
import base64
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "installer"))
import core  # noqa: E402


class InstallerTests(unittest.TestCase):
    def test_plan_weights_positive(self):
        for js in (False, True):
            stages = core.plan(core.Options(js_support=js))
            self.assertTrue(all(s.weight > 0 for s in stages))

    def test_js_stage_optional(self):
        base = [s.key for s in core.plan(core.Options(js_support=False))]
        full = [s.key for s in core.plan(core.Options(js_support=True))]
        self.assertGreater(len(full), len(base))

    def test_pip_status(self):
        self.assertEqual(core.pip_status("Collecting httpx>=0.27"), "A obter httpx")
        self.assertIn("A descarregar", core.pip_status("Downloading PySide6_Essentials-6.8-py3-none-any.whl (50.1 MB)"))
        self.assertIn("pacotes", core.pip_status("Installing collected packages: a, b"))
        self.assertIsNone(core.pip_status("ruído qualquer"))

    def test_friendly_error(self):
        self.assertIn("Internet", core.friendly_error(["ProxyError: x"], "A instalação"))
        self.assertIn("python3-venv", core.friendly_error(["ensurepip is not available"], "X"))
        self.assertIn("disco", core.friendly_error(["No space left on device"], "X"))
        self.assertIn("detalhes", core.friendly_error(["???"], "X"))

    def test_desktop_entry(self):
        t = core.desktop_entry_text("/a b/py", "/a b", "/a b/i.png")
        self.assertIn("Terminal=false", t)
        self.assertIn('Exec="/a b/py" -m footprint gui', t)

    def test_windows_script_quotes_and_encoding(self):
        s = core.windows_shortcut_script("C:\\O'Neil\\pythonw.exe", "C:\\x", "C:\\x\\app.ico", True, True)
        self.assertIn("'C:\\O''Neil\\pythonw.exe'", s)
        self.assertEqual(s.count("Make ("), 2)
        enc = core.powershell_encoded(s)
        self.assertEqual(base64.b64decode(enc).decode("utf-16-le"), s)

    def _fake_install(self, root: Path) -> Path:
        app = root / "app"
        (app / ".venv" / "Lib").mkdir(parents=True)
        (app / ".venv" / "Lib" / "x.py").write_text("x")
        (app / "footprint").mkdir()
        (app / "footprint" / "codigo.py").write_text("codigo")
        (app / "x.egg-info").mkdir()
        data = app / "data"
        for sub in ("results", "reports", "ui"):
            (data / sub).mkdir(parents=True)
            (data / sub / "a.json").write_text("{}")
        (data / "settings.json").write_text('{"smtp": {"password": "segredo"}}')
        return app

    def test_uninstall_wipes_all_user_data_but_keeps_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._fake_install(Path(tmp))
            with mock.patch.multiple(core, APP=app, VENV=app / ".venv", IS_WIN=False, IS_MAC=False),                     mock.patch.dict(os.environ, {}, clear=False), mock.patch("pathlib.Path.home", return_value=Path(tmp) / "home"):
                os.environ.pop("FOOTPRINT_DATA", None)
                removed, warnings = core.uninstall()
            self.assertEqual(warnings, [])
            self.assertFalse((app / "data").exists())
            self.assertFalse((app / ".venv").exists())
            self.assertFalse((app / "x.egg-info").exists())
            self.assertTrue((app / "footprint" / "codigo.py").exists())

    def test_uninstall_wipes_custom_data_dir_items_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._fake_install(Path(tmp))
            custom = Path(tmp) / "meus-dados"
            (custom / "results").mkdir(parents=True)
            (custom / "settings.json").write_text("{}")
            (custom / "outra-coisa.txt").write_text("nao e da app")
            with mock.patch.multiple(core, APP=app, VENV=app / ".venv", IS_WIN=False, IS_MAC=False),                     mock.patch.dict(os.environ, {"FOOTPRINT_DATA": str(custom)}), mock.patch("pathlib.Path.home", return_value=Path(tmp) / "home"):
                _, warnings = core.uninstall()
            self.assertEqual(warnings, [])
            self.assertFalse((custom / "results").exists())
            self.assertFalse((custom / "settings.json").exists())
            self.assertTrue((custom / "outra-coisa.txt").exists())

    def test_uninstall_keep_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._fake_install(Path(tmp))
            with mock.patch.multiple(core, APP=app, VENV=app / ".venv", IS_WIN=False, IS_MAC=False),                     mock.patch("pathlib.Path.home", return_value=Path(tmp) / "home"):
                core.uninstall(remove_data=False)
            self.assertTrue((app / "data" / "settings.json").exists())

    def test_python_version_is_supported(self):
        self.assertGreaterEqual(sys.version_info[:2], (3, 10))


if __name__ == "__main__":
    unittest.main()
