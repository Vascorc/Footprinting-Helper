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


class FakeRunner:
    """Substitui core.Runner nos testes: não chega a correr nenhum processo a sério."""

    def __init__(self, results, record=None):
        self.results = list(results)
        self.calls = record if record is not None else []

    def run(self, cmd, on_line, env_extra=None):
        self.calls.append(cmd)
        code, tail = self.results.pop(0) if self.results else (0, [])
        for line in tail:
            on_line(line)
        return code, tail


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

    def test_nmap_stage_is_in_plan_and_optional(self):
        base = [s.key for s in core.plan(core.Options(install_nmap=False))]
        full = [s.key for s in core.plan(core.Options(install_nmap=True))]
        self.assertNotIn("nmap", base)
        self.assertIn("nmap", full)

    def test_portscans_data_is_wiped_on_uninstall(self):
        self.assertIn("portscans", core.DATA_ITEMS)

    def test_install_nmap_skips_when_already_installed(self):
        with mock.patch.object(core, "_nmap_installed", return_value=True):
            runner = FakeRunner([(0, [])])
            self.assertIsNone(core.install_nmap(runner, lambda l: None))
            self.assertEqual(runner.calls, [])  # não corre comando nenhum

    def test_install_nmap_windows_without_winget(self):
        with mock.patch.object(core, "_nmap_installed", return_value=False), \
             mock.patch.object(core, "IS_WIN", True), mock.patch.object(core, "IS_MAC", False), \
             mock.patch.object(core.shutil, "which", return_value=None):
            msg = core.install_nmap(FakeRunner([]), lambda l: None)
        self.assertIn("nmap.org", msg)

    def test_install_nmap_windows_with_winget_succeeds(self):
        calls = []

        def fake_nmap_installed():
            return len(calls) >= 1   # só fica "instalado" depois do pacote (não há "Npcap" no winget)

        with mock.patch.object(core, "_nmap_installed", side_effect=fake_nmap_installed), \
             mock.patch.object(core, "IS_WIN", True), mock.patch.object(core, "IS_MAC", False), \
             mock.patch.object(core.shutil, "which", side_effect=lambda b: "/usr/bin/winget" if b == "winget" else None):
            runner = FakeRunner([(0, [])], record=calls)
            msg = core.install_nmap(runner, lambda l: None)
        self.assertIsNone(msg)
        self.assertEqual(len(calls), 1)
        self.assertIn("Insecure.Nmap", calls[0])
        self.assertNotIn("Insecure.Npcap", calls[0])  # esse pacote não existe no winget

    def test_install_nmap_windows_winget_fails_reports_error(self):
        with mock.patch.object(core, "_nmap_installed", return_value=False), \
             mock.patch.object(core, "IS_WIN", True), mock.patch.object(core, "IS_MAC", False), \
             mock.patch.object(core.shutil, "which", side_effect=lambda b: "/usr/bin/winget" if b == "winget" else None):
            msg = core.install_nmap(FakeRunner([(1, ["erro"])]), lambda l: None)
        self.assertIn("nmap.org", msg)

    def test_install_nmap_macos_without_brew(self):
        with mock.patch.object(core, "_nmap_installed", return_value=False), \
             mock.patch.object(core, "IS_WIN", False), mock.patch.object(core, "IS_MAC", True), \
             mock.patch.object(core.shutil, "which", return_value=None):
            msg = core.install_nmap(FakeRunner([]), lambda l: None)
        self.assertIn("brew", msg)

    def test_install_nmap_linux_falls_back_to_manual_instructions_on_failure(self):
        with mock.patch.object(core, "_nmap_installed", return_value=False), \
             mock.patch.object(core, "IS_WIN", False), mock.patch.object(core, "IS_MAC", False), \
             mock.patch.object(core.shutil, "which", side_effect=lambda b: "/usr/bin/apt-get" if b == "apt-get" else None):
            msg = core.install_nmap(FakeRunner([(1, ["Permission denied"])]), lambda l: None)
        self.assertIn("sudo apt install nmap", msg)

    def test_install_nmap_linux_no_known_manager(self):
        with mock.patch.object(core, "_nmap_installed", return_value=False), \
             mock.patch.object(core, "IS_WIN", False), mock.patch.object(core, "IS_MAC", False), \
             mock.patch.object(core.shutil, "which", return_value=None):
            msg = core.install_nmap(FakeRunner([]), lambda l: None)
        self.assertIn("gestor de pacotes", msg)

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

    def test_uninstall_retries_and_kills_processes_when_venv_is_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._fake_install(Path(tmp))
            attempts = {"n": 0}

            def flaky_rmtree(path):
                attempts["n"] += 1
                if attempts["n"] < 3:
                    raise OSError("[WinError 5] Acesso negado")
                import shutil as real_shutil
                real_shutil.rmtree(path)

            with mock.patch.multiple(core, APP=app, VENV=app / ".venv", IS_WIN=False, IS_MAC=False), \
                 mock.patch("pathlib.Path.home", return_value=Path(tmp) / "home"), \
                 mock.patch.object(core, "_rmtree", side_effect=flaky_rmtree), \
                 mock.patch.object(core, "_running_pids_under", return_value=[4242]) as pids_mock, \
                 mock.patch.object(core, "_kill_pids") as kill_mock, \
                 mock.patch.object(core.time, "sleep"):
                removed, warnings = core.uninstall()
            self.assertEqual(warnings, [])
            self.assertFalse((app / ".venv").exists())
            self.assertGreaterEqual(pids_mock.call_count, 1)
            kill_mock.assert_called_with([4242], mock.ANY)

    def test_uninstall_gives_up_after_retries_with_actionable_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._fake_install(Path(tmp))
            with mock.patch.multiple(core, APP=app, VENV=app / ".venv", IS_WIN=False, IS_MAC=False), \
                 mock.patch("pathlib.Path.home", return_value=Path(tmp) / "home"), \
                 mock.patch.object(core, "_rmtree", side_effect=OSError("[WinError 5] Acesso negado")), \
                 mock.patch.object(core, "_running_pids_under", return_value=[]), \
                 mock.patch.object(core.time, "sleep"):
                removed, warnings = core.uninstall()
            self.assertTrue(any("bandeja do sistema" in w for w in warnings))
            self.assertTrue((app / ".venv").exists())

    def test_python_version_is_supported(self):
        self.assertGreaterEqual(sys.version_info[:2], (3, 10))


if __name__ == "__main__":
    unittest.main()


class VenvProbe(unittest.TestCase):
    def test_probe_passes_on_a_healthy_interpreter(self):
        import subprocess
        import installer.core as core
        r = subprocess.run([sys.executable, "-c", core.VENV_PROBE], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
