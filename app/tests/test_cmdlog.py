"""Outputs dos comandos: um .txt por comando, numa pasta por fase, dentro de <pasta-base>/command-output.

Uso:  python -m unittest tests.test_cmdlog -v   (a partir da pasta app/)
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))  # nunca escrever no app\data real
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from footprint import cmdlog, storage  # noqa: E402
from footprint.config import PortScanOptions  # noqa: E402
from footprint.engine import port_scan as ps  # noqa: E402


class CommandOutput(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="footprint-cmdlog-")
        s = storage.load_settings()
        self.old = s.get("output_dir", "")
        s["output_dir"] = self.tmp
        storage.save_settings(s)

    def tearDown(self):
        s = storage.load_settings()
        s["output_dir"] = self.old
        storage.save_settings(s)

    def test_base_dir_follows_settings_and_write_uses_phase_folder(self):
        self.assertEqual(cmdlog.base_dir(), Path(self.tmp) / "command-output")
        path = Path(cmdlog.write("port-scan", "nmap", "10.0.0.1", ["nmap", "-sV", "10.0.0.1"], "PORT STATE\n22/tcp open"))
        self.assertEqual(path.parent, Path(self.tmp) / "command-output" / "port-scan")
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[0], "O QUE FOI FEITO:")          # resumo curto no topo
        self.assertIn("COMANDO: nmap -sV 10.0.0.1", lines[:6])
        self.assertIn("22/tcp open", text)
        again = Path(cmdlog.write("port-scan", "nmap", "10.0.0.1", "x", "y"))
        self.assertNotEqual(path, again)   # nunca escreve por cima

    def test_scan_writes_ip_discovery_and_port_scan_files(self):
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        try:
            with mock.patch.object(ps, "nmap_path", return_value=None):
                result = asyncio.run(ps.scan_ips(["127.0.0.1"], PortScanOptions(preset="personalizado",
                                                                                custom_ports=str(port), mode="rajada")))
        finally:
            srv.close()
        phases = {Path(f).parent.name for f in result["output_files"]}
        self.assertEqual(phases, {"ip-discovery", "port-scan"})
        self.assertIn(f"{port}/tcp aberta", Path([f for f in result["output_files"] if "port-scan" in f][0]).read_text(encoding="utf-8"))

    def test_nmap_description_explains_mode_and_vulners(self):
        args = ["-p", "22,80", "-Pn", "-T2", "--scan-delay", "500ms", "-sV", "--script=vulners"]
        d = ps.describe_nmap(args, ["10.0.0.1"])
        self.assertIn("2 portas", d)
        self.assertIn("modo conservador", d)
        self.assertIn("vulners", d)

    def test_write_failure_never_raises(self):
        with mock.patch.object(cmdlog, "base_dir", side_effect=OSError("disco")):
            self.assertIsNone(cmdlog.write("dns", "x", "y", None, "z"))


if __name__ == "__main__":
    unittest.main()
