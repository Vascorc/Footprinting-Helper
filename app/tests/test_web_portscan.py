"""Interface web: endpoints da análise de IP (varrimento de portas).

Uso:  python -m unittest tests.test_web_portscan -v   (a partir da pasta app/)
"""
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["FOOTPRINT_DATA"] = tempfile.mkdtemp(prefix="footprint-webporttest-")

from fastapi.testclient import TestClient  # noqa: E402

from footprint import storage  # noqa: E402
from footprint.web.app import app  # noqa: E402

CLIENT = TestClient(app, base_url="http://127.0.0.1")


def _free_tcp_server() -> tuple[socket.socket, int, threading.Event]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    port = s.getsockname()[1]
    stop = threading.Event()

    def serve():
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = s.accept()
                conn.close()
            except OSError:
                continue
    threading.Thread(target=serve, daemon=True).start()
    return s, port, stop


def _wait_job(job_id: str, timeout: float = 60.0) -> dict:   # o nmap real no Windows demora ~20 s
    end = time.time() + timeout
    while time.time() < end:
        job = next(j for j in CLIENT.get("/api/jobs").json() if j["id"] == job_id)
        if job["status"] != "a correr":
            return job
        time.sleep(0.05)
    raise AssertionError("job não terminou a tempo")


class Meta(unittest.TestCase):
    def test_meta_lists_presets_and_capabilities(self):
        r = CLIENT.get("/api/port-scan/meta")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn("conhecidas", body["presets"])
        self.assertIn("elevated", body["capabilities"])
        self.assertEqual(body["default_options"]["mode"], "furtivo")

    def test_ports_module_and_section_are_advertised(self):
        meta = CLIENT.get("/api/meta").json()
        self.assertIn("ports", meta["modules"])
        self.assertIn("ports", meta["report_sections"])


class Preview(unittest.TestCase):
    def test_preview_requires_at_least_one_ip(self):
        r = CLIENT.post("/api/port-scan/preview", json={"ips": "", "options": {}})
        self.assertEqual(r.status_code, 400)

    def test_preview_returns_command_without_running_anything(self):
        r = CLIENT.post("/api/port-scan/preview", json={"ips": "127.0.0.1, 127.0.0.2", "options": {"mode": "rajada"}})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn("127.0.0.1", body["command"])
        self.assertIn("127.0.0.2", body["command"])
        self.assertIn("-T4", body["command"])


class StartScan(unittest.TestCase):
    def test_requires_authorization(self):
        r = CLIENT.post("/api/port-scan", json={"ips": "127.0.0.1", "options": {}, "authorized": False})
        self.assertEqual(r.status_code, 400)

    def test_requires_at_least_one_ip(self):
        r = CLIENT.post("/api/port-scan", json={"ips": "", "options": {}, "authorized": True})
        self.assertEqual(r.status_code, 400)

    def test_runs_and_shows_up_in_jobs_and_portscans(self):
        sock, port, stop = _free_tcp_server()
        try:
            r = CLIENT.post("/api/port-scan", json={
                "ips": "127.0.0.1", "authorized": True,
                "options": {"preset": "personalizado", "custom_ports": str(port), "mode": "rajada"}})
            self.assertEqual(r.status_code, 200)
            job = _wait_job(r.json()["job_id"])
            self.assertEqual(job["status"], "concluida")
            self.assertIsNotNone(job["portscan_id"])

            saved = CLIENT.get(f"/api/portscans/{job['portscan_id']}").json()
            self.assertEqual(saved["targets"], ["127.0.0.1"])
            self.assertEqual({p["port"] for p in saved["result"]["hosts"][0]["ports"]}, {port})

            listed = CLIENT.get("/api/portscans").json()
            self.assertTrue(any(x["id"] == job["portscan_id"] for x in listed))

            self.assertTrue(CLIENT.delete(f"/api/portscans/{job['portscan_id']}").json()["deleted"])
            self.assertEqual(CLIENT.get(f"/api/portscans/{job['portscan_id']}").status_code, 404)
        finally:
            stop.set()
            sock.close()


class IpCandidates(unittest.TestCase):
    def test_collects_ips_from_a_saved_result(self):
        storage.save_result({
            "scan_id": "websiteteste1", "started_at": "-", "finished_at": "-", "targets": [
                {"target": "exemplo.pt", "host": "exemplo.pt",
                 "http": {"server_ips": ["9.9.9.9"]},
                 "dns": {"records": {"exemplo.pt": {"A": ["9.9.9.9", "8.8.8.8"]}}},
                 "tech": {"warnings": ["Ha um intermediário à frente do servidor (Cloudflare)."]}}]})
        r = CLIENT.get("/api/results/websiteteste1/ip-candidates")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(set(body["ips"]), {"9.9.9.9", "8.8.8.8"})
        self.assertTrue(body["notes"])

    def test_404_for_unknown_result(self):
        self.assertEqual(CLIENT.get("/api/results/isto-nao-existe/ip-candidates").status_code, 404)


class FlowsWithPortScan(unittest.TestCase):
    def test_save_and_load_flow_with_port_scan_options(self):
        r = CLIENT.put("/api/flows/teste-ip", json={"label": "Teste IP", "modules": ["http", "ports"],
                                                     "port_scan": {"enabled": True, "mode": "rajada", "preset": "top100"}})
        self.assertEqual(r.status_code, 200)
        flows = CLIENT.get("/api/meta").json()["flows"]
        self.assertTrue(flows["teste-ip"]["port_scan"]["enabled"])
        self.assertEqual(flows["teste-ip"]["port_scan"]["preset"], "top100")
        CLIENT.delete("/api/flows/teste-ip")


if __name__ == "__main__":
    unittest.main()


class VulnIntelSettings(unittest.TestCase):
    def test_token_is_masked_kept_and_notice_can_be_dismissed(self):
        r = CLIENT.put("/api/settings", json={"vuln_intel": {"cvedetails_token": "tok-123", "nvd_api_key": ""}})
        self.assertEqual(r.status_code, 200)
        self.assertNotEqual(r.json()["vuln_intel"]["cvedetails_token"], "tok-123")   # mascarado na API
        masked = r.json()["vuln_intel"]["cvedetails_token"]
        CLIENT.put("/api/settings", json={"vuln_intel": {"cvedetails_token": masked}})
        from footprint import storage
        self.assertEqual(storage.load_settings()["vuln_intel"]["cvedetails_token"], "tok-123")
        r = CLIENT.put("/api/settings", json={"dismiss_notice": "false_positives_download"})
        self.assertIn("false_positives_download", r.json()["dismissed_notices"])
        self.assertNotIn("bogus", CLIENT.put("/api/settings", json={"dismiss_notice": "bogus"}).json()["dismissed_notices"])
        meta = CLIENT.get("/api/meta").json()["vuln_help"]
        self.assertTrue(meta["docs"].startswith("https://www.cvedetails.com/"))
        self.assertTrue(meta["steps"])
