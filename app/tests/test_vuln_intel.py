"""Testes da priorização de vulnerabilidades (vulners + EPSS + CISA KEV + NVD), sem rede.

Uso:  python -m unittest tests.test_vuln_intel -v   (a partir da pasta app/)
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))  # nunca escrever no app\data real
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from footprint.config import PortScanOptions  # noqa: E402
from footprint.engine import port_scan as ps  # noqa: E402
from footprint.engine import vuln_intel as vi  # noqa: E402
from footprint.engine.scan import summarize  # noqa: E402
from footprint.reports import builder  # noqa: E402

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="7.4"><cpe>cpe:/a:openbsd:openssh:7.4</cpe></service>
  <script id="vulners" output="cpe:/a:openbsd:openssh:7.4: ...">
    <table key="cpe:/a:openbsd:openssh:7.4">
      <table><elem key="id">CVE-2023-38408</elem><elem key="cvss">9.8</elem><elem key="type">cve</elem><elem key="is_exploit">false</elem></table>
      <table><elem key="id">EDB-ID:45233</elem><elem key="cvss">5.3</elem><elem key="type">exploitdb</elem><elem key="is_exploit">true</elem></table>
      <table><elem key="id">CVE-2018-15473</elem><elem key="cvss">5.3</elem><elem key="type">cve</elem><elem key="is_exploit">false</elem></table>
      <table><elem key="id">CVE-2019-6110</elem><elem key="cvss">4.0</elem><elem key="type">cve</elem><elem key="is_exploit">false</elem></table>
    </table>
  </script></port></ports></host></nmaprun>"""

NVD = {
    "CVE-2023-38408": {"id": "CVE-2023-38408", "descriptions": [{"lang": "en", "value": "ssh-agent RCE"}],
                       "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                           "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8,
                           "attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE",
                           "userInteraction": "NONE"}, "exploitabilityScore": 3.9}]},
                       "references": [{"url": "https://packetstormsecurity.com/files/173661", "tags": ["Exploit"]},
                                      {"url": "https://github.com/openbsd/src/commit/7bc29a9", "tags": ["Patch"]}]},
    "CVE-2018-15473": {"id": "CVE-2018-15473", "descriptions": [{"lang": "en", "value": "user enumeration"}],
                       "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                           "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "baseScore": 5.3,
                           "attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE",
                           "userInteraction": "NONE"}, "exploitabilityScore": 3.9}]},
                       "references": []},
}


def handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if url.startswith(vi.EPSS_URL):
        ids = request.url.params["cve"].split(",")
        scores = {"CVE-2023-38408": 0.62, "CVE-2018-15473": 0.004, "CVE-2019-6110": 0.002}
        return httpx.Response(200, json={"data": [{"cve": c, "epss": str(scores.get(c, 0)), "percentile": "0.9"} for c in ids]})
    if url.startswith(vi.KEV_URL):
        return httpx.Response(200, json={"vulnerabilities": [
            {"cveID": "CVE-2018-15473", "dateAdded": "2025-01-01", "dueDate": "2025-01-22",
             "requiredAction": "Apply mitigations per vendor instructions.", "knownRansomwareCampaignUse": "Unknown"}]})
    if url.startswith(vi.NVD_URL):
        cve = NVD.get(request.url.params["cveId"])
        return httpx.Response(200, json={"vulnerabilities": [{"cve": cve}] if cve else []})
    return httpx.Response(404)


def parsed_scan() -> dict:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "out.xml"
        p.write_text(NMAP_XML, encoding="utf-8")
        return ps._parse_nmap_xml(p)


def run_analyze(scan: dict) -> dict:
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await vi.analyze(scan, settings={"nvd_api_key": "", "cvedetails_token": ""}, client=client)
    with tempfile.TemporaryDirectory() as d, mock.patch.object(vi, "KEV_CACHE", Path(d) / "kev.json"), \
            mock.patch.object(vi, "CACHE_DIR", Path(d)), mock.patch.object(vi.asyncio, "sleep", new=mock.AsyncMock()):
        return asyncio.run(go())


class VulnersParsing(unittest.TestCase):
    def test_xml_tables_give_cves_exploits_and_cpe(self):
        port = parsed_scan()["hosts"][0]["ports"][0]
        self.assertEqual(port["cpe"], ["cpe:/a:openbsd:openssh:7.4"])
        ids = {e["id"]: e for e in port["vulners"]}
        self.assertEqual(ids["CVE-2023-38408"]["cvss"], 9.8)
        self.assertTrue(ids["EDB-ID:45233"]["is_exploit"])
        self.assertEqual(ids["EDB-ID:45233"]["url"], "https://vulners.com/exploitdb/EDB-ID:45233")

    def test_text_output_fallback(self):
        el = ET.fromstring('<script id="vulners" output="&#xa;  cpe:/a:apache:http_server:2.4.49: &#xa;'
                           '    \tCVE-2021-41773\t7.5\thttps://vulners.com/cve/CVE-2021-41773\t*EXPLOIT*&#xa;'
                           '    \tPACKETSTORM:164418\t7.5\thttps://vulners.com/packetstorm/PACKETSTORM:164418\t*EXPLOIT*"/>')
        entries = ps._parse_vulners_script(el)
        self.assertEqual([e["id"] for e in entries], ["CVE-2021-41773", "PACKETSTORM:164418"])
        self.assertTrue(all(e["is_exploit"] for e in entries))
        self.assertEqual(entries[0]["cpe"], "cpe:/a:apache:http_server:2.4.49")

    def test_vulners_script_forces_version_detection(self):
        built = ps.build_nmap_args(PortScanOptions(scripts="vulners", service_version=False), ["10.0.0.9"], elevated=False)
        self.assertIn("-sV", built["args"])
        self.assertIn("--script=vulners", built["args"])


class Prioritization(unittest.TestCase):
    def test_kev_is_top_priority_even_with_low_cvss(self):
        self.assertEqual(vi.prioritize({"cvss": 5.3, "kev": {"dueDate": "x"}})["priority"], 1)

    def test_easy_critical_without_exploit_is_p2_and_unknown_low_is_p4(self):
        easy = {"cvss": 9.8, "attack_vector": "NETWORK", "attack_complexity": "LOW", "privileges": "NONE",
                "user_interaction": "NONE"}
        self.assertEqual(vi.prioritize(easy)["priority"], 2)
        self.assertEqual(vi.prioritize(easy)["ease"], "fácil")
        self.assertEqual(vi.prioritize({"cvss": 4.0})["priority"], 4)

    def test_risk_score_is_on_the_cvss_scale(self):
        low = vi.prioritize({"cvss": 4.0})["risk_score"]
        top = vi.prioritize({"cvss": 9.8, "kev": {"x": 1}, "epss": {"epss": 0.9}})["risk_score"]
        self.assertEqual(low, 4.0)
        self.assertEqual(top, 10.0)
        self.assertGreater(vi.prioritize({"cvss": 7.5, "epss": {"epss": 0.5}})["risk_score"], 7.5)

    def test_has_vulns_detects_site_and_portscan_results(self):
        self.assertFalse(vi.has_vulns({"targets": ["1.2.3.4"], "hosts": []}))
        self.assertTrue(vi.has_vulns({"vulns": {"vulns": [{"cve": "CVE-1"}]}}))
        self.assertTrue(vi.has_vulns({"targets": [{"ports": {"vulns": {"vulns": [{"cve": "CVE-1"}]}}}]}))

    def test_epss_raises_priority(self):
        self.assertEqual(vi.prioritize({"cvss": 6.0, "epss": {"epss": 0.2}})["priority"], 2)
        self.assertEqual(vi.prioritize({"cvss": 6.0, "epss": {"epss": 0.02}})["priority"], 3)


class Enrichment(unittest.TestCase):
    def test_analyze_orders_by_priority_and_collects_links(self):
        out = run_analyze(parsed_scan())
        order = [v["cve"] for v in out["vulns"]]
        self.assertEqual(order[:2], ["CVE-2018-15473", "CVE-2023-38408"])  # ambos P1: KEV / exploit+CVSS 9.8
        top = next(v for v in out["vulns"] if v["cve"] == "CVE-2023-38408")
        self.assertEqual(top["priority"], 1)
        self.assertEqual(top["patch_refs"], ["https://github.com/openbsd/src/commit/7bc29a9"])
        self.assertEqual(top["exploit_refs"], ["https://packetstormsecurity.com/files/173661"])
        self.assertEqual(top["links"]["cvedetails"], "https://www.cvedetails.com/cve/CVE-2023-38408/")
        self.assertIn("Apply mitigations", next(v for v in out["vulns"] if v["cve"] == "CVE-2018-15473")["mitigation"])
        self.assertEqual(out["vulns"][-1]["cve"], "CVE-2019-6110")
        self.assertEqual(out["exploit_services"][0]["exploits"][0]["source"], "Exploit-DB")

    def test_source_failures_become_warnings(self):
        def broken(request):
            return httpx.Response(500)

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(broken)) as client:
                return await vi.analyze(parsed_scan(), settings={"nvd_limit": 1}, client=client)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(vi, "KEV_CACHE", Path(d) / "kev.json"):
            out = asyncio.run(go())
        self.assertEqual(len(out["vulns"]), 3)
        self.assertTrue(any("EPSS" in w for w in out["warnings"]))
        self.assertTrue(any("KEV" in w for w in out["warnings"]))

    def test_no_vulners_output_returns_none(self):
        self.assertIsNone(asyncio.run(vi.analyze({"hosts": [{"ip": "1.1.1.1", "ports": []}]})))


class ReportAndSummary(unittest.TestCase):
    def setUp(self):
        scan = parsed_scan()
        scan["vulns"] = run_analyze(scan)
        scan.update(engine="nmap", targets=["10.0.0.9"], options={"mode": "furtivo"})
        self.target = {"target": "exemplo.pt", "url": "https://exemplo.pt", "ports": scan, "errors": {}}
        self.target["summary"] = summarize(self.target)
        self.result = {"scan_id": "t1", "targets": [self.target], "config": {}}

    def test_summary_lists_vulns_first_with_links_and_fix(self):
        first = self.target["summary"]["findings"][0]
        self.assertEqual(first["area"], "Vulnerabilidades")
        self.assertIn("https://nvd.nist.gov/vuln/detail/", first["text"])
        self.assertTrue(first["fix"])

    def test_reports_have_clickable_links(self):
        opts = {"sections": ["resumo", "ports", "vulns"]}
        html = builder.render_html(self.result, opts)
        self.assertIn("href='https://www.cvedetails.com/cve/CVE-2023-38408/'", html)
        self.assertIn("Plano de remediação", html)
        self.assertIn("Risco (0-10)", html)
        self.assertNotIn("falsos positivos", html)   # o aviso é mostrado ao descarregar, não no relatório
        md = builder.render_markdown(self.result, opts)
        self.assertIn("[Correção 1](https://github.com/openbsd/src/commit/7bc29a9)", md)
        with tempfile.TemporaryDirectory() as d:
            builder.render_pdf(self.result, opts, Path(d) / "r.pdf")
            self.assertGreater((Path(d) / "r.pdf").stat().st_size, 1000)
        self.assertIn("vulns", json.loads(builder.render_json(self.result, opts))["targets"][0]["ports"])


if __name__ == "__main__":
    unittest.main()
