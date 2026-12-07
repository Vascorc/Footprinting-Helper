"""Etapa 3 (aulas 04 a 06): descoberta de hosts, técnicas de scanning, enumeração, vulnerabilidades NSE,
importação do Nessus/OpenVAS e o relatório da análise de IP. Tudo offline, com outputs reais do nmap como fixture."""
import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))  # nunca escrever no app\data real

from footprint.config import PortScanOptions  # noqa: E402
from footprint.engine import enumeration, port_scan as ps, scanner_import  # noqa: E402

NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -O --script=auditoria 10.1.1.15">
<host><status state="up" reason="arp-response"/>
<address addr="10.1.1.15" addrtype="ipv4"/><address addr="08:00:27:AA:BB:CC" addrtype="mac" vendor="Oracle VirtualBox"/>
<hostnames><hostname name="metasploitable" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="2.3.4"/>
<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)&#xa;drwxr-xr-x 2 0 65534 4096 Mar 17 2010 pub [NSE: writeable]"/>
<script id="ftp-vsftpd-backdoor" output="&#xa;  VULNERABLE:&#xa;  vsFTPd version 2.3.4 backdoor&#xa;    State: VULNERABLE (Exploitable)&#xa;    IDs:  BID:48539  CVE:CVE-2011-2523&#xa;      vsFTPd version 2.3.4 backdoor, this was reported on 2011-07-04.&#xa;    Disclosure date: 2011-07-03&#xa;    References:&#xa;      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-2523"/>
</port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="4.7p1"/>
<script id="ssh2-enum-algos" output="&#xa;  kex_algorithms: (4)&#xa;      diffie-hellman-group1-sha1&#xa;  encryption_algorithms: (2)&#xa;      aes128-cbc&#xa;      arcfour"/>
<script id="ssh-auth-methods" output="&#xa;  Supported authentication methods: &#xa;    publickey&#xa;    password"/>
</port>
<port protocol="tcp" portid="25"><state state="open" reason="syn-ack"/><service name="smtp" product="Postfix smtpd"/>
<script id="smtp-commands" output="metasploitable.localdomain, PIPELINING, SIZE 10240000, VRFY, ETRN, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME, DSN"/>
</port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="Apache httpd" version="2.2.8"/>
<script id="http-methods" output="&#xa;  Supported Methods: GET HEAD POST OPTIONS TRACE&#xa;  Potentially risky methods: TRACE"/>
<script id="http-enum" output="&#xa;  /tikiwiki/: Tikiwiki&#xa;  /test/: Test page&#xa;  /phpinfo.php: Possible information file&#xa;  /phpMyAdmin/: phpMyAdmin"/>
<script id="banner" output="Apache/2.2.8 (Ubuntu) DAV/2"/>
</port>
<port protocol="tcp" portid="139"><state state="open" reason="syn-ack"/><service name="netbios-ssn" product="Samba smbd" version="3.X - 4.X"/></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="netbios-ssn" product="Samba smbd" version="3.0.20-Debian"/></port>
<port protocol="udp" portid="161"><state state="open" reason="udp-response"/><service name="snmp" product="net-snmp"/>
<script id="snmp-sysdescr" output="Linux metasploitable 2.6.24-16-server #1 SMP i686"/>
</port>
</ports>
<os><osmatch name="Linux 2.6.9 - 2.6.33" accuracy="100"/></os>
<hostscript>
<script id="smb-os-discovery" output="&#xa;  OS: Unix (Samba 3.0.20-Debian)&#xa;  Computer name: metasploitable&#xa;  NetBIOS computer name: &#xa;  Domain name: localdomain&#xa;  FQDN: metasploitable.localdomain&#xa;  System time: 2026-12-07T06:12:01-05:00"/>
<script id="smb-security-mode" output="&#xa;  account_used: guest&#xa;  authentication_level: user&#xa;  challenge_response: supported&#xa;  message_signing: disabled (dangerous, but default)"/>
<script id="smb-protocols" output="&#xa;  dialects: &#xa;    NT LM 0.12 (SMBv1) [dangerous, but default]"/>
<script id="smb-enum-shares" output="&#xa;  account_used: &lt;blank&gt;&#xa;  \\\\10.1.1.15\\tmp: &#xa;    Type: STYPE_DISKTREE&#xa;    Comment: oh noes!&#xa;    Users: 1&#xa;    Max Users: &lt;unlimited&gt;&#xa;    Path: C:\\tmp&#xa;    Anonymous access: READ/WRITE"/>
<script id="smb-enum-users" output="&#xa;  METASPLOITABLE\\msfadmin (RID: 3000)&#xa;  METASPLOITABLE\\user (RID: 3002)"/>
<script id="smb-vuln-ms17-010" output="&#xa;  VULNERABLE:&#xa;  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)&#xa;    State: VULNERABLE&#xa;    IDs:  CVE:CVE-2017-0143&#xa;    Risk factor: HIGH&#xa;    References:&#xa;      https://technet.microsoft.com/en-us/library/security/ms17-010.aspx"/>
</hostscript>
<trace><hop ttl="1" ipaddr="10.1.1.15" rtt="0.30" host="metasploitable"/></trace>
</host>
<runstats><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""

NESSUS = """<?xml version="1.0" ?>
<NessusClientData_v2><Report name="vm">
<ReportHost name="10.1.1.15"><HostProperties><tag name="host-ip">10.1.1.15</tag><tag name="operating-system">Linux Kernel 2.6 on Ubuntu 8.04</tag></HostProperties>
<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="97833" pluginName="MS17-010: Security Update for Microsoft Windows SMB Server" pluginFamily="Windows">
<cvss3_base_score>8.1</cvss3_base_score><cve>CVE-2017-0144</cve><cve>CVE-2017-0143</cve>
<solution>Apply the MS17-010 patches.</solution><synopsis>The remote host is affected.</synopsis><exploit_available>true</exploit_available></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings"></ReportItem>
<ReportItem port="5432" svc_name="postgresql" protocol="tcp" severity="2" pluginID="1" pluginName="PostgreSQL Default Unpassworded Account" pluginFamily="Databases">
<cvss_base_score>5.0</cvss_base_score><solution>Set a password.</solution></ReportItem>
</ReportHost></Report></NessusClientData_v2>
"""

OPENVAS = """<?xml version="1.0"?>
<report id="r1"><report id="r1"><results>
<result id="a"><name>vsftpd Compromised Source Packages Backdoor Vulnerability</name><host>10.1.1.15<asset asset_id="x"/></host>
<port>21/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.103185"><name>vsftpd backdoor</name><family>Gain a shell remotely</family>
<cvss_base>9.8</cvss_base><tags>cvss_base_vector=AV:N/AC:L|summary=vsftpd has a backdoor|solution=Update vsftpd</tags>
<refs><ref type="cve" id="CVE-2011-2523"/><ref type="url" id="https://example.org/vsftpd"/></refs></nvt>
<threat>High</threat><severity>9.8</severity><description>Backdoor confirmed.</description></result>
<result id="b"><name>TCP timestamps</name><host>10.1.1.15</host><port>general/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.80091"><name>TCP timestamps</name><cvss_base>2.6</cvss_base><tags>solution=Disable</tags></nvt>
<threat>Low</threat><severity>2.6</severity></result>
</results></report></report>
"""


def parsed_scan() -> dict:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "out.xml"
        p.write_text(NMAP_XML, encoding="utf-8")
        return ps._parse_nmap_xml(p)


class Targets(unittest.TestCase):
    def test_cidr_and_ranges_expand(self):
        self.assertEqual(len(ps.expand_target("10.1.1.0/24")), 254)
        self.assertEqual(ps.expand_target("10.1.1.10-12"), ["10.1.1.10", "10.1.1.11", "10.1.1.12"])
        self.assertEqual(ps.expand_target("10.1.1.10-10.1.1.11"), ["10.1.1.10", "10.1.1.11"])
        self.assertIsNone(ps.expand_target("10.1.1.10"))
        self.assertIsNone(ps.expand_target("exemplo.pt"))
        with self.assertRaises(ps.PortScanError):
            ps.expand_target("10.0.0.0/16")

    def test_discovery_keeps_whole_network_but_port_scan_is_capped(self):
        ips, _w = asyncio.run(ps.normalize_targets(["10.1.1.0/24"], 5, discovery=True))
        self.assertEqual(len(ips), 254)
        ips, warnings = asyncio.run(ps.normalize_targets(["10.1.1.0/24"], 5))
        self.assertEqual(len(ips), 5)
        self.assertTrue(any("descoberta de hosts" in w for w in warnings))


class ScanTechniques(unittest.TestCase):
    def test_ping_sweep_uses_sn_and_probes_without_pn(self):
        args = ps.build_nmap_args(PortScanOptions(scan_type="ping"), ["10.1.1.0"], True)["args"]
        self.assertIn("-sn", args)
        self.assertIn("-PE", args)
        self.assertNotIn("-Pn", args)

    def test_inverse_flag_ack_and_idle_scans(self):
        for key, flag in (("null", "-sN"), ("fin", "-sF"), ("xmas", "-sX"), ("ack", "-sA")):
            self.assertIn(flag, ps.build_nmap_args(PortScanOptions(scan_type=key), ["10.1.1.15"], True)["args"])
            self.assertNotIn(flag, ps.build_nmap_args(PortScanOptions(scan_type=key), ["10.1.1.15"], False)["args"])
        args = ps.build_nmap_args(PortScanOptions(scan_type="idle", idle_zombie="10.1.1.9"), ["10.1.1.15"], True)["args"]
        self.assertEqual(args[args.index("-sI") + 1], "10.1.1.9")

    def test_traceroute_and_audit_scripts(self):
        built = ps.build_nmap_args(PortScanOptions(scripts="auditoria", traceroute=True, preset="enumeracao"),
                                   ["10.1.1.15"], True)
        script = next(a for a in built["args"] if a.startswith("--script="))
        for name in ("default", "vulners", "(vuln and safe)", "smb-enum-shares", "snmp-info", "ldap-rootdse",
                     "smtp-enum-users", "ftp-anon", "ike-version"):
            self.assertIn(name, script)
        self.assertNotIn("brute", script)
        self.assertIn("--traceroute", built["args"])
        self.assertIn("-sV", built["args"])
        self.assertIn("--script-timeout", built["args"])

    def test_enumeration_preset_has_udp_ports(self):
        self.assertIn(161, ps.PORT_PRESETS["enumeracao"]["udp_ports"])
        udp = ps._udp_variant(PortScanOptions(preset="enumeracao", protocol="ambos"))
        self.assertEqual(udp.preset, "personalizado")
        self.assertIn("161", udp.custom_ports)

    def test_vuln_all_warns_it_is_intrusive(self):
        built = ps.build_nmap_args(PortScanOptions(scripts="vuln-todos"), ["10.1.1.15"], True)
        self.assertTrue(any("intrusivos" in w for w in built["warnings"]))


class Enumeration(unittest.TestCase):
    def setUp(self):
        self.scan = parsed_scan()
        self.host = self.scan["hosts"][0]

    def test_xml_keeps_host_scripts_trace_and_vendor(self):
        self.assertEqual(self.host["vendor"], "Oracle VirtualBox")
        self.assertTrue(any(s["id"] == "smb-os-discovery" for s in self.host["host_scripts"]))
        self.assertEqual(self.host["trace"][0]["ip"], "10.1.1.15")

    def test_findings_cover_the_slides_protocols(self):
        enum = enumeration.analyze(self.scan)
        texts = " | ".join(f["text"] for f in enum["findings"])
        for needle in ("FTP aceita login anónimo", "SMBv1", "Assinatura SMB", "Partilhas acessíveis", "SNMP",
                       "VRFY", "TRACE", "algoritmos fracos", "Enumeração anónima"):
            self.assertIn(needle, texts)
        ident = enum["hosts"][0]["identity"]
        self.assertEqual(ident["Domínio"], "localdomain")
        self.assertIn("NetBIOS e SMB", enum["equivalents"])
        self.assertIn("enum4linux", " ".join(enum["equivalents"]["NetBIOS e SMB"]))

    def test_nse_vulns_are_parsed_and_injected_for_prioritisation(self):
        vulns = enumeration.parse_vuln_scripts(self.host)
        titles = {v["script"]: v for v in vulns}
        self.assertEqual(titles["ftp-vsftpd-backdoor"]["cves"], ["CVE-2011-2523"])
        self.assertEqual(titles["smb-vuln-ms17-010"]["risk"], "high")
        added = enumeration.inject_cves(self.scan)
        self.assertEqual(added, 2)
        p445 = next(p for p in self.host["ports"] if p["port"] == 445)
        self.assertEqual(p445["vulners"][0]["id"], "CVE-2017-0143")
        from footprint.engine import vuln_intel
        cves, _ = vuln_intel.collect(self.scan)
        self.assertIn("CVE-2011-2523", cves)


class Importers(unittest.TestCase):
    def _write(self, text, suffix):
        f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
        f.write(text)
        f.close()
        return f.name

    def test_nessus(self):
        imp = scanner_import.parse_file(self._write(NESSUS, ".nessus"))
        self.assertEqual(imp["format"], "nessus")
        ms17 = imp["items"][0]
        self.assertEqual(ms17["severity"], "critica")
        self.assertEqual(ms17["cvss"], 8.1)
        self.assertEqual(ms17["cves"], ["CVE-2017-0143", "CVE-2017-0144"])
        scan = scanner_import.to_scan(imp)
        self.assertEqual(scan["hosts"][0]["os_reported"], "Linux Kernel 2.6 on Ubuntu 8.04 (segundo o Nessus)")
        self.assertEqual(len(scanner_import.findings(imp)), 2)          # sem os informativos

    def test_openvas(self):
        imp = scanner_import.parse_file(self._write(OPENVAS, ".xml"))
        self.assertEqual(imp["format"], "openvas")
        first = scanner_import.findings(imp)[0]
        self.assertEqual(first["severity"], "critica")
        self.assertEqual(first["cves"], ["CVE-2011-2523"])
        self.assertEqual(first["port"], 21)
        self.assertEqual(first["solution"], "Update vsftpd")

    def test_merge_keeps_nmap_data_and_adds_cves(self):
        scan = parsed_scan()
        scanner_import.merge_into(scan, scanner_import.parse_file(self._write(NESSUS, ".nessus")))
        h = scan["hosts"][0]
        self.assertEqual(h["vendor"], "Oracle VirtualBox")
        p445 = next(p for p in h["ports"] if p["port"] == 445)
        self.assertIn("CVE-2017-0144", {e["id"] for e in p445["vulners"]})
        self.assertTrue(any(p["port"] == 5432 for p in h["ports"]))
        self.assertEqual(scan["imports"][0]["format"], "nessus")

    def test_rejects_unknown_files(self):
        with self.assertRaises(scanner_import.ImportErrorFormat):
            scanner_import.parse_file(self._write("hello", ".txt"))


class IpReport(unittest.TestCase):
    def test_report_has_every_phase(self):
        from footprint.reports import ip_report
        from footprint.reports.builder import render_markdown
        scan = parsed_scan()
        enumeration.inject_cves(scan)
        scan["enumeration"] = enumeration.analyze(scan)
        scan["targets"] = ["10.1.1.15"]
        scan["commands"] = [["nmap", "-sV", "-O", "10.1.1.15"]]
        f = tempfile.NamedTemporaryFile("w", suffix=".nessus", delete=False, encoding="utf-8")
        f.write(NESSUS)
        f.close()
        scanner_import.merge_into(scan, scanner_import.parse_file(f.name))
        record = {"id": "abc", "started_at": "2026-12-07T10:00:00", "targets": ["10.1.1.15"],
                  "options": {"scripts": "auditoria", "scan_type": "syn", "preset": "enumeracao"}, "result": scan}
        md = render_markdown(ip_report.as_result(record), {"level": "detalhado", "part": "falhas", "kind": "ip"})
        for heading in ("Resumo", "1. Âmbito e metodologia", "2. Descoberta de hosts", "3. Scanning de portas",
                        "4. Enumeração", "5. Identificação e análise de vulnerabilidades", "6. Plano de mitigação",
                        "7. Ferramentas e comandos usados"):
            self.assertIn(heading, md)
        self.assertIn("smb-vuln-ms17-010", md)
        self.assertIn("Resultados do Nessus", md)
        self.assertIn("enum4linux", md)
        with tempfile.TemporaryDirectory() as d:
            paths = ip_report.generate_ip_report(record, ["pdf", "html"], "Org", d)
            self.assertTrue(Path(paths["pdf"]).stat().st_size > 5000)
            self.assertIn("análise de IP", Path(paths["html"]).read_text(encoding="utf-8"))

    def test_discovery_report(self):
        from footprint.reports import ip_report
        from footprint.reports.builder import render_markdown
        record = {"id": "d1", "result": {"hosts": [{"ip": "10.1.1.15", "status": "up", "reason": "arp-response",
                                                     "mac": "08:00:27:AA:BB:CC", "ports": [], "os_guesses": []}],
                                          "discovery": {"requested": ["10.1.1.0/24"], "addresses": 254,
                                                        "hosts_up": ["10.1.1.15"]},
                                          "targets": ["10.1.1.15"], "commands": [["nmap", "-sn", "10.1.1.0/24"]]}}
        md = render_markdown(ip_report.as_result(record), {"level": "detalhado", "part": "falhas", "kind": "ip"})
        self.assertIn("1 anfitrião(ões) ativos em 254 endereços", md)


if __name__ == "__main__":
    unittest.main()
