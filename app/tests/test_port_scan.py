"""Varrimento de portas: testes offline/locais (sem precisar do nmap instalado).

Uso:  python -m unittest tests.test_port_scan -v   (a partir da pasta app/)
"""
import asyncio
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-porttest-"))

from footprint.config import PortScanOptions, ScanConfig  # noqa: E402
from footprint.engine import port_scan as ps  # noqa: E402
from footprint.engine.scan import _collect_target_ips  # noqa: E402


def run(coro):
    return asyncio.run(coro)


class TcpServer:
    """Um servidor TCP mínimo em 127.0.0.1, para o scanner interno ter algo real para encontrar."""

    def __init__(self, http_like: bool = False, port: int = 0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.http_like = http_like
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            try:
                conn.recv(256)
                if self.http_like:
                    conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TestHTTP/1.2.3\r\n\r\n<html></html>")
            except OSError:
                pass
            conn.close()

    def close(self):
        self._stop = True
        self.sock.close()


class PortParsing(unittest.TestCase):
    def test_parse_simple_list_and_ranges(self):
        self.assertEqual(ps.parse_port_spec("22,80,8000-8003"), [22, 80, 8000, 8001, 8002, 8003])

    def test_rejects_bad_syntax(self):
        with self.assertRaises(ps.PortScanError):
            ps.parse_port_spec("abc")
        with self.assertRaises(ps.PortScanError):
            ps.parse_port_spec("70000")
        with self.assertRaises(ps.PortScanError):
            ps.parse_port_spec("")

    def test_rejects_too_many_ports(self):
        with self.assertRaises(ps.PortScanError):
            ps.parse_port_spec("1-65535")
        with self.assertRaises(ps.PortScanError):
            ps.parse_port_spec(f"1-{ps.MAX_PORTS_CUSTOM + 500}")


class Presets(unittest.TestCase):
    def test_known_services_preset_has_common_ports(self):
        resolved = ps.resolve_ports("conhecidas", "", "tcp")
        self.assertIn(22, resolved.fallback_ports)
        self.assertIn(80, resolved.fallback_ports)
        self.assertIn(443, resolved.fallback_ports)
        self.assertIn(3389, resolved.fallback_ports)
        self.assertEqual(resolved.nmap_args[0], "-p")

    def test_top_n_presets_use_top_ports_flag_for_nmap(self):
        r100 = ps.resolve_ports("top100", "", "tcp")
        self.assertEqual(r100.nmap_args, ["--top-ports", "100"])
        self.assertEqual(len(r100.fallback_ports), 100)

    def test_all_ports_preset_is_capped_for_fallback(self):
        r = ps.resolve_ports("todas", "", "tcp")
        self.assertEqual(r.nmap_args, ["-p-"])
        self.assertLessEqual(len(r.fallback_ports), ps.FALLBACK_MAX_PORTS)
        self.assertTrue(r.warnings)

    def test_custom_preset_requires_ports(self):
        with self.assertRaises(ps.PortScanError):
            ps.resolve_ports("personalizado", "", "tcp")
        r = ps.resolve_ports("personalizado", "22, 80", "tcp")
        self.assertEqual(r.fallback_ports, [22, 80])

    def test_udp_preset_marks_protocol(self):
        r = ps.resolve_ports("udp-comuns", "", "tcp")
        self.assertEqual(r.protocol, "udp")

    def test_unknown_preset_rejected(self):
        with self.assertRaises(ps.PortScanError):
            ps.resolve_ports("isto-nao-existe", "", "tcp")


class BuildCommand(unittest.TestCase):
    def test_mode_drives_timing_when_no_override(self):
        # O 'mode' só decide o perfil de tempo; o preset de portas é um campo à parte (a GUI é que sugere
        # "top1000" ao mudar para rajada — ver MODE_DEFAULTS), por isso aqui as duas opções usam o mesmo preset.
        furtivo = ps.build_nmap_args(PortScanOptions(mode="furtivo"), ["1.2.3.4"], elevated=True)
        rajada = ps.build_nmap_args(PortScanOptions(mode="rajada"), ["1.2.3.4"], elevated=True)
        self.assertIn("-T2", furtivo["args"])
        self.assertIn("-T4", rajada["args"])

    def test_furtivo_always_spaces_probes_and_rajada_does_not(self):
        furtivo = ps.build_nmap_args(PortScanOptions(mode="furtivo"), ["1.2.3.4"], elevated=True)["args"]
        rajada = ps.build_nmap_args(PortScanOptions(mode="rajada"), ["1.2.3.4"], elevated=True)["args"]
        self.assertEqual(furtivo[furtivo.index("--scan-delay") + 1], f"{ps.FURTIVO_SCAN_DELAY_MS}ms")
        self.assertIn("--max-parallelism", furtivo)
        self.assertNotIn("--scan-delay", rajada)
        custom = ps.build_nmap_args(PortScanOptions(mode="furtivo", scan_delay_ms=1500), ["1.2.3.4"], elevated=True)["args"]
        self.assertEqual(custom[custom.index("--scan-delay") + 1], "1500ms")

    def test_mode_defaults_table_matches_rajada_being_the_nmap_default_port_set(self):
        self.assertEqual(ps.MODE_DEFAULTS["furtivo"], {"preset": "conhecidas", "timing": "T2"})
        self.assertEqual(ps.MODE_DEFAULTS["rajada"], {"preset": "top1000", "timing": "T4"})

    def test_explicit_timing_override_wins(self):
        built = ps.build_nmap_args(PortScanOptions(mode="furtivo", timing_override="T5"), ["1.2.3.4"], elevated=True)
        self.assertIn("-T5", built["args"])
        self.assertNotIn("-T2", built["args"])

    def test_auto_scan_type_adds_no_explicit_s_flag(self):
        built = ps.build_nmap_args(PortScanOptions(scan_type="auto"), ["1.2.3.4"], elevated=True)
        self.assertFalse(any(a in ("-sS", "-sT") for a in built["args"]))

    def test_raw_packet_features_dropped_without_privileges(self):
        o = PortScanOptions(scan_type="syn", os_detection=True, spoof_mac="random", decoys=["RND:5"],
                            fragment_packets=True, spoof_ip="10.0.0.9")
        built = ps.build_nmap_args(o, ["1.2.3.4"], elevated=False)
        for flag in ("-sS", "-O", "--spoof-mac", "-D", "-f", "-S"):
            self.assertNotIn(flag, built["args"])
        self.assertTrue(built["warnings"])
        self.assertIn("administrador", built["warnings"][-1])

    def test_raw_packet_features_kept_with_privileges(self):
        o = PortScanOptions(scan_type="syn", os_detection=True, spoof_mac="AA:BB:CC:DD:EE:FF", decoys=["RND:3", "ME"],
                            fragment_packets=True, spoof_ip="10.0.0.9", interface="eth0", source_port=53)
        built = ps.build_nmap_args(o, ["1.2.3.4"], elevated=True)
        for flag in ("-sS", "-O", "--spoof-mac", "AA:BB:CC:DD:EE:FF", "-D", "RND:3,ME", "-f", "-S", "10.0.0.9",
                     "-e", "eth0", "--source-port"):
            self.assertIn(flag, built["args"])
        self.assertTrue(any("não garantem anonimato" in w or "IDS/IPS" in w for w in built["warnings"]))

    def test_invalid_decoys_are_filtered_with_warning(self):
        o = PortScanOptions(decoys=["1.2.3.4", "not-a-decoy!!", "RND:5"])
        built = ps.build_nmap_args(o, ["9.9.9.9"], elevated=True)
        self.assertIn("-D", built["args"])
        idx = built["args"].index("-D")
        self.assertEqual(built["args"][idx + 1], "1.2.3.4,RND:5")
        self.assertTrue(any("formato inválido" in w for w in built["warnings"]))

    def test_exclude_ips_and_randomize_hosts(self):
        built = ps.build_nmap_args(PortScanOptions(exclude_ips=["1.1.1.1"]), ["1.2.3.4", "1.2.3.5"], elevated=True)
        self.assertIn("--exclude", built["args"])
        self.assertIn("1.1.1.1", built["args"])
        self.assertIn("--randomize-hosts", built["args"])

    def test_sequential_ports_adds_r_flag(self):
        built = ps.build_nmap_args(PortScanOptions(randomize_ports=False), ["1.2.3.4"], elevated=True)
        self.assertIn("-r", built["args"])

    def test_ping_mode_skips_port_and_service_flags(self):
        built = ps.build_nmap_args(PortScanOptions(scan_type="ping", os_detection=True), ["1.2.3.4"], elevated=True)
        self.assertIn("-sn", built["args"])
        self.assertNotIn("-sV", built["args"])
        self.assertNotIn("-O", built["args"])

    def test_preview_command_includes_nmap_and_targets(self):
        preview = ps.preview_command(PortScanOptions(), ["1.2.3.4"])
        self.assertEqual(preview["command"][0].lower().endswith("nmap") or "nmap" in preview["command"][0].lower(), True)
        self.assertEqual(preview["command"][-1], "1.2.3.4")
        self.assertIsInstance(preview["command_text"], str)


class Capabilities(unittest.TestCase):
    def test_capabilities_shape(self):
        caps = ps.capabilities()
        for key in ("nmap_installed", "nmap_path", "nmap_version", "elevated", "raw_packet_scans_available", "platform"):
            self.assertIn(key, caps)
        self.assertIsInstance(caps["nmap_installed"], bool)
        self.assertIsInstance(caps["elevated"], bool)


class XmlParsing(unittest.TestCase):
    SAMPLE = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
      <address addr="10.0.0.5" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
      <ports>
        <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
          <service name="ssh" product="OpenSSH" version="8.9"/></port>
        <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>
          <service name="http" product="nginx" version="1.18.0"/>
          <script id="http-title" output="Bem-vindo"/></port>
        <port protocol="tcp" portid="81"><state state="closed" reason="reset"/></port>
      </ports>
      <os><osmatch name="Linux 5.X" accuracy="92"/></os>
    </host></nmaprun>"""

    def test_parses_hosts_ports_services_scripts_and_os(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            p = Path(d) / "out.xml"
            p.write_text(self.SAMPLE, encoding="utf-8")
            parsed = ps._parse_nmap_xml(p)
        self.assertEqual(len(parsed["hosts"]), 1)
        h = parsed["hosts"][0]
        self.assertEqual(h["ip"], "10.0.0.5")
        self.assertEqual(h["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(h["status"], "up")
        open_ports = [p for p in h["ports"] if p["state"] == "open"]
        self.assertEqual({p["port"] for p in open_ports}, {22, 80})
        http = next(p for p in h["ports"] if p["port"] == 80)
        self.assertEqual(http["product"], "nginx")
        self.assertEqual(http["version"], "1.18.0")
        self.assertEqual(http["scripts"][0]["id"], "http-title")
        self.assertEqual(h["os_guesses"][0]["name"], "Linux 5.X")
        closed = next(p for p in h["ports"] if p["port"] == 81)
        self.assertEqual(closed["state"], "closed")

    def test_malformed_xml_returns_empty_without_raising(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            p = Path(d) / "out.xml"
            p.write_text("not xml at all <<", encoding="utf-8")
            parsed = ps._parse_nmap_xml(p)
        self.assertEqual(parsed["hosts"], [])


class ConnectScannerFallback(unittest.TestCase):
    """O scanner interno (sem nmap) tem de encontrar portas reais num servidor local."""

    def setUp(self):
        self.srv = TcpServer()
        self.closed_port = self._free_port()

    def tearDown(self):
        self.srv.close()

    @staticmethod
    def _free_port() -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_finds_open_and_closed_ports(self):
        o = PortScanOptions(preset="personalizado", custom_ports=f"{self.srv.port},{self.closed_port}", mode="rajada")
        result = run(ps.run_connect_scan(o, ["127.0.0.1"]))
        self.assertEqual(result["engine"], "interno")
        host = result["hosts"][0]
        self.assertEqual(host["status"], "up")
        self.assertEqual({p["port"] for p in host["ports"]}, {self.srv.port})

    def test_reads_http_banner_on_known_web_ports(self):
        # O probe HTTP só é enviado a portas tipicamente web (ver _HTTP_PROBE_PORTS); tenta as mais comuns
        # até encontrar uma livre nesta máquina de testes.
        srv = None
        for candidate in (8080, 8000, 8008, 8888, 9000, 8081, 8181):
            try:
                srv = TcpServer(http_like=True, port=candidate)
                break
            except OSError:
                continue
        if srv is None:
            self.skipTest("nenhuma das portas web habituais está livre nesta máquina")
        try:
            o = PortScanOptions(preset="personalizado", custom_ports=str(srv.port), mode="rajada")
            result = run(ps.run_connect_scan(o, ["127.0.0.1"]))
            found = result["hosts"][0]["ports"][0]
            self.assertEqual(found["product"], "TestHTTP")
            self.assertEqual(found["version"], "1.2.3")
        finally:
            srv.close()

    def test_warns_when_raw_features_requested_without_nmap(self):
        o = PortScanOptions(preset="personalizado", custom_ports=str(self.srv.port), scan_type="syn", os_detection=True)
        result = run(ps.run_connect_scan(o, ["127.0.0.1"]))
        self.assertTrue(any("não têm efeito" in w for w in result["warnings"]))

    def test_no_udp_support_without_nmap(self):
        o = PortScanOptions(preset="udp-comuns")
        result = run(ps.run_connect_scan(o, ["127.0.0.1"]))
        self.assertTrue(any("UDP" in w for w in result["warnings"]))


class RiskyFindingsAndDiff(unittest.TestCase):
    def _scan(self, open_ports):
        return {"hosts": [{"ip": "127.0.0.1", "ports": [
            {"port": p, "protocol": "tcp", "state": "open", "service": None, "product": None, "version": None}
            for p in open_ports]}]}

    def test_known_risky_port_gets_high_severity(self):
        findings = ps.risky_findings(self._scan([3389, 9999]))
        by_port = {f["port"]: f for f in findings}
        self.assertEqual(by_port[3389]["severity"], "alta")
        self.assertEqual(by_port[9999]["severity"], "baixa")

    def test_diff_detects_new_and_closed_ports(self):
        before = self._scan([22, 80])
        after = self._scan([22, 443])
        notes = ps.diff_scans(before, after)
        self.assertTrue(any("443/tcp ficou aberta" in n for n in notes))
        self.assertTrue(any("80/tcp já não está aberta" in n for n in notes))

    def test_diff_with_no_previous_scan_is_empty(self):
        self.assertEqual(ps.diff_scans(None, self._scan([22])), [])

    def test_diff_flags_brand_new_host(self):
        before = {"hosts": [{"ip": "127.0.0.1", "ports": []}]}
        after = {"hosts": [{"ip": "127.0.0.1", "ports": []}, {"ip": "127.0.0.2", "ports": []}]}
        notes = ps.diff_scans(before, after)
        self.assertTrue(any("127.0.0.2" in n and "novo" in n for n in notes))


class TargetNormalization(unittest.TestCase):
    def test_literal_ips_pass_through_unique(self):
        ips, warnings = run(ps.normalize_targets(["1.2.3.4", "1.2.3.4", "::1"], max_targets=10))
        self.assertEqual(ips, ["1.2.3.4", "::1"])
        self.assertEqual(warnings, [])

    def test_unresolvable_hostname_warns_and_is_skipped(self):
        ips, warnings = run(ps.normalize_targets(["este-nome-nao-existe.invalid"], max_targets=10))
        self.assertEqual(ips, [])
        self.assertTrue(warnings)

    def test_too_many_targets_are_capped(self):
        many = [f"10.0.0.{i}" for i in range(1, 20)]
        ips, warnings = run(ps.normalize_targets(many, max_targets=5))
        self.assertEqual(len(ips), 5)
        self.assertTrue(any("limitado" in w for w in warnings))

    def test_hostname_prefers_ipv4_when_resolver_lists_ipv6_first(self):
        async def fake(_host):
            return ["2600:3c01::f03c:91ff:fe18:bb2f", "45.33.32.156"]
        with mock.patch.object(ps, "resolve_ips", fake):
            ips, _ = run(ps.normalize_targets(["scanme.exemplo"], max_targets=10))
        self.assertEqual(ips, ["45.33.32.156"])

    def test_hostname_with_only_ipv6_keeps_ipv6(self):
        async def fake(_host):
            return ["2001:db8::1"]
        with mock.patch.object(ps, "resolve_ips", fake):
            ips, _ = run(ps.normalize_targets(["so-v6.exemplo"], max_targets=10))
        self.assertEqual(ips, ["2001:db8::1"])

    def test_split_by_family(self):
        self.assertEqual(ps.split_by_family(["1.2.3.4", "::1", "5.6.7.8"]), [(["1.2.3.4", "5.6.7.8"], False), (["::1"], True)])
        self.assertEqual(ps.split_by_family(["2001:db8::1"]), [(["2001:db8::1"], True)])
        self.assertEqual(ps.split_by_family([]), [])


class NmapFamiliesAndZeroHosts(unittest.TestCase):
    """O nmap não mistura IPv4 e IPv6, o IPv6 precisa de -6 e "0 hosts scanned" sai com código 0."""

    def _fake_once(self, calls, fail_v6=False):
        async def once(_path, args, targets, _timeout):
            calls.append((list(args), list(targets)))
            if fail_v6 and "-6" in args:
                raise ps.PortScanError("O nmap não analisou nenhum alvo (0 hosts)")
            return {"hosts": [{"ip": t, "mac": None, "status": "up", "ports": [], "os_guesses": []} for t in targets],
                    "command": ["nmap", *args, *targets], "output_files": []}
        return once

    def test_ipv4_and_ipv6_run_in_separate_commands_with_dash_6(self):
        calls = []
        with mock.patch.object(ps, "nmap_path", return_value="nmap"), \
                mock.patch.object(ps, "_run_nmap_once", self._fake_once(calls)):
            result = run(ps.run_nmap(PortScanOptions(preset="conhecidas"), ["1.2.3.4", "2001:db8::1"]))
        self.assertEqual(len(calls), 2)
        (args4, t4), (args6, t6) = calls
        self.assertEqual((t4, t6), (["1.2.3.4"], ["2001:db8::1"]))
        self.assertNotIn("-6", args4)
        self.assertIn("-6", args6)
        self.assertEqual({h["ip"] for h in result["hosts"]}, {"1.2.3.4", "2001:db8::1"})

    def test_failed_family_becomes_warning_when_the_other_worked(self):
        calls = []
        with mock.patch.object(ps, "nmap_path", return_value="nmap"), \
                mock.patch.object(ps, "_run_nmap_once", self._fake_once(calls, fail_v6=True)):
            result = run(ps.run_nmap(PortScanOptions(preset="conhecidas"), ["1.2.3.4", "2001:db8::1"]))
        self.assertEqual([h["ip"] for h in result["hosts"]], ["1.2.3.4"])
        self.assertTrue(any("0 hosts" in w for w in result["warnings"]))

    def test_single_family_failure_is_an_error(self):
        calls = []
        with mock.patch.object(ps, "nmap_path", return_value="nmap"), \
                mock.patch.object(ps, "_run_nmap_once", self._fake_once(calls, fail_v6=True)):
            with self.assertRaises(ps.PortScanError):
                run(ps.run_nmap(PortScanOptions(preset="conhecidas"), ["2001:db8::1"]))

    def test_zero_hosts_detection(self):
        self.assertTrue(ps.nmap_scanned_nothing("", "WARNING: No targets were specified, so 0 hosts scanned."))
        self.assertTrue(ps.nmap_scanned_nothing("", "Nmap done: 0 IP addresses (0 hosts up) scanned in 0.05 seconds"))
        self.assertTrue(ps.nmap_scanned_nothing('<runstats><hosts up="0" down="0" total="0"/></runstats>', ""))
        self.assertFalse(ps.nmap_scanned_nothing('<hosts up="1" down="0" total="1"/>',
                                                 "Nmap done: 1 IP address (1 host up) scanned in 367.43 seconds"))
        self.assertFalse(ps.nmap_scanned_nothing("", "Nmap done: 10 IP addresses (0 hosts up) scanned"))

    def test_run_once_raises_when_nmap_scans_nothing_with_exit_code_0(self):
        # Um "nmap" falso que imita o caso real: avisa no stderr, diz 0 hosts e sai com 0.
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "fake_nmap.py"
            script.write_text("import sys\nsys.stderr.write('looks like an IPv6 target specification -- you have to "
                              "use the -6 option.\\nWARNING: No targets were specified, so 0 hosts scanned.\\n')\n"
                              "print('Nmap done: 0 IP addresses (0 hosts up) scanned in 0.01 seconds')\n",
                              encoding="utf-8")

            async def go():
                real_exec = asyncio.create_subprocess_exec

                async def fake_exec(_path, *args, **kw):
                    return await real_exec(sys.executable, str(script), *args, **kw)
                with mock.patch.object(ps.asyncio, "create_subprocess_exec", fake_exec), \
                        mock.patch.object(ps.cmdlog, "write", return_value=None):
                    return await ps._run_nmap_once("nmap", ["-Pn"], ["2001:db8::1"], 30)
            with self.assertRaises(ps.PortScanError) as ctx:
                run(go())
            self.assertIn("0 hosts", str(ctx.exception))
            self.assertIn("-6", str(ctx.exception))


class EndToEndScanIps(unittest.TestCase):
    def test_scan_ips_without_nmap_uses_internal_engine(self):
        srv = TcpServer()
        try:
            o = PortScanOptions(preset="personalizado", custom_ports=str(srv.port), mode="rajada")
            with mock.patch.object(ps, "nmap_path", return_value=None):   # mesmo que o nmap esteja instalado
                result = run(ps.scan_ips(["127.0.0.1"], o))
            self.assertEqual(result["engine"], "interno")
            self.assertEqual(result["targets"], ["127.0.0.1"])
            self.assertEqual({p["port"] for p in result["hosts"][0]["ports"]}, {srv.port})
        finally:
            srv.close()

    def test_scan_ips_rejects_empty_target_list(self):
        with self.assertRaises(ps.PortScanError):
            run(ps.scan_ips([], PortScanOptions(preset="conhecidas")))

    def test_extra_ips_and_exclude_ips_are_applied(self):
        with self.assertRaises(ps.PortScanError):
            run(ps.scan_ips(["127.0.0.1"], PortScanOptions(exclude_ips=["127.0.0.1"])))


class ConfigWiring(unittest.TestCase):
    def test_port_scan_options_from_dict_ignores_unknown_fields(self):
        o = PortScanOptions.from_dict({"mode": "rajada", "preset": "top100", "nao_existe": 123, "decoys": "RND:4"})
        self.assertEqual(o.mode, "rajada")
        self.assertEqual(o.preset, "top100")
        self.assertEqual(o.decoys, ["RND:4"])

    def test_from_dict_with_none_or_garbage_falls_back_to_defaults(self):
        self.assertEqual(PortScanOptions.from_dict(None), PortScanOptions())

    def test_builtin_stealth_and_burst_flow_presets(self):
        stealth = ScanConfig.from_preset(["exemplo.pt"], "infra-portas")
        burst = ScanConfig.from_preset(["exemplo.pt"], "infra-portas-rajada")
        self.assertIn("ports", stealth.modules)
        self.assertTrue(stealth.port_scan.enabled)
        self.assertEqual(stealth.port_scan.mode, "furtivo")
        self.assertEqual(stealth.port_scan.preset, "conhecidas")
        self.assertEqual(burst.port_scan.mode, "rajada")

    def test_completo_scans_found_ips_but_only_in_spaced_stealth_mode(self):
        # O "completo" analisa as portas de todos os IPs identificados, mas sempre no modo furtivo (espaçado).
        completo = ScanConfig.from_preset(["exemplo.pt"], "completo")
        self.assertIn("ports", completo.modules)
        self.assertTrue(completo.port_scan.enabled)
        self.assertEqual(completo.port_scan.mode, "furtivo")
        args = ps.build_nmap_args(completo.port_scan, ["1.2.3.4"], elevated=False)["args"]
        self.assertIn("--scan-delay", args)

    def test_port_scan_still_off_when_options_not_given(self):
        self.assertFalse(PortScanOptions().enabled)


class CollectTargetIps(unittest.TestCase):
    def test_combines_http_dns_and_extra_ips_minus_exclusions(self):
        http_data = {"server_ips": ["1.1.1.1", "2.2.2.2"]}
        dns_data = {"records": {"exemplo.pt": {"A": ["2.2.2.2", "3.3.3.3"], "AAAA": ["::4"]}}}
        opts = PortScanOptions(extra_ips=["5.5.5.5"], exclude_ips=["2.2.2.2"])
        ips, notes = _collect_target_ips(http_data, dns_data, None, opts)
        self.assertEqual(ips, ["1.1.1.1", "3.3.3.3", "::4", "5.5.5.5"])
        self.assertEqual(notes, [])

    def test_notes_when_tech_found_a_cdn(self):
        tech_data = {"warnings": ["Ha um intermediário à frente do servidor (Cloudflare)."]}
        ips, notes = _collect_target_ips({"server_ips": ["1.1.1.1"]}, None, tech_data, PortScanOptions())
        self.assertEqual(ips, ["1.1.1.1"])
        self.assertTrue(notes and "CDN" in notes[0])

    def test_empty_when_nothing_resolved(self):
        ips, _ = _collect_target_ips(None, None, None, PortScanOptions())
        self.assertEqual(ips, [])


if __name__ == "__main__":
    unittest.main()


class HiddenConsoleWindow(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "só no Windows")
    def test_nmap_is_launched_without_a_console_window(self):
        import subprocess
        kw = ps._hidden_window_kwargs()
        self.assertTrue(kw["creationflags"] & subprocess.CREATE_NO_WINDOW)
        self.assertEqual(kw["startupinfo"].wShowWindow, 0)
