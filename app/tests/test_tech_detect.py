"""Deteção de tecnologias e versões: testes offline (respostas HTTP sintéticas, sem rede).

Uso:  python -m unittest tests.test_tech_detect -v   (a partir da pasta app/)
"""
import asyncio
import json
import os
import tempfile
import sys
import unittest
from pathlib import Path

import httpx

os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))  # nunca escrever no app\data real
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from footprint.engine import tech_detect as td  # noqa: E402
from footprint.engine.tech_fetch import fetch_cms_probes, fetch_script_files, pick_files  # noqa: E402


def resp(html="", headers=None, url="https://example.com/"):
    h = [("content-type", "text/html")] + list((headers or {}).items() if isinstance(headers, dict) else headers or [])
    return httpx.Response(200, headers=h, content=html.encode(), request=httpx.Request("GET", url))


def by_name(tech):
    return {t["name"]: t for t in tech["technologies"]}


class Headers(unittest.TestCase):
    def test_server_php_and_os_from_package_suffix(self):
        t = by_name(td.detect_technologies(resp(headers={"server": "Apache/2.4.52 (Ubuntu)", "x-powered-by": "PHP/8.1.2-1ubuntu2.14"})))
        self.assertEqual(t["Apache"]["version"], "2.4.52")
        self.assertEqual(t["PHP"]["version"], "8.1.2")
        self.assertEqual(t["Ubuntu"]["version"], "22.04")
        self.assertIn("Linux", t)  # implicado pela distribuição

    def test_os_detected_only_from_php_package_suffix(self):
        res = td.detect_technologies(resp(headers={"server": "Apache", "x-powered-by": "PHP/7.4.33-1+deb11u3"}))
        self.assertEqual(by_name(res)["Debian"]["version"], "11")

    def test_unknown_product_token_is_reported_with_version(self):
        t = by_name(td.detect_technologies(resp(headers={"server": "Zeus/1.2.3 mod_foo/9.9"})))
        self.assertEqual(t["Zeus"]["version"], "1.2.3")
        self.assertEqual(t["Zeus"]["category"], "Servidor web")
        self.assertEqual(t["mod_foo"]["version"], "9.9")

    def test_implication_and_database_inference(self):
        t = by_name(td.detect_technologies(resp(headers={"set-cookie": "laravel_session=abc; path=/"})))
        self.assertIn("PHP", t)
        self.assertTrue(t["PHP"]["evidence"][0].startswith("Implicado por Laravel"))
        wp = td.detect_technologies(resp('<meta name="generator" content="WordPress 6.4.2">'))
        self.assertIn("MySQL / MariaDB", by_name(wp))

    def test_cdn_warns_about_intermediary(self):
        res = td.detect_technologies(resp(headers={"server": "cloudflare", "cf-ray": "abc-LIS"}))
        self.assertTrue(any("intermediário" in w for w in res["warnings"]))

    def test_cms_cache_plugin_is_not_a_proxy(self):
        res = td.detect_technologies(resp("<!-- This website is like a Rocket, isn't it? -->"))
        self.assertFalse(any("intermediário" in w for w in res["warnings"]))


class HtmlAndAssets(unittest.TestCase):
    HTML = """<html><head>
    <meta name="generator" content="WordPress 6.4.2"><meta name="generator" content="WooCommerce 8.4.0">
    <meta name="generator" content="Divi v4.23.1">
    <link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.5.1">
    <link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/a.css?ver=8.4.0">
    <link rel="stylesheet" href="/wp-content/plugins/unknown-thing/x.css?ver=1.2.3">
    <link rel="stylesheet" href="/wp-content/plugins/unknown-thing/y.css?ver=1.2.3">
    <link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/4.6.0/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.global.prod.js"></script>
    <script src="/js/lodash-4.17.21.min.js"></script><script src="/js/jquery.json.js"></script>
    </head><body><div ng-version="15.2.1"></div><a href="/index.php?id=1">x</a>
    <!-- This site is optimized with the Yoast SEO plugin v21.7 --></body></html>"""

    def setUp(self):
        self.t = by_name(td.detect_technologies(resp(self.HTML)))

    def test_versions_from_cdn_paths_filenames_and_ver_param(self):
        self.assertEqual(self.t["jQuery"]["version"], "3.7.1")
        self.assertEqual(self.t["Bootstrap"]["version"], "4.6.0")
        self.assertEqual(self.t["Vue.js"]["version"], "3.3.4")
        self.assertEqual(self.t["Lodash"]["version"], "4.17.21")

    def test_wordpress_core_plugins_and_themes(self):
        self.assertEqual(self.t["WordPress"]["version"], "6.4.2")
        self.assertEqual(self.t["WooCommerce"]["version"], "8.4.0")
        self.assertEqual(self.t["unknown-thing (plugin WordPress)"]["version"], "1.2.3")
        self.assertEqual(self.t["astra (tema WordPress)"]["version"], "4.5.1")
        self.assertEqual(self.t["Yoast SEO"]["version"], "21.7")

    def test_multiple_generator_metas_and_unknown_generator(self):
        self.assertEqual(self.t["Divi"]["version"], "4.23.1")
        self.assertEqual(self.t["Divi"]["category"], "Gerador (meta)")

    def test_dom_attribute_version_and_url_language_hint(self):
        self.assertEqual(self.t["Angular"]["version"], "15.2.1")
        self.assertIn("PHP", self.t)

    def test_lookalike_filename_is_not_jquery_version(self):
        self.assertNotIn("3.7.1x", self.t["jQuery"].get("version_conflicts", []))
        self.assertFalse(any("jquery.json" in e for e in self.t["jQuery"]["evidence"]))

    def test_repeated_assets_do_not_inflate_confidence(self):
        one = td.detect_technologies(resp('<script src="/wp-content/a.js"></script>'))
        many = td.detect_technologies(resp("".join(f'<script src="/wp-content/{i}.js"></script>' for i in range(30))))
        self.assertEqual(by_name(one)["WordPress"]["confidence"], by_name(many)["WordPress"]["confidence"])

    def test_conflicting_versions_are_reported(self):
        t = td.detect_technologies(resp('<script src="/a/jquery-1.12.4.min.js"></script><script src="/b/jquery-3.6.0.min.js"></script>'))
        j = by_name(t)["jQuery"]
        self.assertEqual({j["version"], *j["version_conflicts"]}, {"1.12.4", "3.6.0"})
        self.assertTrue(any("jQuery: versões diferentes" in w for w in t["warnings"]))


class Rendered(unittest.TestCase):
    def test_javascript_globals_give_versions_of_client_side_apps(self):
        page = resp("<html><body><div id='root'></div></body></html>")
        plain = by_name(td.detect_technologies(page))
        self.assertNotIn("React", plain)
        rendered = {"html": "<html><body><div id='root' data-reactroot=''></div></body></html>",
                    "requests": ["https://example.com/static/js/main.js"],
                    "globals": {"React.version": "18.2.0", "jQuery.fn.jquery": "3.6.0", "special:react": True}}
        t = by_name(td.detect_technologies(page, None, rendered))
        self.assertEqual(t["React"]["version"], "18.2.0")
        self.assertEqual(t["jQuery"]["version"], "3.6.0")


class FilesAndProbes(unittest.TestCase):
    def test_banners_in_script_files(self):
        base = td.detect_technologies(resp('<script src="/vendor.min.js"></script>'))
        files = [{"url": "https://example.com/vendor.min.js",
                  "text": '/*! jQuery v3.5.1 | (c) JS Foundation */ /*! Bootstrap v4.6.0 */ var lodash;VERSION="4.17.21"'}]
        t = by_name(td.enrich_with_files(base, files))
        self.assertEqual((t["jQuery"]["version"], t["Bootstrap"]["version"], t["Lodash"]["version"]), ("3.5.1", "4.6.0", "4.17.21"))

    def test_lodash_version_needs_the_lodash_hint(self):
        base = td.detect_technologies(resp())
        t = by_name(td.enrich_with_files(base, [{"url": "https://example.com/x.js", "text": 'const VERSION="1.2.3"'}]))
        self.assertNotIn("Lodash", t)

    def test_cms_probes(self):
        base = td.detect_technologies(resp('<link href="/wp-content/plugins/foo/a.css">'))
        probes = [{"kind": "wp_feed", "url": "https://example.com/feed/", "text": "<generator>https://wordpress.org/?v=6.2.1</generator>"},
                  {"kind": "wp_plugin_readme", "slug": "foo", "url": "x", "text": "=== Foo ===\nStable tag: 2.5.0"},
                  {"kind": "wp_json", "url": "x", "text": json.dumps({"namespaces": ["wp/v2", "yoast/v1"]})}]
        t = by_name(td.enrich_with_probes(base, probes))
        self.assertEqual(t["WordPress"]["version"], "6.2.1")
        self.assertEqual(t["foo (plugin WordPress)"]["version"], "2.5.0")
        self.assertIn("Yoast SEO", t)

    def test_error_page_pass_still_works(self):
        base = td.detect_technologies(resp(headers={"server": "Apache"}))
        generic = httpx.Response(404, headers={"content-type": "text/html"}, request=httpx.Request("GET", "https://example.com/x"),
                                 content=b"<html><address>Apache/2.4.41 (Ubuntu) Server at example.com Port 80</address></html>")
        out = td.enrich_with_error_pages(base, {"generic": generic, "php": None, "aspx": None, "jsp": None})
        self.assertEqual(by_name(out)["Apache"]["version"], "2.4.41")
        self.assertEqual(out["os_inference"]["version"], "20.04")


class Fetching(unittest.TestCase):
    def test_pick_files_stays_on_site_or_public_library_cdns(self):
        assets = ["https://example.com/a.js", "https://static.example.com/b.css", "https://evil.test/c.js",
                  "http://169.254.169.254/latest/meta-data.js", "https://www.google-analytics.com/analytics.js",
                  "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js", "https://unpkg.com/lib/dist/x.js",
                  "https://example.com/logo.png"]
        got = pick_files(assets, "https://example.com/")
        self.assertEqual(set(got), {"https://example.com/a.js", "https://static.example.com/b.css", "https://unpkg.com/lib/dist/x.js"})

    def test_fetch_files_and_cms_probes_with_mock_transport(self):
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            if request.url.path == "/vendor.js":
                return httpx.Response(206, content=b"/*! jQuery v3.6.0 | x */")
            if request.url.path == "/feed/":
                return httpx.Response(200, headers={"content-type": "application/rss+xml"},
                                      content=b"<generator>https://wordpress.org/?v=6.5</generator>")
            if request.url.path == "/readme.html":
                return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<h1>WordPress</h1> Version 6.5")
            return httpx.Response(404, content=b"nope")

        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                files = await fetch_script_files(client, "https://example.com/", ["https://example.com/vendor.js", "https://example.com/gone.js"])
                tech = td.detect_technologies(resp('<meta name="generator" content="WordPress 6.5">'))
                probes = await fetch_cms_probes(client, "https://example.com/", tech)
                return files, probes

        files, probes = asyncio.run(run())
        self.assertEqual([f["url"] for f in files], ["https://example.com/vendor.js"])
        self.assertEqual({p["kind"] for p in probes}, {"wp_feed", "wp_readme"})  # wp-json deu 404
        self.assertNotIn("/CHANGELOG.txt", seen)  # só sonda o CMS que foi detetado


if __name__ == "__main__":
    unittest.main()
