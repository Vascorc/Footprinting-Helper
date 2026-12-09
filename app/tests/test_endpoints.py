"""Recolha de endpoints: formulários, chamadas no código (fetch/XHR/wp-json/admin-ajax) e API REST do WordPress."""
import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("FOOTPRINT_DATA", tempfile.mkdtemp(prefix="footprint-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from footprint.engine import rest_api  # noqa: E402
from footprint.engine.urls_files import analyze_urls, extract_endpoints_detailed, extract_forms  # noqa: E402
from footprint.reports import builder  # noqa: E402
from footprint.reports.data_inventory import build_data_blocks  # noqa: E402

PAGE = """<!doctype html><html><body>
  <form action="/contacto" method="post">
    <input type="text" name="nome"><input type="email" name="email">
    <input type="password" name="pw"><button name="enviar">Enviar</button>
  </form>
  <script>
    fetch('/wp-json/app/v1/chat', {method:'POST'});
    axios.get('/wp-json/loja/v1/item/1');
    var cfg = {"api":"https://exemplo.pt/wp-json/app/v1/"};
    jQuery.post('/wp-admin/admin-ajax.php?action=pedir_orcamento', {});
    var x = new XMLHttpRequest(); x.open('GET', '/xmlrpc.php');
  </script>
</body></html>"""


class TestFormsAndEndpoints(unittest.TestCase):
    def test_extract_forms(self):
        forms = extract_forms(PAGE, "https://exemplo.pt/simulador/")
        self.assertEqual(len(forms), 1)
        f = forms[0]
        self.assertEqual(f["action"], "https://exemplo.pt/contacto")
        self.assertEqual(f["method"], "POST")
        self.assertTrue(f["has_password"])
        names = {x["name"] for x in f["fields"]}
        self.assertEqual(names, {"nome", "email", "pw", "enviar"})

    def test_extract_endpoints_detailed(self):
        eps = extract_endpoints_detailed(PAGE, "https://exemplo.pt/")
        urls = {e["url"] for e in eps}
        self.assertIn("https://exemplo.pt/wp-json/app/v1/chat", urls)
        self.assertIn("https://exemplo.pt/wp-json/loja/v1/item/1", urls)
        self.assertIn("https://exemplo.pt/wp-json/app/v1/", urls)        # do objeto de config
        self.assertTrue(any("admin-ajax.php" in u for u in urls))
        self.assertIn("https://exemplo.pt/xmlrpc.php", urls)
        chat = next(e for e in eps if e["url"].endswith("/app/v1/chat"))
        self.assertEqual(chat["method"], "POST")

    def test_analyze_urls_attributes_pages(self):
        pages = [{"url": "https://exemplo.pt/simulador/", "html": PAGE}]
        res = analyze_urls(["https://exemplo.pt/simulador/"], "https://exemplo.pt/", pages)
        self.assertTrue(res["forms"])
        self.assertTrue(res["endpoints_detail"])
        chat = next(e for e in res["endpoints_detail"] if e["url"].endswith("/app/v1/chat"))
        self.assertIn("https://exemplo.pt/simulador/", chat["seen_on"])


class TestRestEnumeration(unittest.TestCase):
    INDEX = {
        "namespaces": ["wp/v2", "app/v1", "loja/v1"],
        "routes": {
            "/": {"methods": ["GET"]},
            "/app/v1/chat": {"methods": ["POST"]},
            "/loja/v1/item/(?P<id>\\d+)": {"methods": ["POST"]},
            "/wp/v2/users": {"methods": ["GET"]},
        },
    }

    def _client(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/wp-json/" or request.url.query:
                return httpx.Response(200, json=self.INDEX, headers={"content-type": "application/json"})
            return httpx.Response(404)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    def test_enumerate_rest(self):
        async def run():
            async with self._client() as client:
                return await rest_api.enumerate_rest(client, "https://exemplo.pt/")
        res = asyncio.run(run())
        self.assertTrue(res["available"])
        self.assertIn("app/v1", res["namespaces"])
        self.assertIn("/loja/v1/item/(?P<id>\\d+)", res["idor_candidates"])
        self.assertIn("/wp/v2/users", res["user_routes"])
        chat = next(r for r in res["routes"] if r["route"] == "/app/v1/chat")
        self.assertEqual(chat["methods"], ["POST"])

    def test_enumerate_rest_absent(self):
        def handler(request):
            return httpx.Response(404)
        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                return await rest_api.enumerate_rest(client, "https://exemplo.pt/")
        res = asyncio.run(run())
        self.assertFalse(res["available"])
        self.assertEqual(res["routes"], [])


class TestInventoryRender(unittest.TestCase):
    def test_report_section_renders(self):
        target = {
            "host": "exemplo.pt", "target": "exemplo.pt",
            "urls": {
                "endpoints_detail": [{"url": "https://exemplo.pt/wp-json/app/v1/chat", "method": "POST",
                                      "kind": "fetch/XHR", "seen_on": ["https://exemplo.pt/"]}],
                "forms": [{"action": "https://exemplo.pt/contacto", "method": "POST",
                           "fields": [{"name": "email", "type": "email"}], "has_password": False,
                           "page": "https://exemplo.pt/simulador/"}],
            },
            "rest_api": {"available": True, "source": "https://exemplo.pt/wp-json/",
                         "namespaces": ["app/v1", "loja/v1"],
                         "routes": [{"route": "/loja/v1/item/(?P<id>\\d+)", "methods": ["POST"],
                                     "note": "id numérico (candidata a IDOR)"}],
                         "idor_candidates": ["/loja/v1/item/(?P<id>\\d+)"], "user_routes": []},
        }
        blocks = build_data_blocks(target)
        import json
        text = json.dumps(blocks, default=str, ensure_ascii=False)
        self.assertIn("Endpoints, formulários e API", text)
        self.assertIn("/loja/v1/item", text)
        self.assertIn("contacto", text)


if __name__ == "__main__":
    unittest.main()
