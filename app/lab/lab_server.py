"""Site de laboratorio propositadamente 'falador', para validar a ferramenta de forma repetivel.

Uso:  python lab/lab_server.py [porta]      (por omissao 8099)
Depois: python -m footprint http://127.0.0.1:8099

Cada fuga de informacao aqui plantada esta listada em EXPECTED, e o teste
tests/test_lab.py confirma que a ferramenta as encontra todas.
"""
from __future__ import annotations

import io
import sys
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPECTED = {
    "server_header": "Apache/2.4.41 (Ubuntu)",
    "os_inference": ("Ubuntu", "20.04"),
    "powered_by": "PHP/7.4.3",
    "cms": ("WordPress", "5.8.1"),
    "emails": {"ana.silva@empresa-lab.pt", "suporte@empresa-lab.pt", "rh@empresa-lab.pt", "diretor@empresa-lab.pt"},
    "doc_authors": {"Carlos Mendes", "Marta Sousa"},
    "users_in_paths": {"cmendes"},
    "sensitive_files": {"/backup/site.sql.bak"},
    "robots_sensitive": {"/admin-interno/"},
}


def cf_encode(email: str, key: int = 0x5A) -> str:
    return f"{key:02x}" + "".join(f"{ord(c) ^ key:02x}" for c in email)


INDEX = f"""<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><title>Empresa Lab, Lda.</title>
<meta name="generator" content="WordPress 5.8.1"><meta name="author" content="Ana Silva">
<link rel="stylesheet" href="/wp-content/themes/lab/style.css?ver=5.8.1">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.5.1"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.6.0/dist/js/bootstrap.min.js"></script>
</head><body>
<!-- TODO: remover a conta de teste admin / password=Lab2026! antes de publicar -->
<!-- servidor de base de dados interno: 10.20.30.40, backups em /var/www/backups -->
<h1>Empresa Lab</h1>
<p>Contacto: <a href="mailto:ana.silva@empresa-lab.pt">Ana Silva</a>, tel. +351 213 456 789</p>
<p>Suporte: suporte [at] empresa-lab [dot] pt</p>
<p>RH: <span class="__cf_email__" data-cfemail="{cf_encode('rh@empresa-lab.pt')}">[email protegido]</span></p>
<a href="/sobre.html">Sobre</a> <a href="/docs/relatorio.docx">Relatorio</a> <a href="/docs/politica.pdf">Politica</a>
<a href="/produtos.php?id=12&amp;redirect=/inicio">Produtos</a> <a href="/backup/site.sql.bak">.</a>
<a href="https://intranet.127.0.0.1/">Intranet</a>
<form action="http://127.0.0.1/login.php" method="get"><input name="user"><input type="password" name="pass"></form>
<script>fetch('/api/v1/utilizadores').then(r => r.json()); //# sourceMappingURL=app.js.map</script>
</body></html>"""

SOBRE = """<html><head><title>Sobre</title></head><body><h1>Sobre nos</h1>
<p class="author">Marta Sousa</p><p>Direcao: diretor@empresa-lab.pt, 912 345 678</p>
<a href="/">Inicio</a> <a href="/admin-interno/painel.html">painel</a></body></html>"""

ROBOTS = "User-agent: *\nDisallow: /admin-interno/\nDisallow: /tmp/\nSitemap: /sitemap.xml\n"
SITEMAP = '<?xml version="1.0"?><urlset><url><loc>/</loc></url><url><loc>/sobre.html</loc></url></urlset>'
NOT_FOUND = ("<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><hr>"
             "<address>Apache/2.4.41 (Ubuntu) Server at 127.0.0.1 Port 80</address></body></html>")


def make_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("docProps/core.xml",
                   '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                   'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Carlos Mendes</dc:creator>'
                   '<cp:lastModifiedBy>Marta Sousa</cp:lastModifiedBy></cp:coreProperties>')
        z.writestr("docProps/app.xml",
                   '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                   '<Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion>'
                   '<Company>Empresa Lab, Lda.</Company></Properties>')
        z.writestr("word/document.xml", "<w:document>C:\\Users\\cmendes\\Documents\\modelo.dotx</w:document>")
    return buf.getvalue()


def make_pdf() -> bytes:
    from pypdf import PdfWriter
    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    w.add_metadata({"/Author": "Carlos Mendes", "/Creator": "Microsoft Word 2016", "/Producer": "Adobe PDF Library 15.0"})
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


ROUTES = {
    "/": ("text/html; charset=utf-8", INDEX.encode()),
    "/sobre.html": ("text/html; charset=utf-8", SOBRE.encode()),
    "/robots.txt": ("text/plain", ROBOTS.encode()),
    "/sitemap.xml": ("application/xml", SITEMAP.encode()),
    "/docs/relatorio.docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", make_docx()),
    "/docs/politica.pdf": ("application/pdf", make_pdf()),
    "/produtos.php": ("text/html; charset=utf-8", b"<html><body>Produtos <a href='/'>inicio</a></body></html>"),
    "/admin-interno/painel.html": ("text/html", b"<html><body>NAO DEVIA SER VISITADO PELO CRAWLER</body></html>"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41 (Ubuntu)"
    sys_version = ""
    visited: list[str] = []

    def do_GET(self):
        path = self.path.split("?")[0]
        Handler.visited.append(path)
        ctype, body = ROUTES.get(path, ("text/html; charset=iso-8859-1", NOT_FOUND.encode()))
        self.send_response(200 if path in ROUTES else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        if path == "/":
            self.send_header("Set-Cookie", "PHPSESSID=abc123; path=/")
            self.send_header("Set-Cookie", "wordpress_test_cookie=1; path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return self.server_version

    def log_message(self, *args):
        pass


def serve(port: int = 8099) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    print(f"Site de laboratorio em http://127.0.0.1:{port}  (Ctrl+C para parar)")
    serve(port).serve_forever()
