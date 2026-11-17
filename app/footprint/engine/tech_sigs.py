"""Base de assinaturas para a deteção de tecnologias (portada e alargada a partir da extensão Footprint Lens).

Cada assinatura é uma linha ``(nome, categoria, tipo, chave, regex[, confiança])``. O primeiro grupo do regex que
apanhar texto é a versão. Tipos de evidência:

    header  cabeçalho HTTP ``chave`` (minúsculas)        cookie  nome do cookie que começa por ``chave``
    meta    <meta name|property|http-equiv=chave>         html    texto do HTML (cru ou renderizado)
    asset   URL de qualquer recurso (script, CSS, img…)   url     URL interno do próprio site (links/recursos)
    dom     seletor CSS ``chave``; ``regex`` = atributo com a versão (opcional)
    js      variável global da página (só com renderização / Playwright)

A confiança por omissão depende do tipo (ver ``DEFAULT_CONF``).
"""
from __future__ import annotations

import re
from typing import NamedTuple

DEFAULT_CONF = {"header": 90, "meta": 90, "cookie": 75, "asset": 80, "html": 60, "url": 50, "dom": 75, "js": 92,
                "file": 92, "probe": 90}

# Categorias (os nomes são usados nos relatórios e na GUI).
SRV, OS, LANG, FW, FWJS = "Servidor web", "Sistema operativo", "Linguagem", "Framework", "Framework JS"
CMS, ECO, PLG, LIB, UI = "CMS", "E-commerce", "Plugin", "Biblioteca JS", "UI / CSS"
CDN, LIBCDN, WAF, CACHE, COMP = "CDN", "CDN de bibliotecas", "WAF", "Cache", "Componente"
ANA, HOST, SEC, GEN = "Analytics", "Alojamento", "Segurança", "Gerador (meta)"
DB_CATEGORY = "Base de dados (inferida)"

V = r"(\d+(?:\.\d+)+)"            # versão obrigatória (2+ componentes)
VO = r"(\d+(?:\.\d+)*)"           # versão com 1+ componentes


class Sig(NamedTuple):
    name: str
    category: str
    kind: str
    key: str
    rx: "re.Pattern[str] | None"
    conf: int
    index: int
    attr: str = ""   # só para "dom": atributo do elemento que contém a versão


def _lib(names: str, exts: str = "js") -> str:
    """Regex de um ficheiro de biblioteca: /nome[.-]versão[.min].js[?ver=versão]. Grupos: versão no nome ou em ?ver=."""
    return (rf"/(?:{names})(?:[.-]{V})?(?:\.slim)?(?:\.bundle)?(?:\.min)?\.(?:{exts})"
            rf"(?:\?(?:[^#]*&)?ver={V})?(?=[?#]|$)")


_RAW: list[tuple] = [
    # ───────── Servidores web ─────────
    ("Apache", SRV, "header", "server", rf"\bapache(?!-coyote)(?:/{V})?"),
    ("nginx", SRV, "header", "server", rf"\bnginx(?:/{V})?"),
    ("Microsoft IIS", SRV, "header", "server", rf"microsoft-iis(?:/{V})?"),
    ("Microsoft HTTPAPI", SRV, "header", "server", rf"microsoft-httpapi(?:/{V})?"),
    ("LiteSpeed", SRV, "header", "server", r"litespeed"),
    ("OpenResty", SRV, "header", "server", rf"openresty(?:/{V})?"),
    ("Tengine", SRV, "header", "server", rf"tengine(?:/{V})?"),
    ("Caddy", SRV, "header", "server", r"^caddy"),
    ("lighttpd", SRV, "header", "server", rf"lighttpd(?:/{V})?"),
    ("Apache Tomcat", SRV, "header", "server", rf"(?:apache-coyote|tomcat)(?:/{V})?", 85),
    ("Apache Tomcat", SRV, "header", "x-powered-by", rf"tomcat(?:/{V})?"),
    ("Jetty", SRV, "header", "server", rf"jetty\(?{V}?"),
    ("Gunicorn", SRV, "header", "server", rf"gunicorn(?:/{V})?"),
    ("Uvicorn", SRV, "header", "server", r"uvicorn"),
    ("Werkzeug", SRV, "header", "server", rf"werkzeug(?:/{V})?"),
    ("Kestrel", SRV, "header", "server", r"^kestrel"),
    ("Cowboy", SRV, "header", "server", r"^cowboy"),
    ("Envoy", SRV, "header", "server", r"^envoy"),
    ("Envoy", SRV, "header", "x-envoy-upstream-service-time", r".", 85),
    ("Oracle WebLogic", SRV, "header", "server", rf"weblogic(?: server)? ?{V}?"),
    ("IBM HTTP Server", SRV, "header", "server", rf"ibm_http_server(?:/{V})?"),
    ("Google Frontend", SRV, "header", "server", r"gse|gws|google frontend"),
    ("Phusion Passenger", COMP, "header", "server", rf"passenger\s*{V}?"),
    ("Phusion Passenger", COMP, "header", "x-powered-by", rf"phusion[ _]passenger\s*{V}?"),
    # ───────── Sistemas operativos ─────────
    ("Ubuntu", OS, "header", "server", r"\(ubuntu\)|ubuntu", 88),
    ("Ubuntu", OS, "header", "x-powered-by", r"\d[+~.-]*\d*ubuntu", 85),
    ("Debian", OS, "header", "server", r"\(debian\)", 88),
    ("Debian", OS, "header", "server", r"[+~]deb(\d+)u", 85),
    ("Debian", OS, "header", "x-powered-by", r"[+~]deb(\d+)u?", 85),
    ("CentOS", OS, "header", "server", r"centos", 88),
    ("Red Hat", OS, "header", "server", r"\(red ?hat|rhel", 88),
    ("Red Hat", OS, "header", "server", r"\.el(\d+)", 70),
    ("Red Hat", OS, "header", "x-powered-by", r"\.el(\d+)", 70),
    ("Fedora", OS, "header", "server", r"fedora", 88),
    ("Amazon Linux", OS, "header", "server", r"amazon linux|\.amzn(\d+)", 85),
    ("Amazon Linux", OS, "header", "x-powered-by", r"\.amzn(\d+)", 80),
    ("Alpine Linux", OS, "header", "server", r"alpine", 85),
    ("FreeBSD", OS, "header", "server", r"freebsd", 88),
    ("Unix", OS, "header", "server", r"\(unix\)", 70),
    ("Linux", OS, "header", "server", r"\blinux\b", 80),
    ("Windows Server", OS, "header", "server", r"microsoft-iis|microsoft-httpapi|\(win(?:32|64)\)|windows", 85),
    ("Windows Server", OS, "header", "x-aspnet-version", r".", 70),
    # ───────── Linguagens / plataformas ─────────
    ("PHP", LANG, "header", "x-powered-by", rf"php(?:/{V})?", 95),
    ("PHP", LANG, "header", "server", rf"php/{V}", 95),
    ("PHP", LANG, "cookie", "PHPSESSID", "", 85),
    ("PHP", LANG, "url", "", r"\.(?:php[345]?|phtml)(?:[/?#]|$)", 65),
    ("ASP.NET", LANG, "header", "x-powered-by", r"asp\.net", 92),
    ("ASP.NET", LANG, "header", "x-aspnet-version", rf"^{V}", 95),
    ("ASP.NET", LANG, "cookie", "ASP.NET_SessionId", "", 90),
    ("ASP.NET", LANG, "cookie", ".ASPXAUTH", "", 85),
    ("ASP.NET", LANG, "cookie", "__RequestVerificationToken", "", 75),
    ("ASP.NET", LANG, "html", "", r'name="__VIEWSTATE"|name="__EVENTVALIDATION"', 88),
    ("ASP.NET", LANG, "html", "", r"WebResource\.axd|ScriptResource\.axd", 85),
    ("ASP.NET", LANG, "url", "", r"\.(?:aspx|ashx|asmx|axd)(?:[/?#]|$)", 75),
    (".NET", LANG, "header", "x-powered-by", r"\.net", 60),
    ("Java", LANG, "cookie", "JSESSIONID", "", 80),
    ("Java", LANG, "header", "x-powered-by", r"servlet|jsp|jboss|java", 85),
    ("Java", LANG, "html", "", r";jsessionid=", 80),
    ("Java", LANG, "url", "", r"\.(?:jsp|jspx|jsf|do|action|faces)(?:[;?#]|$)", 60),
    ("Node.js", LANG, "header", "x-powered-by", r"express|next\.js|node", 80),
    ("Python", LANG, "header", "server", rf"python(?:/{V})?", 92),
    ("Ruby", LANG, "header", "server", rf"ruby(?:/{V})?", 90),
    ("Ruby", LANG, "header", "x-powered-by", r"ruby", 90),
    ("Perl", LANG, "header", "server", rf"perl/v?{V}", 92),
    ("ColdFusion", LANG, "cookie", "CFID", "", 85),
    ("ColdFusion", LANG, "cookie", "CFTOKEN", "", 85),
    ("ColdFusion", LANG, "url", "", r"\.cfml?(?:[?#]|$)", 75),
    ("Go", LANG, "html", "", r"^404 page not found\s*$", 35),
    # ───────── Frameworks (backend) ─────────
    ("ASP.NET Core", FW, "cookie", ".AspNetCore.", "", 92),
    ("ASP.NET MVC", FW, "header", "x-aspnetmvc-version", rf"^{V}", 95),
    ("Express", FW, "header", "x-powered-by", r"express", 95),
    ("Express", FW, "cookie", "connect.sid", "", 80),
    ("Laravel", FW, "cookie", "laravel_session", "", 92),
    ("Laravel", FW, "cookie", "XSRF-TOKEN", "", 40),
    ("Symfony", FW, "header", "x-debug-token", r".", 85),
    ("Symfony", FW, "header", "x-debug-token-link", r".", 90),
    ("Symfony", FW, "html", "", r"sf-toolbar|/_wdt/", 85),
    ("Django", FW, "cookie", "csrftoken", "", 55),
    ("Django", FW, "html", "", r"csrfmiddlewaretoken", 92),
    ("Flask", FW, "header", "server", rf"werkzeug(?:/{V})?", 55),
    ("Ruby on Rails", FW, "header", "x-runtime", r"^\d", 60),
    ("Ruby on Rails", FW, "meta", "csrf-param", r"authenticity_token", 88),
    ("Spring", FW, "header", "x-application-context", r".", 80),
    ("Spring", FW, "html", "", r"Whitelabel Error Page", 92),
    ("CodeIgniter", FW, "cookie", "ci_session", "", 88),
    ("CakePHP", FW, "cookie", "CAKEPHP", "", 90),
    ("Yii", FW, "cookie", "YII_CSRF_TOKEN", "", 88),
    ("Yii", FW, "meta", "csrf-param", r"^_csrf", 60),
    # ───────── Frameworks JS ─────────
    ("Next.js", FWJS, "header", "x-powered-by", rf"next\.js\s*{V}?", 95),
    ("Next.js", FWJS, "header", "x-nextjs-cache", r".", 90),
    ("Next.js", FWJS, "html", "", r'id="__NEXT_DATA__"|/_next/static/', 90),
    ("Next.js", FWJS, "js", "next.version", "", 95),
    ("Nuxt", FWJS, "html", "", r"window\.__NUXT__|id=\"__nuxt\"|/_nuxt/", 88),
    ("Nuxt", FWJS, "js", "__NUXT__", "", 92),
    ("Gatsby", FWJS, "meta", "generator", rf"gatsby\s*{V}?", 92),
    ("Gatsby", FWJS, "html", "", r'id="___gatsby"', 92),
    ("Astro", FWJS, "meta", "generator", rf"astro\s*v?{V}?", 92),
    ("Astro", FWJS, "html", "", r"<astro-island", 90),
    ("Remix", FWJS, "html", "", r"window\.__remixContext", 90),
    ("SvelteKit", FWJS, "html", "", r"/_app/immutable/|__sveltekit_", 85),
    ("Blazor", FWJS, "asset", "", r"/_framework/blazor\.(?:webassembly|server|web)\.js", 95),
    ("Angular", FWJS, "dom", "[ng-version]", "ng-version", 95),
    ("Angular", FWJS, "html", "", rf'ng-version="{V}"', 95),
    ("AngularJS", FWJS, "dom", "[ng-app],[data-ng-app],.ng-scope", "", 80),
    ("AngularJS", FWJS, "js", "angular.version.full", "", 95),
    ("React", FWJS, "dom", "[data-reactroot]", "", 85),
    ("React", FWJS, "html", "", r"data-reactroot|data-reactid", 70),
    ("React", FWJS, "js", "React.version", "", 95),
    ("React", FWJS, "js", "special:react", "", 85),
    ("React", FWJS, "asset", "", rf"/react(?:-dom)?(?:[.-]{V})?(?:\.production)?(?:\.min)?\.js", 80),
    ("Vue.js", FWJS, "dom", "[data-v-app]", "", 85),
    ("Vue.js", FWJS, "html", "", r" data-v-[0-9a-f]{8}|data-server-rendered", 75),
    ("Vue.js", FWJS, "js", "Vue.version", "", 95),
    ("Vue.js", FWJS, "js", "special:vue", "", 92),
    ("Vue.js", FWJS, "asset", "", rf"/vue(?:[.-]{V})?(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js", 80),
    ("Svelte", FWJS, "html", "", r'class="[^"]*\bsvelte-[a-z0-9]{5,7}\b', 75),
    ("Svelte", FWJS, "js", "special:svelte", "", 85),
    ("Ember.js", FWJS, "js", "Ember.VERSION", "", 95),
    ("Backbone.js", FWJS, "js", "Backbone.VERSION", "", 95),
    ("Alpine.js", FWJS, "dom", "[x-data]", "", 65),
    ("Alpine.js", FWJS, "js", "Alpine.version", "", 95),
    ("Alpine.js", FWJS, "asset", "", rf"alpinejs(?:@{V})?|/alpine(?:[.-]{V})?(?:\.min)?\.js", 85),
    ("htmx", FWJS, "dom", "[hx-get],[hx-post],[hx-trigger]", "", 70),
    ("htmx", FWJS, "js", "htmx.version", "", 95),
    ("htmx", FWJS, "asset", "", rf"htmx(?:\.org)?(?:@|[.-]){V}?(?:\.min)?(?:\.js|/)", 85),
    ("Knockout.js", FWJS, "js", "ko.version", "", 95),
    ("Ext JS", FWJS, "js", "Ext.versions.extjs.version", "", 95),
    ("Hotwire Turbo", FWJS, "dom", "turbo-frame", "", 85),
    ("Livewire", FWJS, "dom", "[wire\\:id]", "", 88),
    ("Livewire", FWJS, "js", "Livewire", "", 92),
    ("Inertia.js", FWJS, "dom", "[data-page]#app", "", 80),
    # ───────── CMS ─────────
    ("WordPress", CMS, "meta", "generator", rf"wordpress\s*{V}?", 92),
    ("WordPress", CMS, "header", "link", r"api\.w\.org", 90),
    ("WordPress", CMS, "header", "x-pingback", r"xmlrpc\.php", 85),
    ("WordPress", CMS, "cookie", "wordpress_", "", 85),
    ("WordPress", CMS, "cookie", "wp-settings-", "", 85),
    ("WordPress", CMS, "asset", "", r"/wp-(?:content|includes)/", 85),
    ("WordPress", CMS, "html", "", r"/wp-(?:content|includes)/|wp-emoji-release\.min\.js", 80),
    ("WordPress", CMS, "html", "", r"""rel=["']https://api\.w\.org/""", 90),
    ("WordPress", CMS, "js", "wpApiSettings", "", 85),
    ("Joomla", CMS, "meta", "generator", rf"joomla!?\s*{V}?", 92),
    ("Joomla", CMS, "html", "", r"/media/(?:jui|system/js)/", 70),
    ("Joomla", CMS, "html", "", r"/components/com_", 75),
    ("Joomla", CMS, "url", "", r"[?&]option=com_", 75),
    ("Joomla", CMS, "js", "Joomla", "", 88),
    ("Drupal", CMS, "meta", "generator", rf"drupal\s*{VO}?", 92),
    ("Drupal", CMS, "header", "x-generator", rf"drupal\s*{VO}?", 95),
    ("Drupal", CMS, "header", "x-drupal-cache", r".", 95),
    ("Drupal", CMS, "header", "x-drupal-dynamic-cache", r".", 95),
    ("Drupal", CMS, "html", "", r"/sites/(?:default|all)/(?:files|modules|themes)/", 75),
    ("Drupal", CMS, "html", "", r"drupal-settings-json|data-drupal-", 88),
    ("Drupal", CMS, "js", "drupalSettings", "", 90),
    ("TYPO3", CMS, "meta", "generator", rf"typo3\s*(?:cms)?\s*{V}?", 92),
    ("TYPO3", CMS, "html", "", r"/typo3(?:conf|temp)/", 85),
    ("Ghost", CMS, "meta", "generator", rf"ghost\s*{V}?", 92),
    ("Wix", CMS, "meta", "generator", r"wix\.com", 92),
    ("Wix", CMS, "header", "x-wix-request-id", r".", 95),
    ("Wix", CMS, "asset", "", r"static\.wixstatic\.com|static\.parastorage\.com", 85),
    ("Squarespace", CMS, "asset", "", r"static1?\.squarespace\.com|assets\.squarespace\.com", 88),
    ("Webflow", CMS, "meta", "generator", r"webflow", 92),
    ("Webflow", CMS, "html", "", r"data-wf-page=", 90),
    ("Hugo", CMS, "meta", "generator", rf"hugo\s*{V}?", 92),
    ("Jekyll", CMS, "meta", "generator", rf"jekyll\s*v?{V}?", 92),
    ("Hexo", CMS, "meta", "generator", rf"hexo\s*{V}?", 92),
    ("Docusaurus", CMS, "meta", "generator", rf"docusaurus\s*v?{V}?", 92),
    ("Blogger", CMS, "meta", "generator", r"blogger", 92),
    ("Craft CMS", CMS, "header", "x-powered-by", r"craft cms", 95),
    ("Craft CMS", CMS, "cookie", "CRAFT_CSRF_TOKEN", "", 90),
    ("Concrete CMS", CMS, "meta", "generator", r"concrete5|concrete cms", 92),
    ("DNN", CMS, "cookie", "DotNetNukeAnonymous", "", 85),
    ("DNN", CMS, "html", "", r"/DesktopModules/", 80),
    ("Umbraco", CMS, "html", "", r"/umbraco/", 60),
    ("Sitecore", CMS, "cookie", "SC_ANALYTICS_GLOBAL_COOKIE", "", 88),
    ("Adobe Experience Manager", CMS, "html", "", r"/etc\.clientlibs/|/etc/designs/", 85),
    ("Liferay", CMS, "header", "liferay-portal", r"liferay[^\d]*" + VO + "?", 95),
    ("Liferay", CMS, "js", "Liferay", "", 92),
    ("Moodle", CMS, "cookie", "MoodleSession", "", 92),
    ("Moodle", CMS, "html", "", r"/theme/yui_combo\.php|/lib/javascript\.php|/theme/styles\.php", 80),
    ("MediaWiki", CMS, "meta", "generator", rf"mediawiki\s*{V}?", 92),
    ("MediaWiki", CMS, "js", "mw.config", "", 85),
    ("SharePoint", CMS, "header", "microsoftsharepointteamservices", rf"{V}", 95),
    ("SharePoint", CMS, "header", "x-sharepointhealthscore", r".", 90),
    ("Plone", CMS, "meta", "generator", r"plone", 92),
    ("Contao", CMS, "meta", "generator", r"contao", 92),
    ("phpBB", CMS, "cookie", "phpbb", "", 85),
    ("vBulletin", CMS, "meta", "generator", rf"vbulletin\s*{V}?", 92),
    ("Discourse", CMS, "meta", "generator", rf"discourse\s*{V}?", 92),
    ("Microsoft Exchange / OWA", COMP, "header", "x-owa-version", rf"{V}", 95),
    # ───────── E-commerce ─────────
    ("WooCommerce", ECO, "meta", "generator", rf"woocommerce\s*{V}?", 92),
    ("WooCommerce", ECO, "html", "", r'class="[^"]*\bwoocommerce\b|wc-ajax=', 70),
    ("WooCommerce", ECO, "js", "wc_add_to_cart_params", "", 88),
    ("Shopify", ECO, "header", "x-shopid", r".", 95),
    ("Shopify", ECO, "header", "x-shopify-stage", r".", 95),
    ("Shopify", ECO, "header", "powered-by", r"shopify", 95),
    ("Shopify", ECO, "asset", "", r"cdn\.shopify\.com", 85),
    ("Shopify", ECO, "js", "Shopify", "", 90),
    ("Magento", ECO, "html", "", r"/static/version\d+/frontend/|/skin/frontend/|Mage\.Cookies|mage/cookies", 85),
    ("Magento", ECO, "header", "x-magento-cache-debug", r".", 95),
    ("Magento", ECO, "header", "x-magento-tags", r".", 95),
    ("Magento", ECO, "cookie", "mage-cache-storage", "", 80),
    ("Magento", ECO, "cookie", "form_key", "", 55),
    ("PrestaShop", ECO, "meta", "generator", r"prestashop", 92),
    ("PrestaShop", ECO, "cookie", "PrestaShop-", "", 92),
    ("PrestaShop", ECO, "js", "prestashop", "", 88),
    ("OpenCart", ECO, "cookie", "OCSESSID", "", 88),
    ("OpenCart", ECO, "html", "", r"route=common/home|catalog/view/theme/", 75),
    ("BigCommerce", ECO, "asset", "", r"cdn\d*\.bigcommerce\.com", 85),
    ("Stripe", ECO, "asset", "", r"js\.stripe\.com", 95),
    ("PayPal", ECO, "asset", "", r"paypal\.com/sdk|paypalobjects\.com", 92),
    # ───────── Plugins WordPress (além dos detetados por caminho /wp-content/plugins/<slug>/) ─────────
    ("Yoast SEO", PLG, "html", "", rf"yoast seo(?: premium)? plugin v{V}", 95),
    ("Yoast SEO", PLG, "html", "", r"yoast-schema-graph", 85),
    ("Rank Math", PLG, "html", "", r"rank math seo", 80),
    ("Elementor", PLG, "meta", "generator", rf"elementor\s*{V}?", 92),
    ("WPBakery", PLG, "meta", "generator", r"powered by wpbakery", 92),
    ("Slider Revolution", PLG, "meta", "generator", rf"powered by slider revolution\s*{V}?", 92),
    ("WPML", PLG, "meta", "generator", rf"wpml\s+ver:{V}", 92),
    ("Site Kit by Google", PLG, "meta", "generator", rf"site kit by google\s*{V}?", 92),
    ("WP Rocket", CACHE, "html", "", r"this website is like a rocket|/cache/wp-rocket/", 92),
    ("W3 Total Cache", CACHE, "html", "", r"performance optimized by w3 total cache", 92),
    ("WP Super Cache", CACHE, "html", "", r"wp-super-cache", 88),
    ("WP Super Cache", CACHE, "header", "wp-super-cache", r".", 90),
    ("LiteSpeed Cache", CACHE, "header", "x-litespeed-cache", r".", 95),
    # ───────── Bibliotecas JS ─────────
    ("jQuery", LIB, "asset", "", _lib("jquery"), 85),
    ("jQuery", LIB, "js", "jQuery.fn.jquery", "", 95),
    ("jQuery UI", LIB, "asset", "", _lib("jquery-ui(?:\\.custom)?|jquery\\.ui(?:\\.core)?", "js|css"), 85),
    ("jQuery UI", LIB, "js", "jQuery.ui.version", "", 95),
    ("jQuery Migrate", LIB, "asset", "", _lib("jquery-migrate"), 85),
    ("jQuery Migrate", LIB, "js", "jQuery.migrateVersion", "", 95),
    ("Lodash", LIB, "asset", "", _lib("lodash(?:\\.core)?"), 85),
    ("Lodash", LIB, "js", "special:lodash", "", 92),
    ("Underscore.js", LIB, "asset", "", _lib("underscore(?:-min)?"), 85),
    ("Underscore.js", LIB, "js", "special:underscore", "", 90),
    ("Moment.js", LIB, "asset", "", _lib("moment(?:-with-locales)?"), 85),
    ("Moment.js", LIB, "js", "moment.version", "", 95),
    ("Modernizr", LIB, "asset", "", _lib("modernizr(?:[.-][\\w]+)?"), 85),
    ("Modernizr", LIB, "js", "Modernizr._version", "", 95),
    ("GSAP", LIB, "asset", "", _lib("gsap(?:\\.min)?|TweenMax|TweenLite"), 85),
    ("GSAP", LIB, "js", "gsap.version", "", 95),
    ("Swiper", LIB, "asset", "", _lib("swiper(?:-bundle)?", "js|css"), 85),
    ("Slick", LIB, "asset", "", _lib("slick(?:-carousel)?", "js|css"), 80),
    ("Owl Carousel", LIB, "asset", "", _lib("owl\\.carousel", "js|css"), 85),
    ("Select2", LIB, "asset", "", _lib("select2(?:\\.full)?", "js|css"), 85),
    ("Isotope", LIB, "asset", "", _lib("isotope(?:\\.pkgd)?"), 85),
    ("Chart.js", LIB, "asset", "", _lib("chart(?:\\.umd)?(?:\\.js)?", "js"), 70),
    ("Chart.js", LIB, "js", "Chart.version", "", 92),
    ("Three.js", LIB, "asset", "", _lib("three"), 80),
    ("Three.js", LIB, "js", "THREE.REVISION", "", 95),
    ("D3", LIB, "asset", "", _lib("d3(?:\\.v\\d+)?"), 80),
    ("D3", LIB, "js", "d3.version", "", 95),
    ("Popper", LIB, "asset", "", _lib("popper(?:\\.js)?"), 85),
    ("Axios", LIB, "asset", "", _lib("axios"), 85),
    ("Axios", LIB, "js", "axios.VERSION", "", 95),
    ("Handlebars", LIB, "asset", "", _lib("handlebars(?:\\.runtime)?"), 85),
    ("Handlebars", LIB, "js", "Handlebars.VERSION", "", 95),
    ("Leaflet", LIB, "asset", "", _lib("leaflet", "js|css"), 85),
    ("DataTables", LIB, "asset", "", _lib("jquery\\.dataTables|datatables", "js|css"), 85),
    ("Prototype", LIB, "js", "Prototype.Version", "", 95),
    ("MooTools", LIB, "js", "MooTools.version", "", 95),
    ("Dojo", LIB, "js", "dojo.version", "", 85),
    ("YUI", LIB, "js", "YUI.version", "", 95),
    ("Zepto", LIB, "js", "Zepto", "", 90),
    ("core-js", LIB, "js", "special:corejs", "", 92),
    ("Polyfill.io", LIB, "asset", "", r"polyfill\.io|polyfill\.min\.js", 80),
    ("Sentry", LIB, "js", "Sentry.SDK_VERSION", "", 95),
    ("Sentry", LIB, "asset", "", r"browser\.sentry-cdn\.com/" + VO + "?|js\\.sentry-cdn\\.com", 92),
    # ───────── UI / CSS / Fontes ─────────
    ("Bootstrap", UI, "asset", "", _lib("bootstrap", "js|css"), 82),
    ("Bootstrap", UI, "js", "bootstrap.Tooltip.VERSION", "", 95),
    ("Bootstrap", UI, "js", "jQuery.fn.tooltip.Constructor.VERSION", "", 88),
    ("Font Awesome", UI, "asset", "", rf"font-?awesome(?:[/@.-]{V})?", 85),
    ("Font Awesome", UI, "asset", "", r"kit\.fontawesome\.com|use\.fontawesome\.com", 92),
    ("Google Fonts", UI, "asset", "", r"fonts\.googleapis\.com|fonts\.gstatic\.com", 95),
    ("Adobe Fonts (Typekit)", UI, "asset", "", r"use\.typekit\.net|p\.typekit\.net", 95),
    ("Tailwind CSS", UI, "asset", "", rf"cdn\.tailwindcss\.com|tailwind(?:css)?(?:@{V})?(?:[.-][\w.]+)?\.(?:css|js)", 85),
    ("Tailwind CSS", UI, "html", "", r'class="[^"]*\b(?:bg|text)-(?:gray|slate|zinc|neutral)-\d{2,3}\b[^"]*\b(?:px|py|mx|my)-\d', 45),
    ("Bulma", UI, "asset", "", _lib("bulma", "css"), 85),
    ("Foundation", UI, "asset", "", _lib("foundation", "js|css"), 80),
    ("Foundation", UI, "js", "Foundation.version", "", 95),
    ("Materialize CSS", UI, "asset", "", _lib("materialize", "js|css"), 85),
    ("Semantic UI", UI, "asset", "", _lib("semantic", "js|css"), 80),
    ("Normalize.css", UI, "asset", "", _lib("normalize", "css"), 85),
    # ───────── CDN / Proxy / WAF ─────────
    ("Cloudflare", CDN, "header", "server", r"^cloudflare"),
    ("Cloudflare", CDN, "header", "cf-ray", r".", 95),
    ("Cloudflare", CDN, "header", "cf-cache-status", r".", 95),
    ("Cloudflare", CDN, "cookie", "__cf_bm", "", 85),
    ("Amazon CloudFront", CDN, "header", "x-amz-cf-id", r".", 95),
    ("Amazon CloudFront", CDN, "header", "via", r"cloudfront", 95),
    ("Amazon CloudFront", CDN, "header", "x-cache", r"cloudfront", 95),
    ("Akamai", CDN, "header", "x-akamai-transformed", r".", 95),
    ("Akamai", CDN, "header", "server", r"akamaighost|akamainetstorage", 95),
    ("Akamai", CDN, "header", "akamai-grn", r".", 95),
    ("Fastly", CDN, "header", "x-served-by", r"cache-", 75),
    ("Fastly", CDN, "header", "x-fastly-request-id", r".", 95),
    ("Fastly", CDN, "header", "fastly-restarts", r".", 95),
    ("Azure Front Door", CDN, "header", "x-azure-ref", r".", 92),
    ("Microsoft Azure", HOST, "header", "x-ms-request-id", r".", 55),
    ("Microsoft Azure", HOST, "cookie", "ARRAffinity", "", 85),
    ("Vercel", CDN, "header", "x-vercel-id", r".", 95),
    ("Vercel", CDN, "header", "server", r"^vercel", 95),
    ("Netlify", CDN, "header", "x-nf-request-id", r".", 95),
    ("Netlify", CDN, "header", "server", r"^netlify", 95),
    ("GitHub Pages", CDN, "header", "server", r"^github\.com", 95),
    ("GitHub Pages", CDN, "header", "x-github-request-id", r".", 85),
    ("KeyCDN", CDN, "header", "server", r"keycdn", 95),
    ("Bunny CDN", CDN, "header", "server", r"bunnycdn", 95),
    ("jsDelivr", LIBCDN, "asset", "", r"cdn\.jsdelivr\.net", 95),
    ("cdnjs", LIBCDN, "asset", "", r"cdnjs\.cloudflare\.com", 95),
    ("unpkg", LIBCDN, "asset", "", r"unpkg\.com", 95),
    ("Google Hosted Libraries", LIBCDN, "asset", "", r"ajax\.googleapis\.com", 95),
    ("Cloudflare WAF", WAF, "cookie", "__cf_bm", "", 70),
    ("Sucuri", WAF, "header", "x-sucuri-id", r".", 95),
    ("Sucuri", WAF, "header", "server", r"sucuri", 95),
    ("Imperva Incapsula", WAF, "cookie", "incap_ses_", "", 95),
    ("Imperva Incapsula", WAF, "cookie", "visid_incap_", "", 95),
    ("Imperva Incapsula", WAF, "header", "x-iinfo", r".", 90),
    ("AWS WAF", WAF, "cookie", "aws-waf-token", "", 90),
    ("AWS Elastic Load Balancing", WAF, "header", "server", r"awselb", 95),
    ("AWS Elastic Load Balancing", WAF, "cookie", "AWSALB", "", 90),
    ("F5 BIG-IP", WAF, "cookie", "BIGipServer", "", 85),
    ("F5 BIG-IP", WAF, "header", "server", r"big-?ip", 95),
    ("ModSecurity", WAF, "header", "server", r"mod_security|modsecurity", 90),
    ("Barracuda", WAF, "cookie", "barra_counter_session", "", 85),
    ("Citrix NetScaler", WAF, "cookie", "NSC_", "", 85),
    ("FortiWeb", WAF, "cookie", "FORTIWAFSID", "", 90),
    # ───────── Cache ─────────
    ("Varnish", CACHE, "header", "x-varnish", r".", 90),
    ("Varnish", CACHE, "header", "via", r"varnish", 90),
    ("Squid", CACHE, "header", "via", rf"squid(?:/{V})?", 90),
    ("Squid", CACHE, "header", "x-cache", r"squid", 85),
    # ───────── Componentes do servidor ─────────
    ("OpenSSL", COMP, "header", "server", r"openssl/(\d+(?:\.\d+)+[a-z]?)", 92),
    ("mod_ssl", COMP, "header", "server", rf"mod_ssl(?:/{V})?", 92),
    ("mod_perl", COMP, "header", "server", rf"mod_perl(?:/{V})?", 92),
    ("mod_wsgi", COMP, "header", "server", rf"mod_wsgi(?:/{V})?", 92),
    ("mod_fcgid", COMP, "header", "server", rf"mod_fcgid(?:/{V})?", 92),
    ("mod_jk", COMP, "header", "server", rf"mod_jk(?:/{V})?", 92),
    # ───────── Alojamento ─────────
    ("Amazon S3", HOST, "header", "server", r"amazons3", 95),
    ("Amazon Web Services", HOST, "header", "x-amz-request-id", r".", 65),
    ("Heroku", HOST, "header", "via", r"vegur|heroku", 92),
    ("Google Cloud", HOST, "header", "x-cloud-trace-context", r".", 75),
    ("Firebase", HOST, "header", "x-served-by", r"firebase", 90),
    ("WP Engine", HOST, "header", "x-powered-by", r"wp engine", 95),
    ("Pantheon", HOST, "header", "x-pantheon-styx-hostname", r".", 95),
    ("Kinsta", HOST, "header", "x-kinsta-cache", r".", 95),
    # ───────── Analytics, marketing, suporte, segurança ─────────
    ("Google Analytics", ANA, "asset", "", r"google-analytics\.com/(?:analytics|ga|urchin)\.js|googletagmanager\.com/gtag/js", 95),
    ("Google Analytics", ANA, "js", "GoogleAnalyticsObject", "", 90),
    ("Google Tag Manager", ANA, "asset", "", r"googletagmanager\.com/gtm\.js", 95),
    ("Google Tag Manager", ANA, "html", "", r"googletagmanager\.com/ns\.html|GTM-[A-Z0-9]{4,}", 80),
    ("Meta Pixel", ANA, "asset", "", r"connect\.facebook\.net/[^/]+/fbevents\.js", 95),
    ("Hotjar", ANA, "asset", "", r"static\.hotjar\.com", 95),
    ("Matomo", ANA, "asset", "", r"/(?:matomo|piwik)\.(?:js|php)", 90),
    ("Microsoft Clarity", ANA, "asset", "", r"clarity\.ms/tag", 95),
    ("HubSpot", ANA, "asset", "", r"js\.hs-scripts\.com|js\.hsforms\.net|js\.hs-analytics\.net|js\.hubspot\.com", 95),
    ("Plausible", ANA, "asset", "", r"plausible\.io/js", 95),
    ("Yandex Metrica", ANA, "asset", "", r"mc\.yandex\.ru", 95),
    ("LinkedIn Insight", ANA, "asset", "", r"snap\.licdn\.com", 95),
    ("Cookiebot", ANA, "asset", "", r"consent\.cookiebot\.com", 95),
    ("OneTrust", ANA, "asset", "", r"cdn\.cookielaw\.org|optanon", 92),
    ("Intercom", ANA, "asset", "", r"widget\.intercom\.io", 95),
    ("Zendesk", ANA, "asset", "", r"static\.zdassets\.com", 95),
    ("New Relic", ANA, "asset", "", r"js-agent\.newrelic\.com|bam\.nr-data\.net", 95),
    ("New Relic", ANA, "js", "NREUM", "", 95),
    ("YouTube (embed)", ANA, "asset", "", r"youtube\.com/embed|youtube-nocookie\.com", 95),
    ("reCAPTCHA", SEC, "asset", "", r"google\.com/recaptcha|gstatic\.com/recaptcha|recaptcha\.net", 95),
    ("hCaptcha", SEC, "asset", "", r"hcaptcha\.com", 95),
    ("Cloudflare Turnstile", SEC, "asset", "", r"challenges\.cloudflare\.com/turnstile", 95),
]


def _compile() -> list[Sig]:
    out: list[Sig] = []
    for i, row in enumerate(_RAW):
        name, cat, kind, key, rx = row[:5]
        conf = row[5] if len(row) > 5 else DEFAULT_CONF[kind]
        if kind == "dom":  # para o dom, o 5.º campo é o nome do atributo com a versão
            out.append(Sig(name, cat, kind, key, None, conf, i, attr=rx))
        else:
            out.append(Sig(name, cat, kind, key, re.compile(rx, re.I) if rx else None, conf, i))
    return out


SIGS: list[Sig] = _compile()
CATEGORY_OF: dict[str, str] = {}
for _s in SIGS:
    CATEGORY_OF.setdefault(_s.name, _s.category)
CATEGORY_OF.update({"Linux": OS, "Ubuntu": OS, "Python": LANG, "Java": LANG, "Ruby": LANG, "Node.js": LANG, "PHP": LANG,
                    "Erlang/Elixir": LANG, "MySQL / MariaDB": DB_CATEGORY})

# Nomes de produtos que já têm assinatura (para não os duplicar ao ler tokens "Produto/versão" do Server).
def norm_token(name: str) -> str:
    return re.sub(r"[\s_-]", "", name.lower())


KNOWN_TOKENS = {norm_token(s.name) for s in SIGS} | {norm_token(x) for x in (
    "apache", "nginx", "php", "openssl", "microsoft-iis", "apache-coyote", "microsoft-httpapi", "ubuntu", "debian",
    "centos", "unix", "win32", "win64", "litespeed", "express", "asp.net", "next.js", "gse", "gws", "cloudflare",
    "phusion_passenger", "ibm_http_server")}

# ─────────────── Implicações: se A existe, B quase de certeza também (fator = confiança de A × fator) ───────────────
IMPLIES: dict[str, list[tuple[str, float]]] = {
    "Microsoft IIS": [("Windows Server", 0.97)], "Microsoft HTTPAPI": [("Windows Server", 0.95)],
    "ASP.NET": [("Windows Server", 0.55)], "ASP.NET Core": [(".NET", 0.95)], "Kestrel": [("ASP.NET Core", 0.85)],
    "Apache Tomcat": [("Java", 0.95)], "Jetty": [("Java", 0.95)], "Oracle WebLogic": [("Java", 0.95)],
    "Gunicorn": [("Python", 0.97)], "Uvicorn": [("Python", 0.97)], "Werkzeug": [("Python", 0.97), ("Flask", 0.6)],
    "Phusion Passenger": [("Ruby", 0.7)], "OpenResty": [("nginx", 0.9)], "Tengine": [("nginx", 0.8)],
    "Cowboy": [("Erlang/Elixir", 0.9)], "mod_wsgi": [("Python", 0.95)], "mod_perl": [("Perl", 0.9)],
    "mod_jk": [("Java", 0.8)],
    "Ubuntu": [("Linux", 0.99)], "Debian": [("Linux", 0.99)], "CentOS": [("Linux", 0.99)], "Red Hat": [("Linux", 0.99)],
    "Fedora": [("Linux", 0.99)], "Amazon Linux": [("Linux", 0.99)], "Alpine Linux": [("Linux", 0.99)],
    "Laravel": [("PHP", 0.97)], "Symfony": [("PHP", 0.97)], "CodeIgniter": [("PHP", 0.97)], "CakePHP": [("PHP", 0.97)],
    "Yii": [("PHP", 0.97)], "Django": [("Python", 0.97)], "Flask": [("Python", 0.97)],
    "Ruby on Rails": [("Ruby", 0.97)], "Express": [("Node.js", 0.97)], "Spring": [("Java", 0.97)],
    "ASP.NET MVC": [("ASP.NET", 0.97)], "Blazor": [("ASP.NET Core", 0.9)],
    "Next.js": [("React", 0.95), ("Node.js", 0.7)], "Nuxt": [("Vue.js", 0.95), ("Node.js", 0.6)],
    "Gatsby": [("React", 0.95)], "Docusaurus": [("React", 0.9)], "Livewire": [("Laravel", 0.95)],
    "WordPress": [("PHP", 0.95)], "Joomla": [("PHP", 0.95)], "Drupal": [("PHP", 0.95)], "TYPO3": [("PHP", 0.95)],
    "Moodle": [("PHP", 0.95)], "MediaWiki": [("PHP", 0.95)], "Craft CMS": [("PHP", 0.95)],
    "Concrete CMS": [("PHP", 0.95)], "phpBB": [("PHP", 0.97)], "vBulletin": [("PHP", 0.97)], "Contao": [("PHP", 0.95)],
    "Magento": [("PHP", 0.95)], "PrestaShop": [("PHP", 0.95)], "OpenCart": [("PHP", 0.95)],
    "WooCommerce": [("WordPress", 0.95)], "Ghost": [("Node.js", 0.95)], "Discourse": [("Ruby on Rails", 0.9)],
    "Umbraco": [("ASP.NET", 0.9)], "DNN": [("ASP.NET", 0.95)], "Sitecore": [("ASP.NET", 0.9)],
    "SharePoint": [("ASP.NET", 0.95), ("Windows Server", 0.9)], "Microsoft Exchange / OWA": [("Windows Server", 0.95)],
    "Adobe Experience Manager": [("Java", 0.9)], "Liferay": [("Java", 0.95)], "Plone": [("Python", 0.95)],
}
PLUGIN_IMPLIES_WP = 0.9  # qualquer tecnologia da categoria "Plugin" implica WordPress

# Inferência da base de dados (quase nunca é visível por fora): (BD, confiança máxima).
DB_INFERENCE: dict[str, tuple[str, int]] = {
    "WordPress": ("MySQL / MariaDB", 60), "WooCommerce": ("MySQL / MariaDB", 60),
    "Joomla": ("MySQL / MariaDB", 55), "Magento": ("MySQL / MariaDB", 55),
    "PrestaShop": ("MySQL / MariaDB", 55), "OpenCart": ("MySQL / MariaDB", 55),
    "MediaWiki": ("MySQL / MariaDB", 45), "Moodle": ("MySQL / MariaDB / PostgreSQL", 40),
    "TYPO3": ("MySQL / MariaDB", 45), "Drupal": ("MySQL / MariaDB / PostgreSQL", 40),
    "ASP.NET": ("Microsoft SQL Server", 35), "SharePoint": ("Microsoft SQL Server", 70),
    "DNN": ("Microsoft SQL Server", 60), "Sitecore": ("Microsoft SQL Server", 50),
    "Umbraco": ("Microsoft SQL Server", 45),
}

# ─────────────── Plugins/temas de CMS identificados pelo caminho ───────────────
WP_PLUGINS: dict[str, tuple[str, str]] = {  # slug -> (nome, categoria)
    "woocommerce": ("WooCommerce", ECO), "elementor": ("Elementor", PLG), "elementor-pro": ("Elementor Pro", PLG),
    "contact-form-7": ("Contact Form 7", PLG), "js_composer": ("WPBakery", PLG), "jetpack": ("Jetpack", PLG),
    "wordfence": ("Wordfence", PLG), "revslider": ("Slider Revolution", PLG), "wordpress-seo": ("Yoast SEO", PLG),
    "seo-by-rank-math": ("Rank Math", PLG), "wp-rocket": ("WP Rocket", CACHE), "w3-total-cache": ("W3 Total Cache", CACHE),
    "wp-super-cache": ("WP Super Cache", CACHE), "litespeed-cache": ("LiteSpeed Cache", CACHE),
    "advanced-custom-fields": ("Advanced Custom Fields", PLG), "wpforms-lite": ("WPForms", PLG),
    "akismet": ("Akismet", PLG), "all-in-one-seo-pack": ("All in One SEO", PLG), "google-site-kit": ("Site Kit by Google", PLG),
    "sitepress-multilingual-cms": ("WPML", PLG), "polylang": ("Polylang", PLG), "wp-mail-smtp": ("WP Mail SMTP", PLG),
    "really-simple-ssl": ("Really Simple SSL", PLG), "updraftplus": ("UpdraftPlus", PLG), "tablepress": ("TablePress", PLG),
    "mailchimp-for-wp": ("Mailchimp for WP", PLG), "ninja-forms": ("Ninja Forms", PLG), "gravityforms": ("Gravity Forms", PLG),
    "duplicate-post": ("Duplicate Post", PLG), "classic-editor": ("Classic Editor", PLG),
    "cookie-law-info": ("CookieYes", PLG), "complianz-gdpr": ("Complianz", PLG), "wp-smushit": ("Smush", PLG),
}
WP_CORE_ASSET = re.compile(
    r"/wp-includes/(?:js/wp-emoji-release\.min\.js|js/wp-embed\.min\.js|js/wp-util\.min\.js|css/classic-themes\.min\.css|"
    r"css/dashicons\.min\.css|css/dist/block-library/[\w./-]+)\?(?:[^#\"']*&)?ver=" + V, re.I)
WP_COMPONENT = re.compile(r"/wp-content/(plugins|themes)/([A-Za-z0-9_.-]+)/[^\"'\s<>)]*", re.I)
DRUPAL_COMPONENT = re.compile(r"/(?:core/|sites/[^/\"']+/)?(modules|themes)/(?:contrib/|custom/)?([a-z0-9_]+)/", re.I)
JOOMLA_COMPONENT = re.compile(r"/(components|plugins|templates)/((?:com_|plg_)?[a-z0-9_-]+)/", re.I)

# Bibliotecas em CDNs públicos: o caminho traz o nome e a versão exatos.
CDN_PATHS = [
    re.compile(r"cdnjs\.cloudflare\.com/ajax/libs/([^/]+)/(\d[^/]*)/", re.I),
    re.compile(r"ajax\.googleapis\.com/ajax/libs/([^/]+)/(\d[^/]*)/", re.I),
    re.compile(r"cdn\.jsdelivr\.net/(?:npm|gh)/((?:@[^/@]+/)?[^@/]+)@(\d[^/]*)", re.I),
    re.compile(r"unpkg\.com/((?:@[^/@]+/)?[^@/]+)@(\d[^/]*)", re.I),
    re.compile(r"(?:stackpath|maxcdn)\.bootstrapcdn\.com/(bootstrap|font-awesome)/(\d[^/]*)/", re.I),
    re.compile(r"code\.jquery\.com/(jquery(?:-ui|-migrate|-mobile)?)-(\d[\d.]*?)(?:\.slim)?(?:\.min)?\.js", re.I),
    re.compile(r"code\.jquery\.com/(ui)/(\d[\d.]*)/", re.I),
    re.compile(r"cdn\.bootcdn\.net/ajax/libs/([^/]+)/(\d[^/]*)/", re.I),
    re.compile(r"cdn\.staticfile\.org/([^/]+)/(\d[^/]*)/", re.I),
]
CDN_LIBS = {
    "jquery": ("jQuery", LIB), "jqueryui": ("jQuery UI", LIB), "jquery-ui": ("jQuery UI", LIB), "ui": ("jQuery UI", LIB),
    "jquery-ui-dist": ("jQuery UI", LIB), "jquery-migrate": ("jQuery Migrate", LIB),
    "twitter-bootstrap": ("Bootstrap", UI), "bootstrap": ("Bootstrap", UI), "vue": ("Vue.js", FWJS), "react": ("React", FWJS),
    "react-dom": ("React", FWJS), "angular.js": ("AngularJS", FWJS), "angularjs": ("AngularJS", FWJS),
    "font-awesome": ("Font Awesome", UI), "@fortawesome/fontawesome-free": ("Font Awesome", UI),
    "lodash.js": ("Lodash", LIB), "lodash": ("Lodash", LIB), "underscore.js": ("Underscore.js", LIB),
    "underscore": ("Underscore.js", LIB), "moment.js": ("Moment.js", LIB), "moment": ("Moment.js", LIB), "gsap": ("GSAP", LIB),
    "swiper": ("Swiper", LIB), "three.js": ("Three.js", LIB), "three": ("Three.js", LIB), "d3": ("D3", LIB),
    "chart.js": ("Chart.js", LIB), "popper.js": ("Popper", LIB), "@popperjs/core": ("Popper", LIB),
    "alpinejs": ("Alpine.js", FWJS), "htmx.org": ("htmx", FWJS), "modernizr": ("Modernizr", LIB), "axios": ("Axios", LIB),
    "handlebars.js": ("Handlebars", LIB), "handlebars": ("Handlebars", LIB), "bulma": ("Bulma", UI),
    "backbone.js": ("Backbone.js", FWJS), "knockout": ("Knockout.js", FWJS), "ember.js": ("Ember.js", FWJS),
    "prototype": ("Prototype", LIB), "mootools": ("MooTools", LIB), "zepto": ("Zepto", LIB), "foundation": ("Foundation", UI),
    "materialize": ("Materialize CSS", UI), "semantic-ui": ("Semantic UI", UI), "tailwindcss": ("Tailwind CSS", UI),
    "leaflet": ("Leaflet", LIB), "select2": ("Select2", LIB), "slick-carousel": ("Slick", LIB), "datatables": ("DataTables", LIB),
    "datatables.net": ("DataTables", LIB), "owl-carousel": ("Owl Carousel", LIB), "owl.carousel": ("Owl Carousel", LIB),
    "normalize": ("Normalize.css", UI), "normalize.css": ("Normalize.css", UI), "vue-router": ("Vue Router", LIB),
    "vuex": ("Vuex", LIB), "pinia": ("Pinia", LIB), "rxjs": ("RxJS", LIB), "socket.io": ("Socket.IO", LIB),
    "socket.io-client": ("Socket.IO", LIB), "bootstrap-icons": ("Bootstrap Icons", UI),
}

# ─────────────── Assinaturas dentro de ficheiros JS/CSS (banners e constantes de versão) ───────────────
# (nome, categoria, regex com a versão no grupo 1, texto que tem de existir no ficheiro [opcional], confiança)
FILE_SIGS: list[tuple[str, str, "re.Pattern[str]", str, int]] = [(n, c, re.compile(r, re.I | re.S), h, cf) for n, c, r, h, cf in [
    ("jQuery", LIB, r"jQuery(?: JavaScript Library)? v" + V, "", 95),
    ("jQuery", LIB, r"\bjquery\s*:\s*[\"']" + V + r"[\"']", "jquery", 85),
    ("jQuery UI", LIB, r"jQuery UI(?: Core| - )?\s*-?\s*v?" + V, "jquery ui", 95),
    ("jQuery Migrate", LIB, r"jQuery Migrate(?: -)? v" + V, "", 95),
    ("Bootstrap", UI, r"Bootstrap(?:\.js)?\s+v" + V, "", 95),
    ("Font Awesome", UI, r"Font Awesome (?:Free|Pro)?\s*" + V, "", 95),
    ("Lodash", LIB, r"\bVERSION\s*=\s*['\"]" + V + r"['\"]", "lodash", 85),
    ("Underscore.js", LIB, r"Underscore\.js " + V, "", 95),
    ("Moment.js", LIB, r"//! moment\.js\s*\n//! version\s*:\s*" + V, "", 95),
    ("Moment.js", LIB, r"moment\.js[^\n]{0,40}\n[^\n]*version\s*:\s*" + V, "", 90),
    ("AngularJS", FWJS, r"AngularJS v" + V, "", 95),
    ("React", FWJS, r"@license React v" + V, "", 95),
    ("React", FWJS, r"React(?:DOM)?\s+v" + V, "react", 80),
    ("Vue.js", FWJS, r"Vue\.js v" + V, "", 95),
    ("Vue.js", FWJS, r"@vue/(?:shared|runtime-dom|runtime-core|reactivity) v" + V, "", 92),
    ("Popper", LIB, r"(?:Popper(?:\.js)?|@popperjs/core)\s+v" + V, "", 95),
    ("Chart.js", LIB, r"Chart\.js v" + V, "", 95),
    ("Swiper", LIB, r"Swiper(?: Bundle)? " + V, "swiper", 90),
    ("GSAP", LIB, r"GSAP " + V, "", 95),
    ("D3", LIB, r"d3js\.org\s+v" + V, "", 95),
    ("Modernizr", LIB, r"Modernizr\s+v?" + V, "", 95),
    ("Axios", LIB, r"axios v" + V, "", 95),
    ("Handlebars", LIB, r"handlebars v" + V, "", 92),
    ("Backbone.js", FWJS, r"Backbone\.js " + V, "", 95),
    ("Knockout.js", FWJS, r"Knockout JavaScript library v" + V, "", 95),
    ("Select2", LIB, r"Select2 " + V, "", 95),
    ("Owl Carousel", LIB, r"Owl Carousel v" + V, "", 95),
    ("DataTables", LIB, r"DataTables " + V, "", 92),
    ("Leaflet", LIB, r"Leaflet\s+" + V, "", 85),
    ("Tailwind CSS", UI, r"tailwindcss v" + V, "", 95),
    ("Normalize.css", UI, r"normalize\.css v" + V, "", 95),
    ("Sentry", LIB, r"@sentry/\w+\s+" + V, "", 85),
]]

# Domínios em que não vale a pena (ou não é permitido) ir buscar ficheiros para ler banners.
SKIP_FETCH_HOSTS = re.compile(
    r"(?:google-analytics|googletagmanager|doubleclick|googlesyndication|facebook|fbcdn|hotjar|clarity\.ms|linkedin|licdn|"
    r"twitter|youtube|ytimg|gstatic|google\.com|googleapis\.com/(?!ajax)|hubspot|hs-scripts|intercom|zdassets|cookielaw|"
    r"cookiebot|newrelic|nr-data|sentry|stripe|paypal|recaptcha|hcaptcha|tiktok|pinterest|adobedtm|criteo|hs-analytics)", re.I)
# CDNs públicos de bibliotecas onde é seguro pedir ficheiros mesmo sendo de terceiros.
LIB_CDN_HOSTS = {"cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com",
                 "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.bootcdn.net", "use.fontawesome.com",
                 "cdn.staticfile.org"}

# ─────────────── Inferência do SO ───────────────
# Pacote do servidor completo → (SO, versão). Usado quando o cabeçalho Server traz o sufixo da distribuição.
OS_INFERENCE: list[tuple[str, str, str]] = [
    (r"apache/2\.4\.58 \(ubuntu\)", "Ubuntu", "24.04"), (r"apache/2\.4\.52 \(ubuntu\)", "Ubuntu", "22.04"),
    (r"apache/2\.4\.41 \(ubuntu\)", "Ubuntu", "20.04"), (r"apache/2\.4\.29 \(ubuntu\)", "Ubuntu", "18.04"),
    (r"apache/2\.4\.18 \(ubuntu\)", "Ubuntu", "16.04"), (r"apache/2\.4\.7 \(ubuntu\)", "Ubuntu", "14.04"),
    (r"nginx/1\.24\.0 \(ubuntu\)", "Ubuntu", "24.04"), (r"nginx/1\.18\.0 \(ubuntu\)", "Ubuntu", "20.04 ou 22.04"),
    (r"nginx/1\.14\.0 \(ubuntu\)", "Ubuntu", "18.04"), (r"nginx/1\.10\.3 \(ubuntu\)", "Ubuntu", "16.04"),
    (r"apache/2\.4\.62 \(debian\)", "Debian", "12"), (r"apache/2\.4\.5[4-9] \(debian\)", "Debian", "11 ou 12"),
    (r"apache/2\.4\.38 \(debian\)", "Debian", "10"), (r"apache/2\.4\.25 \(debian\)", "Debian", "9"),
    (r"apache/2\.4\.10 \(debian\)", "Debian", "8"), (r"apache/2\.4\.6 \(centos\)", "CentOS", "7"),
    (r"apache/2\.4\.37 \(centos", "CentOS", "8"), (r"apache/2\.2\.15 \(centos\)", "CentOS", "6"),
    (r"microsoft-iis/10\.0", "Windows Server", "2016, 2019 ou 2022"), (r"microsoft-iis/8\.5", "Windows Server", "2012 R2"),
    (r"microsoft-iis/8\.0", "Windows Server", "2012"), (r"microsoft-iis/7\.5", "Windows Server", "2008 R2"),
    (r"microsoft-iis/7\.0", "Windows Server", "2008"), (r"microsoft-iis/6\.0", "Windows Server", "2003"),
]
# Versão empacotada (Apache/nginx/PHP) → release da distribuição. Só serve quando o SO já foi detetado.
DISTRO_MAP: dict[str, dict[str, dict[str, str]]] = {
    "Ubuntu": {
        "Apache": {"2.4.7": "14.04", "2.4.18": "16.04", "2.4.29": "18.04", "2.4.41": "20.04", "2.4.52": "22.04", "2.4.58": "24.04"},
        "nginx": {"1.4.6": "14.04", "1.10.3": "16.04", "1.14.0": "18.04", "1.18.0": "20.04 ou 22.04", "1.24.0": "24.04"},
        "PHP": {"5.5": "14.04", "7.0": "16.04", "7.2": "18.04", "7.4": "20.04", "8.1": "22.04", "8.3": "24.04"},
    },
    "Debian": {
        "Apache": {"2.4.10": "8", "2.4.25": "9", "2.4.38": "10"},
        "nginx": {"1.6.2": "8", "1.10.3": "9", "1.14.2": "10", "1.18.0": "11", "1.22.1": "12"},
        "PHP": {"5.6": "8", "7.0": "9", "7.3": "10", "7.4": "11", "8.2": "12"},
    },
    "CentOS": {"Apache": {"2.2.15": "6", "2.4.6": "7", "2.4.37": "8"}},
}
