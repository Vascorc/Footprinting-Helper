"""Deteção de tecnologias por assinaturas (estilo Wappalyzer), com confiança e evidências."""
from __future__ import annotations

import re
from typing import Any

import httpx
from bs4 import BeautifulSoup

# Cada assinatura: (nome, categoria, tipo, chave, regex). O grupo 1 do regex, se existir, e a versão.
# tipo: header | cookie | meta | html | script | url
# Pesos de confiança por tipo de evidência.
WEIGHTS = {"header": 85, "meta": 80, "cookie": 70, "script": 65, "html": 55, "url": 50}

V = r"[/ ]?v?(\d+(?:\.\d+){0,3})?"
SIGS: list[tuple[str, str, str, str, str]] = [
    # Servidores web
    ("Apache", "Servidor web", "header", "server", r"apache(?:/(\d+(?:\.\d+)+))?"),
    ("nginx", "Servidor web", "header", "server", r"nginx(?:/(\d+(?:\.\d+)+))?"),
    ("Microsoft IIS", "Servidor web", "header", "server", r"microsoft-iis(?:/(\d+(?:\.\d+)+))?"),
    ("LiteSpeed", "Servidor web", "header", "server", r"litespeed"),
    ("OpenResty", "Servidor web", "header", "server", r"openresty(?:/(\d+(?:\.\d+)+))?"),
    ("Caddy", "Servidor web", "header", "server", r"caddy"),
    ("Apache Tomcat", "Servidor web", "header", "server", r"(?:apache-coyote|tomcat)(?:/(\d+(?:\.\d+)+))?"),
    ("Jetty", "Servidor web", "header", "server", r"jetty\(?(\d+(?:\.\d+)+)?"),
    ("Gunicorn", "Servidor web", "header", "server", r"gunicorn(?:/(\d+(?:\.\d+)+))?"),
    ("Kestrel", "Servidor web", "header", "server", r"kestrel"),
    ("Google Frontend", "Servidor web", "header", "server", r"gse|gws|google frontend"),
    # Sistemas operativos
    ("Ubuntu", "Sistema operativo", "header", "server", r"\(ubuntu\)"),
    ("Debian", "Sistema operativo", "header", "server", r"\(debian\)"),
    ("CentOS", "Sistema operativo", "header", "server", r"\(centos\)"),
    ("Red Hat", "Sistema operativo", "header", "server", r"\(red hat"),
    ("Windows Server", "Sistema operativo", "header", "server", r"microsoft-iis|win32|win64"),
    ("Unix", "Sistema operativo", "header", "server", r"\(unix\)"),
    # Linguagens
    ("PHP", "Linguagem", "header", "x-powered-by", r"php(?:/(\d+(?:\.\d+)+))?"),
    ("PHP", "Linguagem", "cookie", "PHPSESSID", r""),
    ("ASP.NET", "Linguagem", "header", "x-powered-by", r"asp\.net"),
    ("ASP.NET", "Linguagem", "header", "x-aspnet-version", r"(\d+(?:\.\d+)+)"),
    ("ASP.NET", "Linguagem", "cookie", "ASP.NET_SessionId", r""),
    ("Java", "Linguagem", "cookie", "JSESSIONID", r""),
    ("Java", "Linguagem", "header", "x-powered-by", r"servlet|jsp|jboss"),
    ("Node.js", "Linguagem", "header", "x-powered-by", r"express|next\.js|node"),
    ("Python", "Linguagem", "header", "server", r"python(?:/(\d+(?:\.\d+)+))?|gunicorn|uvicorn|werkzeug"),
    ("Ruby", "Linguagem", "header", "x-powered-by", r"phusion passenger|ruby"),
    ("Ruby", "Linguagem", "header", "server", r"passenger|puma|unicorn"),
    # Frameworks
    ("Express", "Framework", "header", "x-powered-by", r"express"),
    ("Next.js", "Framework", "header", "x-powered-by", r"next\.js\s*(\d+(?:\.\d+)+)?"),
    ("Next.js", "Framework", "html", "", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", "Framework", "html", "", r"__NUXT__|/_nuxt/"),
    ("Laravel", "Framework", "cookie", "laravel_session", r""),
    ("Laravel", "Framework", "cookie", "XSRF-TOKEN", r""),
    ("Symfony", "Framework", "header", "x-debug-token", r"."),
    ("Django", "Framework", "cookie", "csrftoken", r""),
    ("Django", "Framework", "html", "", r"csrfmiddlewaretoken"),
    ("Flask", "Framework", "header", "server", r"werkzeug(?:/(\d+(?:\.\d+)+))?"),
    ("Ruby on Rails", "Framework", "header", "x-runtime", r"^\d"),
    ("Ruby on Rails", "Framework", "meta", "csrf-param", r"authenticity_token"),
    ("Spring", "Framework", "header", "x-application-context", r"."),
    ("CodeIgniter", "Framework", "cookie", "ci_session", r""),
    ("CakePHP", "Framework", "cookie", "CAKEPHP", r""),
    ("ASP.NET MVC", "Framework", "header", "x-aspnetmvc-version", r"(\d+(?:\.\d+)+)"),
    ("Angular", "Framework JS", "html", "", r"ng-version=\"(\d+(?:\.\d+)+)\""),
    ("AngularJS", "Framework JS", "html", "", r"\sng-app[=\s>]"),
    ("React", "Framework JS", "html", "", r"data-reactroot|data-reactid"),
    ("React", "Framework JS", "script", "", r"react(?:-dom)?[.-](\d+(?:\.\d+)+)?(?:\.min)?\.js|react(?:-dom)?@(\d+(?:\.\d+)+)"),
    ("Vue.js", "Framework JS", "html", "", r"data-v-[0-9a-f]{8}|data-server-rendered"),
    ("Vue.js", "Framework JS", "script", "", r"vue(?:@|[.-])(\d+(?:\.\d+)+)?(?:\.min)?(?:\.js|/)"),
    ("Svelte", "Framework JS", "html", "", r"class=\"[^\"]*svelte-[0-9a-z]{6}"),
    ("Astro", "Framework JS", "meta", "generator", r"astro\s*v?(\d+(?:\.\d+)+)?"),
    ("Gatsby", "Framework JS", "meta", "generator", r"gatsby\s*(\d+(?:\.\d+)+)?"),
    # CMS
    ("WordPress", "CMS", "meta", "generator", r"wordpress\s*(\d+(?:\.\d+)+)?"),
    ("WordPress", "CMS", "html", "", r"/wp-content/|/wp-includes/"),
    ("Joomla", "CMS", "meta", "generator", r"joomla!?\s*(\d+(?:\.\d+)+)?"),
    ("Joomla", "CMS", "html", "", r"/media/jui/|/components/com_"),
    ("Drupal", "CMS", "meta", "generator", r"drupal\s*(\d+(?:\.\d+)*)?"),
    ("Drupal", "CMS", "header", "x-generator", r"drupal\s*(\d+(?:\.\d+)*)?"),
    ("Drupal", "CMS", "header", "x-drupal-cache", r"."),
    ("Drupal", "CMS", "html", "", r"/sites/default/files/|drupal-settings-json"),
    ("TYPO3", "CMS", "meta", "generator", r"typo3\s*(?:cms)?\s*(\d+(?:\.\d+)+)?"),
    ("Ghost", "CMS", "meta", "generator", r"ghost\s*(\d+(?:\.\d+)+)?"),
    ("Wix", "CMS", "meta", "generator", r"wix\.com"),
    ("Wix", "CMS", "html", "", r"static\.wixstatic\.com|static\.parastorage\.com"),
    ("Squarespace", "CMS", "html", "", r"static1?\.squarespace\.com"),
    ("Webflow", "CMS", "meta", "generator", r"webflow"),
    ("Hugo", "CMS", "meta", "generator", r"hugo\s*(\d+(?:\.\d+)+)?"),
    ("Jekyll", "CMS", "meta", "generator", r"jekyll\s*v?(\d+(?:\.\d+)+)?"),
    ("Blogger", "CMS", "meta", "generator", r"blogger"),
    ("DNN", "CMS", "cookie", "DotNetNukeAnonymous", r""),
    ("Umbraco", "CMS", "html", "", r"/umbraco/"),
    ("Sitecore", "CMS", "cookie", "SC_ANALYTICS_GLOBAL_COOKIE", r""),
    ("Adobe Experience Manager", "CMS", "html", "", r"/etc\.clientlibs/|/etc/designs/"),
    ("Liferay", "CMS", "header", "liferay-portal", r"(.+)"),
    ("Moodle", "CMS", "cookie", "MoodleSession", r""),
    ("MediaWiki", "CMS", "meta", "generator", r"mediawiki\s*(\d+(?:\.\d+)+)?"),
    ("SharePoint", "CMS", "header", "microsoftsharepointteamservices", r"(\d+(?:\.\d+)+)"),
    # E-commerce
    ("WooCommerce", "E-commerce", "html", "", r"/wp-content/plugins/woocommerce/|woocommerce-"),
    ("Shopify", "E-commerce", "html", "", r"cdn\.shopify\.com|Shopify\.theme"),
    ("Shopify", "E-commerce", "header", "x-shopid", r"."),
    ("Magento", "E-commerce", "html", "", r"/static/version\d+/frontend/|Mage\.Cookies|mage/cookies"),
    ("Magento", "E-commerce", "cookie", "mage-cache-storage", r""),
    ("PrestaShop", "E-commerce", "meta", "generator", r"prestashop"),
    ("PrestaShop", "E-commerce", "cookie", "PrestaShop-", r""),
    ("OpenCart", "E-commerce", "cookie", "OCSESSID", r""),
    ("BigCommerce", "E-commerce", "html", "", r"cdn\d*\.bigcommerce\.com"),
    # Plugins e temas WordPress
    ("Yoast SEO", "Plugin", "html", "", r"yoast seo plugin v?(\d+(?:\.\d+)+)?|yoast-schema-graph"),
    ("Elementor", "Plugin", "html", "", r"/wp-content/plugins/elementor/[^\"']*?(?:ver=(\d+(?:\.\d+)+))?"),
    ("Contact Form 7", "Plugin", "html", "", r"/wp-content/plugins/contact-form-7/[^\"']*?(?:ver=(\d+(?:\.\d+)+))?"),
    ("WPBakery", "Plugin", "html", "", r"/wp-content/plugins/js_composer/"),
    ("Jetpack", "Plugin", "html", "", r"/wp-content/plugins/jetpack/"),
    ("Wordfence", "Plugin", "html", "", r"/wp-content/plugins/wordfence/"),
    ("WP Rocket", "Plugin", "html", "", r"wp-rocket|/cache/wp-rocket/"),
    ("Slider Revolution", "Plugin", "html", "", r"/wp-content/plugins/revslider/"),
    # Bibliotecas JS
    ("jQuery", "Biblioteca JS", "script", "", r"jquery[.-](\d+(?:\.\d+)+)(?:\.slim)?(?:\.min)?\.js|jquery(?:\.min)?\.js\?ver=(\d+(?:\.\d+)+)|jquery@(\d+(?:\.\d+)+)|/jquery/(\d+(?:\.\d+)+)/"),
    ("jQuery UI", "Biblioteca JS", "script", "", r"jquery-ui[.-]?(\d+(?:\.\d+)+)?"),
    ("jQuery Migrate", "Biblioteca JS", "script", "", r"jquery-migrate[.-]?(\d+(?:\.\d+)+)?"),
    ("Bootstrap", "Biblioteca JS", "script", "", r"bootstrap(?:\.bundle)?(?:[.-]|@|/)(\d+(?:\.\d+)+)?(?:/|\.min\.js|\.js)"),
    ("Bootstrap", "Biblioteca JS", "html", "", r"bootstrap(?:@|/)(\d+(?:\.\d+)+)/(?:dist/)?css"),
    ("Modernizr", "Biblioteca JS", "script", "", r"modernizr[.-]?(\d+(?:\.\d+)+)?"),
    ("Lodash", "Biblioteca JS", "script", "", r"lodash(?:@|[.-])(\d+(?:\.\d+)+)?"),
    ("Moment.js", "Biblioteca JS", "script", "", r"moment(?:@|[.-])(\d+(?:\.\d+)+)?(?:\.min)?\.js|/moment\.js/(\d+(?:\.\d+)+)"),
    ("Axios", "Biblioteca JS", "script", "", r"axios(?:@|/)(\d+(?:\.\d+)+)?"),
    ("D3", "Biblioteca JS", "script", "", r"d3(?:@|\.v)(\d+(?:\.\d+)*)"),
    ("Alpine.js", "Biblioteca JS", "script", "", r"alpinejs(?:@(\d+(?:\.\d+)+))?"),
    ("htmx", "Biblioteca JS", "script", "", r"htmx(?:\.org)?(?:@(\d+(?:\.\d+)+))?"),
    ("Swiper", "Biblioteca JS", "script", "", r"swiper(?:@|[.-])(\d+(?:\.\d+)+)?"),
    ("Font Awesome", "Biblioteca JS", "html", "", r"font-?awesome(?:[/@-](\d+(?:\.\d+)+))?"),
    ("Tailwind CSS", "Biblioteca JS", "html", "", r"cdn\.tailwindcss\.com|tailwind(?:css)?(?:@(\d+(?:\.\d+)+))?(?:\.min)?\.css"),
    ("reCAPTCHA", "Biblioteca JS", "script", "", r"google\.com/recaptcha|recaptcha/api\.js"),
    ("hCaptcha", "Biblioteca JS", "script", "", r"hcaptcha\.com"),
    # CDN
    ("Cloudflare", "CDN", "header", "server", r"cloudflare"),
    ("Cloudflare", "CDN", "header", "cf-ray", r"."),
    ("Amazon CloudFront", "CDN", "header", "x-amz-cf-id", r"."),
    ("Amazon CloudFront", "CDN", "header", "via", r"cloudfront"),
    ("Akamai", "CDN", "header", "x-akamai-transformed", r"."),
    ("Akamai", "CDN", "header", "server", r"akamaighost|akamainetstorage"),
    ("Fastly", "CDN", "header", "x-served-by", r"cache-"),
    ("Fastly", "CDN", "header", "x-fastly-request-id", r"."),
    ("Azure Front Door", "CDN", "header", "x-azure-ref", r"."),
    ("Vercel", "CDN", "header", "x-vercel-id", r"."),
    ("Netlify", "CDN", "header", "x-nf-request-id", r"."),
    ("GitHub Pages", "CDN", "header", "server", r"github\.com"),
    ("KeyCDN", "CDN", "header", "server", r"keycdn"),
    ("Bunny CDN", "CDN", "header", "server", r"bunnycdn"),
    ("jsDelivr", "CDN de bibliotecas", "script", "", r"cdn\.jsdelivr\.net"),
    ("cdnjs", "CDN de bibliotecas", "script", "", r"cdnjs\.cloudflare\.com"),
    ("unpkg", "CDN de bibliotecas", "script", "", r"unpkg\.com"),
    # WAF
    ("Cloudflare WAF", "WAF", "cookie", "__cf_bm", r""),
    ("Sucuri", "WAF", "header", "x-sucuri-id", r"."),
    ("Sucuri", "WAF", "header", "server", r"sucuri"),
    ("Imperva Incapsula", "WAF", "cookie", "incap_ses_", r""),
    ("Imperva Incapsula", "WAF", "header", "x-iinfo", r"."),
    ("AWS WAF", "WAF", "cookie", "aws-waf-token", r""),
    ("F5 BIG-IP", "WAF", "cookie", "BIGipServer", r""),
    ("F5 BIG-IP", "WAF", "header", "server", r"big-?ip"),
    ("ModSecurity", "WAF", "header", "server", r"mod_security|modsecurity"),
    ("Barracuda", "WAF", "cookie", "barra_counter_session", r""),
    ("Citrix NetScaler", "WAF", "cookie", "NSC_", r""),
    ("FortiWeb", "WAF", "cookie", "FORTIWAFSID", r""),
    # Cache
    ("Varnish", "Cache", "header", "x-varnish", r"."),
    ("Varnish", "Cache", "header", "via", r"varnish"),
    ("Squid", "Cache", "header", "via", r"squid(?:/(\d+(?:\.\d+)+))?"),
    ("WP Super Cache", "Cache", "header", "wp-super-cache", r"."),
    ("W3 Total Cache", "Cache", "html", "", r"w3 total cache"),
    ("LiteSpeed Cache", "Cache", "header", "x-litespeed-cache", r"."),
    # Componentes do servidor
    ("OpenSSL", "Componente", "header", "server", r"openssl/(\d+(?:\.\d+)+[a-z]?)"),
    ("mod_ssl", "Componente", "header", "server", r"mod_ssl(?:/(\d+(?:\.\d+)+))?"),
    ("mod_perl", "Componente", "header", "server", r"mod_perl(?:/(\d+(?:\.\d+)+))?"),
    ("Phusion Passenger", "Componente", "header", "server", r"passenger\s*(\d+(?:\.\d+)+)?"),
    # Analytics e marketing
    ("Google Analytics", "Analytics", "script", "", r"google-analytics\.com/|googletagmanager\.com/gtag/js"),
    ("Google Tag Manager", "Analytics", "script", "", r"googletagmanager\.com/gtm\.js"),
    ("Google Tag Manager", "Analytics", "html", "", r"googletagmanager\.com/ns\.html|GTM-[A-Z0-9]{4,}"),
    ("Meta Pixel", "Analytics", "html", "", r"connect\.facebook\.net/[^\"']+/fbevents\.js"),
    ("Hotjar", "Analytics", "html", "", r"static\.hotjar\.com"),
    ("Matomo", "Analytics", "html", "", r"matomo\.js|piwik\.js"),
    ("Microsoft Clarity", "Analytics", "html", "", r"clarity\.ms/tag"),
    ("HubSpot", "Analytics", "script", "", r"js\.hs-scripts\.com|js\.hubspot\.com"),
    ("Plausible", "Analytics", "script", "", r"plausible\.io/js"),
    ("LinkedIn Insight", "Analytics", "html", "", r"snap\.licdn\.com"),
    ("Cookiebot", "Analytics", "script", "", r"consent\.cookiebot\.com"),
    ("OneTrust", "Analytics", "script", "", r"cdn\.cookielaw\.org|onetrust"),
    ("Intercom", "Analytics", "html", "", r"widget\.intercom\.io"),
    ("Zendesk", "Analytics", "html", "", r"static\.zdassets\.com"),
    ("Sentry", "Analytics", "script", "", r"browser\.sentry-cdn\.com/(\d+(?:\.\d+)+)?|sentry\.io"),
    ("New Relic", "Analytics", "html", "", r"js-agent\.newrelic\.com|NREUM"),
    # Alojamento
    ("Amazon S3", "Alojamento", "header", "server", r"amazons3"),
    ("Amazon Web Services", "Alojamento", "header", "x-amz-request-id", r"."),
    ("Heroku", "Alojamento", "header", "via", r"vegur|heroku"),
    ("Google Cloud", "Alojamento", "header", "x-cloud-trace-context", r"."),
    ("Firebase", "Alojamento", "header", "x-served-by", r"firebase"),
    ("WP Engine", "Alojamento", "header", "x-powered-by", r"wp engine"),
    ("Pantheon", "Alojamento", "header", "x-pantheon-styx-hostname", r"."),
    ("Kinsta", "Alojamento", "header", "x-kinsta-cache", r"."),
]

# Inferência da versão do SÓ a partir do pacote do servidor.
OS_INFERENCE: list[tuple[str, str, str]] = [
    (r"apache/2\.4\.58 \(ubuntu\)", "Ubuntu", "24.04"),
    (r"apache/2\.4\.52 \(ubuntu\)", "Ubuntu", "22.04"),
    (r"apache/2\.4\.41 \(ubuntu\)", "Ubuntu", "20.04"),
    (r"apache/2\.4\.29 \(ubuntu\)", "Ubuntu", "18.04"),
    (r"apache/2\.4\.18 \(ubuntu\)", "Ubuntu", "16.04"),
    (r"apache/2\.4\.7 \(ubuntu\)", "Ubuntu", "14.04"),
    (r"nginx/1\.24\.0 \(ubuntu\)", "Ubuntu", "24.04"),
    (r"nginx/1\.18\.0 \(ubuntu\)", "Ubuntu", "20.04 ou 22.04"),
    (r"nginx/1\.14\.0 \(ubuntu\)", "Ubuntu", "18.04"),
    (r"nginx/1\.10\.3 \(ubuntu\)", "Ubuntu", "16.04"),
    (r"apache/2\.4\.62 \(debian\)", "Debian", "12"),
    (r"apache/2\.4\.5[4-9] \(debian\)", "Debian", "11 ou 12"),
    (r"apache/2\.4\.38 \(debian\)", "Debian", "10"),
    (r"apache/2\.4\.25 \(debian\)", "Debian", "9"),
    (r"apache/2\.4\.10 \(debian\)", "Debian", "8"),
    (r"apache/2\.4\.6 \(centos\)", "CentOS", "7"),
    (r"apache/2\.4\.37 \(centos", "CentOS", "8"),
    (r"apache/2\.2\.15 \(centos\)", "CentOS", "6"),
    (r"microsoft-iis/10\.0", "Windows Server", "2016, 2019 ou 2022"),
    (r"microsoft-iis/8\.5", "Windows Server", "2012 R2"),
    (r"microsoft-iis/8\.0", "Windows Server", "2012"),
    (r"microsoft-iis/7\.5", "Windows Server", "2008 R2"),
    (r"microsoft-iis/7\.0", "Windows Server", "2008"),
    (r"microsoft-iis/6\.0", "Windows Server", "2003"),
]

PROXY_CATEGORIES = {"CDN", "WAF", "Cache"}


def _add(found: dict[str, dict[str, Any]], name: str, category: str, kind: str,
         evidence: str, version: str | None) -> None:
    entry = found.setdefault(name, {"name": name, "category": category, "version": None,
                                    "confidence": 0, "version_confidence": 0, "evidence": []})
    if evidence not in entry["evidence"]:
        entry["evidence"].append(evidence)
    weight = WEIGHTS[kind]
    # Evidências independentes somam: 1 - produto das probabilidades de erro.
    entry["confidence"] = round(100 - (100 - entry["confidence"]) * (100 - weight) / 100)
    if version:
        if entry["version"] and entry["version"] != version:
            entry.setdefault("version_conflicts", [])
            if version not in entry["version_conflicts"]:
                entry["version_conflicts"].append(version)
        elif not entry["version"]:
            entry["version"] = version
            entry["version_confidence"] = weight


def detect_technologies(response: httpx.Response, html: str | None = None) -> dict[str, Any]:
    html = html if html is not None else (response.text if "html" in response.headers.get("content-type", "") else "")
    soup = BeautifulSoup(html, "lxml") if html else None
    headers = {k.lower(): v for k, v in response.headers.items()}
    cookie_names = list(response.cookies.keys())
    for raw in response.headers.get_list("set-cookie"):
        cookie_names.append(raw.split("=", 1)[0].strip())
    metas: dict[str, str] = {}
    scripts: list[str] = []
    if soup:
        for m in soup.find_all("meta"):
            key = (m.get("name") or m.get("property") or "").lower()
            if key and m.get("content"):
                metas[key] = m["content"]
        scripts = [s["src"] for s in soup.find_all("script", src=True)]

    found: dict[str, dict[str, Any]] = {}
    for name, category, kind, key, pattern in SIGS:
        rx = re.compile(pattern, re.I) if pattern else None
        if kind == "header":
            value = headers.get(key)
            if value is None:
                continue
            m = rx.search(value)
            if m:
                _add(found, name, category, kind, f"Cabeçalho {key}: {value[:120]}", _ver(m))
        elif kind == "cookie":
            for c in cookie_names:
                if c.lower().startswith(key.lower()):
                    _add(found, name, category, kind, f"Cookie {c}", None)
                    break
        elif kind == "meta":
            value = metas.get(key)
            if value:
                m = rx.search(value)
                if m:
                    _add(found, name, category, kind, f"Meta {key}: {value[:120]}", _ver(m))
        elif kind == "script":
            for src in scripts:
                m = rx.search(src)
                if m:
                    _add(found, name, category, kind, f"Script {src[:140]}", _ver(m))
                    break
        elif kind == "html" and html:
            m = rx.search(html)
            if m:
                _add(found, name, category, kind, f"HTML: {m.group(0)[:100]}", _ver(m))

    warnings: list[str] = []
    server = headers.get("server", "").lower()
    os_guess = None
    for pattern, os_name, os_version in OS_INFERENCE:
        if re.search(pattern, server):
            os_guess = {"name": os_name, "version": os_version, "confidence": 70,
                        "evidence": f"Pacote do servidor: {headers.get('server')}"}
            if os_name in found:
                found[os_name]["version"] = os_version
                found[os_name]["version_confidence"] = 70
                found[os_name]["evidence"].append(os_guess["evidence"] + " (versão inferida pelo pacote)")
            break

    proxies = [t["name"] for t in found.values() if t["category"] in PROXY_CATEGORIES]
    if proxies:
        warnings.append("Ha um intermediário à frente do servidor (" + ", ".join(sorted(set(proxies))) +
                        "). O cabeçalho Server e o IP podem ser do intermediário e não da origem.")
    for cat in ("Servidor web", "CMS"):
        names = [t["name"] for t in found.values() if t["category"] == cat]
        if len(names) > 1 and not (cat == "Servidor web" and proxies):
            warnings.append(f"Evidências contraditórias em '{cat}': " + ", ".join(names) + ".")
    for t in found.values():
        if t.get("version_conflicts"):
            warnings.append(f"{t['name']}: versões diferentes detetadas ({t['version']}, " +
                            ", ".join(t["version_conflicts"]) + ").")

    techs = sorted(found.values(), key=lambda t: (t["category"], -t["confidence"], t["name"]))
    return {
        "technologies": techs,
        "versions_exposed": [t for t in techs if t["version"]],
        "os_inference": os_guess,
        "warnings": warnings,
        "signature_count": len(SIGS),
    }


def _ver(match: re.Match) -> str | None:
    for g in match.groups():
        if g:
            return g
    return None
