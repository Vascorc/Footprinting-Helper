"""Catálogo das ferramentas que a aplicação usa por trás, para a página "Ferramentas usadas".

Cada entrada diz com que ferramenta (biblioteca, programa externo, serviço online ou técnica própria) a aplicação
descobre cada coisa, como o faz, a quem faz pedidos e a ferramenta clássica de footprinting equivalente. Quando um
módulo passar a usar outra ferramenta, atualize aqui a entrada correspondente.
"""
from __future__ import annotations

from typing import TypedDict


class Tool(TypedDict):
    area: str          # filtro na página (ver AREAS)
    name: str          # ferramenta/biblioteca/serviço
    kind: str          # ver KINDS
    finds: str         # o que identifica
    how: str           # como funciona
    contacts: str      # a quem faz pedidos: "Alvo", "Serviço externo: ..." ou "Nenhum (local)"
    module: str        # módulo/código onde está
    equivalent: str    # ferramentas das aulas/mercado que fazem o mesmo


# Ordem dos filtros na página.
AREAS: list[str] = ["HTTP", "Tecnologias", "Código-fonte", "URLs e ficheiros", "Crawler e documentos", "DNS", "WHOIS",
                    "Rede", "Motores de pesquisa", "Informação competitiva", "Ficheiros públicos", "Portas",
                    "Enumeração", "Vulnerabilidades", "E-mail", "Relatórios e automação"]
KINDS: list[str] = ["Biblioteca Python", "Programa externo", "Serviço online", "Técnica própria"]

TOOLS: list[Tool] = [
    # ---------------------------------------------------------------- HTTP
    {"area": "HTTP", "name": "httpx", "kind": "Biblioteca Python",
     "finds": "Cabeçalhos HTTP de toda a cadeia de redirecionamentos, código de estado, protocolo e se o site usa HTTPS.",
     "how": "Pede a página inicial e segue cada redirecionamento à mão, um de cada vez, para guardar os cabeçalhos de "
            "cada salto (incluindo o salto de http:// para https://).",
     "contacts": "Alvo", "module": "engine/http_analysis.py",
     "equivalent": "HTTP Header Live, curl -I, Burp Suite"},
    {"area": "HTTP", "name": "Tabela de cabeçalhos", "kind": "Técnica própria",
     "finds": "Que cabeçalhos revelam informação: Server, X-Powered-By, X-AspNet-Version, Via, X-Backend-Server, "
              "cf-ray (Cloudflare), x-amz-request-id (AWS), x-azure-ref (Azure)…",
     "how": "Compara cada cabeçalho recebido com uma tabela que explica o que significa e se expõe a infraestrutura.",
     "contacts": "Nenhum (local)", "module": "engine/http_analysis.py (HEADER_INFO)",
     "equivalent": "HTTP Header Live, análise manual de cabeçalhos"},
    {"area": "HTTP", "name": "Avaliação de cabeçalhos de segurança", "kind": "Técnica própria",
     "finds": "HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, "
              "Permissions-Policy: em falta, fracos ou bem configurados.",
     "how": "Lê o valor de cada cabeçalho (por exemplo o max-age do HSTS) e classifica-o com uma recomendação.",
     "contacts": "Nenhum (local)", "module": "engine/http_analysis.py",
     "equivalent": "securityheaders.com, Mozilla Observatory"},
    {"area": "HTTP", "name": "Resolução de nomes do sistema (getaddrinfo)", "kind": "Biblioteca Python",
     "finds": "Os endereços IP (IPv4 e IPv6) do servidor web.",
     "how": "Pede ao resolvedor DNS do sistema operativo os IPs do nome do site.",
     "contacts": "Resolvedor DNS configurado no computador", "module": "engine/net.py",
     "equivalent": "nslookup, ping, host"},

    # ---------------------------------------------------------------- Tecnologias
    {"area": "Tecnologias", "name": "Assinaturas de tecnologias (~360)", "kind": "Técnica própria",
     "finds": "Servidor web, sistema operativo, linguagem, framework, CMS, e-commerce, plugins e temas, bibliotecas "
              "JavaScript, CDN, WAF, cache e analytics, com versão e grau de confiança.",
     "how": "Procura padrões conhecidos nos cabeçalhos, cookies, meta generator, HTML, nomes de ficheiros e "
            "parâmetros ?ver=, e em caminhos de CDN (cdnjs, jsDelivr, unpkg). Junta as evidências de cada "
            "tecnologia, deduz outras por implicação (WordPress implica PHP e MySQL) e avisa de contradições.",
     "contacts": "Nenhum (usa a resposta já recebida)", "module": "engine/tech_sigs.py, engine/tech_detect.py",
     "equivalent": "Wappalyzer, BuiltWith, WhatWeb"},
    {"area": "Tecnologias", "name": "Leitura de ficheiros JS e CSS", "kind": "Técnica própria",
     "finds": "Versões exatas de bibliotecas, a partir do banner no início dos ficheiros (ex.: \"jQuery v3.6.0\").",
     "how": "Descarrega só o início dos scripts e folhas de estilo que a página carrega e procura cabeçalhos de versão.",
     "contacts": "Alvo e CDN que servem os ficheiros", "module": "engine/tech_fetch.py",
     "equivalent": "Wappalyzer, retire.js"},
    {"area": "Tecnologias", "name": "Sondas de CMS", "kind": "Técnica própria",
     "finds": "Versão do CMS e dos plugins (WordPress, Drupal, Joomla…).",
     "how": "Só depois de identificar o CMS, pede ficheiros públicos que ele expõe: /feed/, readme.txt dos plugins, "
            "/wp-json, CHANGELOG.txt.",
     "contacts": "Alvo", "module": "engine/tech_fetch.py (fetch_cms_probes)",
     "equivalent": "WPScan, CMSeek, droopescan"},
    {"area": "Tecnologias", "name": "Assinatura das páginas de erro", "kind": "Técnica própria",
     "finds": "Servidor e motor por trás do site (Apache, nginx, IIS, Tomcat, Spring Boot, Django em DEBUG, Laravel, "
              "Express…).",
     "how": "Pede URLs aleatórios que não existem (sem extensão, .php, .aspx, .jsp) e reconhece a página 404 devolvida.",
     "contacts": "Alvo", "module": "engine/active_checks.py (fetch_error_pages)",
     "equivalent": "Nikto, verificação manual"},
    {"area": "Tecnologias", "name": "Playwright + Chromium (opcional)", "kind": "Programa externo",
     "finds": "Tecnologias que só aparecem depois de correr o JavaScript (React, Vue, Angular…) e as suas versões.",
     "how": "Com \"renderizar JavaScript\" ligado, abre a página num Chromium sem janela, lê o DOM final e variáveis "
            "como React.version ou jQuery.fn.jquery.",
     "contacts": "Alvo", "module": "engine/tech_fetch.py (render_probe)",
     "equivalent": "Wappalyzer (extensão no browser)"},

    # ---------------------------------------------------------------- Código-fonte
    {"area": "Código-fonte", "name": "BeautifulSoup + lxml", "kind": "Biblioteca Python",
     "finds": "Meta author e generator, comentários HTML, formulários (e se enviam palavras-passe por GET ou HTTP), "
              "scripts de terceiros sem SRI e source maps.",
     "how": "Interpreta o HTML da página e percorre as etiquetas relevantes; os comentários são verificados contra "
            "padrões de credenciais, IPs, caminhos e SQL.",
     "contacts": "Nenhum (usa a página já recebida)", "module": "engine/source_analysis.py",
     "equivalent": "Ver código-fonte no browser, Burp Suite"},
    {"area": "Código-fonte", "name": "Extração de contactos (expressões regulares)", "kind": "Técnica própria",
     "finds": "Endereços de e-mail (também ofuscados e os protegidos pelo Cloudflare), telefones e nomes de pessoas.",
     "how": "Expressões regulares sobre o texto e os links mailto:/tel:, e descodificação do formato "
            "data-cfemail do Cloudflare.",
     "contacts": "Nenhum (local)", "module": "engine/source_analysis.py",
     "equivalent": "theHarvester, Web Data Extractor, hunter.io"},
    {"area": "Código-fonte", "name": "Análise de cookies", "kind": "Técnica própria",
     "finds": "Cookies sem Secure, HttpOnly ou SameSite, e se parecem cookies de sessão.",
     "how": "Lê os cabeçalhos Set-Cookie da resposta.",
     "contacts": "Nenhum (local)", "module": "engine/source_analysis.py (parse_cookies)",
     "equivalent": "DevTools do browser, Burp Suite"},

    # ---------------------------------------------------------------- URLs e ficheiros
    {"area": "URLs e ficheiros", "name": "Extração de links e endpoints", "kind": "Técnica própria",
     "finds": "Árvore de diretorias, parâmetros de URL a rever, ficheiros por tipo (backups, configuração, documentos, "
              "source maps), endpoints XHR/fetch, subdomínios referenciados e domínios externos.",
     "how": "Recolhe os links de a, link, script, img, iframe e form com BeautifulSoup e procura chamadas fetch/axios "
            "e caminhos /api/ no código com expressões regulares.",
     "contacts": "Nenhum (local)", "module": "engine/urls_files.py",
     "equivalent": "99webtools link extractor, LinkFinder, Burp Suite"},
    {"area": "URLs e ficheiros", "name": "Ligações OSINT geradas", "kind": "Serviço online",
     "finds": "Atalhos para ver o que já está indexado sobre o domínio.",
     "how": "Gera ligações para urlscan.io, crt.sh, Wayback Machine (archive.org), BuiltWith e pesquisas Google "
            "(site: filetype:, intitle:\"index of\", site:*.dominio). A aplicação não as abre sozinha.",
     "contacts": "Nenhum até o utilizador abrir a ligação", "module": "engine/urls_files.py (osint_links)",
     "equivalent": "Google Hacking, archive.org, urlscan.io"},

    # ---------------------------------------------------------------- Crawler e documentos
    {"area": "Crawler e documentos", "name": "Spider próprio (httpx + robotparser)", "kind": "Técnica própria",
     "finds": "Páginas do site, e-mails, telefones e nomes em todas elas, e os documentos publicados.",
     "how": "Percorre os links do próprio host até à profundidade e ao número de páginas do fluxo, respeitando o "
            "robots.txt (urllib.robotparser). Não segue para subdomínios.",
     "contacts": "Alvo", "module": "engine/crawler.py",
     "equivalent": "GSA Email Spider, wget -r, HTTrack"},
    {"area": "Crawler e documentos", "name": "pypdf", "kind": "Biblioteca Python",
     "finds": "Autor, título, criador, produtor e empresa dos PDF publicados.",
     "how": "Descarrega o PDF (até 15 MB, máximo 25 documentos) e lê o dicionário de metadados.",
     "contacts": "Alvo", "module": "engine/doc_metadata.py",
     "equivalent": "metagoofil, FOCA, exiftool"},
    {"area": "Crawler e documentos", "name": "Leitura de Office e ODF (zipfile + XML)", "kind": "Biblioteca Python",
     "finds": "Autor, último a modificar, empresa, gestor e software dos DOCX, XLSX, PPTX, ODT, ODS e ODP, e nomes de "
              "utilizador em caminhos (C:\\Users\\nome, /home/nome).",
     "how": "Abre o documento como ZIP e lê docProps/core.xml, docProps/app.xml ou meta.xml; procura caminhos de "
            "utilizador no conteúdo.",
     "contacts": "Alvo", "module": "engine/doc_metadata.py",
     "equivalent": "metagoofil, FOCA, exiftool"},

    # ---------------------------------------------------------------- DNS
    {"area": "DNS", "name": "dnspython (consultas)", "kind": "Biblioteca Python",
     "finds": "Registos A, AAAA, MX, NS, TXT, SOA, CAA e CNAME do domínio e do host.",
     "how": "Consultas DNS normais através do resolvedor do sistema.",
     "contacts": "Resolvedor DNS e servidores de nomes do domínio", "module": "engine/dns_analysis.py",
     "equivalent": "dig, nslookup, host, dnsdumpster"},
    {"area": "DNS", "name": "dnspython (DNS inverso, PTR)", "kind": "Biblioteca Python",
     "finds": "O nome associado a cada IP do domínio: muitas vezes o nome real da máquina (srv-web01.empresa.pt) ou do "
              "fornecedor de alojamento.",
     "how": "Para cada IP dos registos A/AAAA, pede o registo PTR em in-addr.arpa (IPv4) ou ip6.arpa (IPv6).",
     "contacts": "Resolvedor DNS", "module": "engine/dns_analysis.py (reverse_lookup)",
     "equivalent": "dig -x, nslookup <IP>, host <IP>"},
    {"area": "DNS", "name": "dnspython (transferência de zona AXFR)", "kind": "Biblioteca Python",
     "finds": "Se algum servidor de nomes entrega a zona inteira (todos os nomes e IPs do domínio).",
     "how": "Faz um pedido AXFR a cada servidor de nomes listado no NS.",
     "contacts": "Servidores de nomes do domínio", "module": "engine/dns_analysis.py (_test_zone_transfer)",
     "equivalent": "dig axfr, dnsrecon -t axfr, fierce"},
    {"area": "DNS", "name": "Avaliação de SPF e DMARC", "kind": "Técnica própria",
     "finds": "Se o domínio tem SPF e DMARC e se são restritivos (-all, p=reject) ou fracos (+all, ?all, p=none).",
     "how": "Lê o TXT v=spf1 do domínio e o TXT de _dmarc.dominio e classifica-os.",
     "contacts": "Resolvedor DNS", "module": "engine/dns_analysis.py",
     "equivalent": "MXToolbox, dmarcian"},
    {"area": "DNS", "name": "Serviços nos registos TXT", "kind": "Técnica própria",
     "finds": "Serviços externos que a organização usa: Microsoft 365, Google Workspace, Atlassian, Zoom, DocuSign, "
              "Mailchimp, SendGrid…",
     "how": "Reconhece os registos de verificação de domínio que cada serviço pede para criar.",
     "contacts": "Nenhum (local)", "module": "engine/dns_analysis.py (_txt_services)",
     "equivalent": "dnsdumpster, análise manual"},
    {"area": "DNS", "name": "crt.sh (Certificate Transparency)", "kind": "Serviço online",
     "finds": "Subdomínios que aparecem em certificados TLS públicos.",
     "how": "Consulta a API JSON do crt.sh com %.dominio e junta os nomes dos certificados.",
     "contacts": "Serviço externo: crt.sh", "module": "engine/dns_analysis.py (_crtsh_subdomains)",
     "equivalent": "crt.sh, Sublist3r, Amass (modo passivo)"},

    # ---------------------------------------------------------------- WHOIS
    {"area": "WHOIS", "name": "RDAP (bootstrap da IANA)", "kind": "Serviço online",
     "finds": "Registrar, datas de criação/atualização/expiração, estado, servidores de nomes e contactos do titular, "
              "administrativo e técnico.",
     "how": "Descobre no ficheiro de bootstrap da IANA (data.iana.org/rdap/dns.json) o servidor RDAP do TLD e pede "
            "/domain/<domínio> em JSON. Se o registo só tiver o registrar, segue a ligação para o RDAP do registrar.",
     "contacts": "Serviço externo: data.iana.org e o RDAP do registo do TLD", "module": "engine/whois_lookup.py",
     "equivalent": "lookup.icann.org, whois.com, research.domaintools.com"},
    {"area": "WHOIS", "name": "WHOIS clássico (porta 43)", "kind": "Técnica própria",
     "finds": "Os mesmos dados quando o TLD não tem RDAP, como o .pt (titular, morada, e-mails, datas, servidores de nomes).",
     "how": "Pergunta ao whois.iana.org qual é o servidor WHOIS do TLD (para .pt, o whois.dns.pt), consulta-o na porta "
            "43 e interpreta as linhas 'Chave: valor'. Em .com/.net segue a referência para o WHOIS do registrar.",
     "contacts": "Serviço externo: whois.iana.org e o servidor WHOIS do TLD", "module": "engine/whois_lookup.py",
     "equivalent": "comando whois, dns.pt/pt/ferramentas/whois, centralops.net"},

    # ---------------------------------------------------------------- Rede
    {"area": "Rede", "name": "RDAP de IP (rdap.org)", "kind": "Serviço online",
     "finds": "A quem pertence cada IP: network range (inetnum), CIDR, nome do bloco (netname), organização, país, "
              "contacto de abuso e a RIR (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC).",
     "how": "Pede rdap.org/ip/<IP>, que encaminha para o RDAP da RIR responsável pelo endereço.",
     "contacts": "Serviço externo: rdap.org e a RIR", "module": "engine/network_info.py",
     "equivalent": "RIPE Database (apps.db.ripe.net), whois <IP>, arin.net"},
    {"area": "Rede", "name": "RIPEstat (stat.ripe.net)", "kind": "Serviço online",
     "finds": "O prefixo anunciado na Internet e o sistema autónomo (ASN) e operador que o anuncia.",
     "how": "Consulta a API prefix-overview do RIPEstat para cada IP público.",
     "contacts": "Serviço externo: stat.ripe.net", "module": "engine/network_info.py",
     "equivalent": "stat.ripe.net, bgp.he.net"},
    {"area": "Rede", "name": "Deteção de fornecedor externo", "kind": "Técnica própria",
     "finds": "Se o IP parece ser de um alojamento, CDN ou nuvem (Cloudflare, AWS, Azure, OVH, …) e não da organização.",
     "how": "Procura nomes de fornecedores conhecidos na organização do bloco, no ASN e no PTR.",
     "contacts": "Nenhum (local)", "module": "engine/network_info.py (provider_hint)",
     "equivalent": "Análise manual do WHOIS do IP"},

    # ---------------------------------------------------------------- Motores de pesquisa
    {"area": "Motores de pesquisa", "name": "Shodan InternetDB", "kind": "Serviço online",
     "finds": "Portas abertas, produtos (CPE), CVE, nomes e etiquetas que o Shodan já registou para cada IP.",
     "how": "Consulta internetdb.shodan.io/<IP>, a API gratuita e sem chave do Shodan. Não contacta o alvo.",
     "contacts": "Serviço externo: internetdb.shodan.io", "module": "engine/search_engines.py",
     "equivalent": "shodan.io, censys.io"},
    {"area": "Motores de pesquisa", "name": "Ligações Censys, Netcraft, Shodan e FOFA", "kind": "Serviço online",
     "finds": "Relatório do site e histórico de alojamento (Netcraft), subdomínios, e as páginas de cada IP no Shodan "
              "e no Censys.",
     "how": "Gera as pesquisas prontas para abrir no browser (estes serviços pedem conta para a API).",
     "contacts": "Nenhum até o utilizador abrir a ligação", "module": "engine/search_engines.py (links)",
     "equivalent": "sitereport.netcraft.com, searchdns.netcraft.com, search.censys.io, fofa.info"},

    # ---------------------------------------------------------------- Informação competitiva
    {"area": "Informação competitiva", "name": "Wikidata (SPARQL)", "kind": "Serviço online",
     "finds": "Data de fundação, fundadores, CEO, presidente, sede, país, setor, número de trabalhadores, forma jurídica, "
              "empresa-mãe e o artigo da Wikipédia.",
     "how": "Procura na Wikidata a entidade cujo site oficial (propriedade P856) é o domínio analisado.",
     "contacts": "Serviço externo: query.wikidata.org", "module": "engine/competitive.py",
     "equivalent": "Wikipédia, pesquisa manual"},
    {"area": "Informação competitiva", "name": "Wayback Machine (archive.org)", "kind": "Serviço online",
     "finds": "Primeira e última vez que o site foi arquivado e quantos anos de histórico existem.",
     "how": "Consulta a API CDX do web.archive.org pela primeira e pela última captura do domínio.",
     "contacts": "Serviço externo: web.archive.org", "module": "engine/competitive.py",
     "equivalent": "archive.org"},
    {"area": "Informação competitiva", "name": "Pesquisas prontas e quadro quando/como/quem/onde", "kind": "Técnica própria",
     "finds": "Registo comercial (Racius, eInforma, Portal da Justiça), relatórios e contas, notícias, reputação "
              "(Trustpilot, Portal da Queixa, Glassdoor), tráfego (SimilarWeb) e ofertas de emprego.",
     "how": "Gera as pesquisas com o nome da organização (da Wikidata ou do titular do WHOIS) e junta num quadro o que "
            "a Wikidata, o WHOIS e a Wayback Machine disseram.",
     "contacts": "Nenhum até o utilizador abrir a ligação", "module": "engine/competitive.py",
     "equivalent": "Google, Racius, eInforma, SimilarWeb, trackur.com"},

    # ---------------------------------------------------------------- Ficheiros públicos
    {"area": "Ficheiros públicos", "name": "Ficheiros bem conhecidos", "kind": "Técnica própria",
     "finds": "robots.txt (caminhos escondidos), sitemap.xml, humans.txt e security.txt (contactos de segurança).",
     "how": "Pede cada ficheiro na raiz do site e em /.well-known/ e analisa o conteúdo.",
     "contacts": "Alvo", "module": "engine/active_checks.py",
     "equivalent": "Navegação manual, DIRB (parcial)"},

    # ---------------------------------------------------------------- Portas
    {"area": "Portas", "name": "nmap", "kind": "Programa externo",
     "finds": "Portas abertas, serviços e versões (-sV), sistema operativo (-O) e informação dos scripts NSE seguros.",
     "how": "Corre o nmap sobre os IPs encontrados pelo HTTP e pelo DNS, no modo conservador (portas conhecidas, "
            "espaçado) ou rajada (top 1000). Mostra o comando exato antes de correr e guarda o output em "
            "command-output/port-scan.",
     "contacts": "Alvo", "module": "engine/port_scan.py",
     "equivalent": "nmap, Zenmap"},
    {"area": "Portas", "name": "Scanner TCP interno", "kind": "Técnica própria",
     "finds": "Portas TCP abertas e o banner dos serviços.",
     "how": "Quando o nmap não está instalado, abre ligações TCP completas (asyncio) às portas escolhidas e lê a "
            "primeira linha que o serviço envia.",
     "contacts": "Alvo", "module": "engine/port_scan.py (run_connect_scan)",
     "equivalent": "nmap -sT, netcat"},
    {"area": "Portas", "name": "Comparação com o varrimento anterior", "kind": "Técnica própria",
     "finds": "Portas que abriram ou fecharam desde a última análise aos mesmos IPs.",
     "how": "Compara o resultado com o último varrimento guardado em data/portscans.",
     "contacts": "Nenhum (local)", "module": "engine/port_scan.py (diff_scans)",
     "equivalent": "ndiff"},
    {"area": "Portas", "name": "nmap -sn (descoberta de hosts)", "kind": "Programa externo",
     "finds": "Que anfitriões estão ligados numa rede ou intervalo (10.1.1.0/24, 10.1.1.1-50), com MAC e fabricante.",
     "how": "Ping sweep com ICMP echo (-PE) e timestamp (-PP) e sondas TCP SYN/ACK a portas comuns, sem varrer portas. "
            "Guarda a lista dos hosts ativos (um por linha) em command-output/host-discovery.",
     "contacts": "Alvo (a rede indicada)", "module": "engine/port_scan.py (expand_target, DISCOVERY_PROBES)",
     "equivalent": "nmap -sn -PE, netdiscover, Angry IP Scanner, hping3"},
    {"area": "Portas", "name": "Técnicas de varrimento do nmap", "kind": "Programa externo",
     "finds": "Estado das portas com cada técnica da aula: connect (-sT), SYN (-sS), UDP (-sU), NULL/FIN/Xmas "
              "(-sN/-sF/-sX), ACK (-sA, mapa da firewall) e IDLE (-sI com zombie).",
     "how": "Escolhida em 'Como verificar'. As que criam pacotes em bruto precisam de administrador/root; sem isso "
            "são ignoradas com aviso.",
     "contacts": "Alvo (no IDLE, também o zombie)", "module": "engine/port_scan.py (SCAN_TYPES)",
     "equivalent": "nmap, hping3, unicornscan, masscan"},
    {"area": "Portas", "name": "Banner grabbing, SO e traceroute", "kind": "Programa externo",
     "finds": "Banner e versão de cada serviço, sistema operativo provável e caminho de rede até ao alvo.",
     "how": "nmap -sV com o script banner, -O e --traceroute.",
     "contacts": "Alvo", "module": "engine/port_scan.py",
     "equivalent": "telnet, nc -v <IP> 80, nmap -A"},

    # ---------------------------------------------------------------- Enumeração
    {"area": "Enumeração", "name": "Scripts NSE de enumeração", "kind": "Programa externo",
     "finds": "NetBIOS/SMB (nome, domínio, SO, partilhas, utilizadores, grupos, SMBv1, assinatura), SNMP (sistema, "
              "interfaces, processos, utilizadores Windows), LDAP (rootDSE), SMTP (comandos, VRFY/EXPN, open relay), "
              "DNS (AXFR, recursão), FTP anónimo, IKE, SIP, HTTP (métodos, diretórios), SSH (algoritmos), RDP, bases "
              "de dados, NFS/RPC.",
     "how": "Uma só passagem do nmap com 62 scripts NSE sem força bruta; cada um só corre se a porta do serviço "
            "estiver aberta. Os outputs vão para o relatório e geram achados com a contramedida dos slides.",
     "contacts": "Alvo", "module": "engine/enumeration.py",
     "equivalent": "enum4linux(-ng), rpcclient, nxc smb, nbtscan, snmpwalk, snmp-check, onesixtyone, ldapsearch, "
                   "smtp-user-enum, dnsrecon, ike-scan, svmap, AutoRecon"},

    # ---------------------------------------------------------------- Vulnerabilidades
    {"area": "Vulnerabilidades", "name": "Scripts NSE da categoria vuln", "kind": "Programa externo",
     "finds": "Vulnerabilidades confirmadas pelo próprio script (ex.: ms17-010, backdoor do vsftpd) com os CVE.",
     "how": "nmap --script \"vuln and safe\" (ou a categoria vuln inteira, intrusiva, só em laboratório). Os CVE "
            "entram na mesma priorização que os do vulners.",
     "contacts": "Alvo", "module": "engine/enumeration.py (parse_vuln_scripts)",
     "equivalent": "nmap --script vuln, Nessus, OpenVAS"},
    {"area": "Vulnerabilidades", "name": "Importação Nessus e OpenVAS", "kind": "Técnica própria",
     "finds": "Os achados do Nessus (.nessus) e do OpenVAS/GVM (XML) com gravidade, CVSS, CVE e solução.",
     "how": "Lê o relatório exportado, junta-o à análise de IP da mesma máquina e prioriza os CVE (EPSS, CISA KEV, NVD).",
     "contacts": "Nenhum (local; a priorização consulta EPSS/KEV/NVD)", "module": "engine/scanner_import.py",
     "equivalent": "Nessus Essentials, OpenVAS/GVM"},
    {"area": "Vulnerabilidades", "name": "Script NSE vulners", "kind": "Programa externo",
     "finds": "CVE e exploits públicos conhecidos para o produto e versão de cada serviço.",
     "how": "O nmap envia o produto/versão detetado (-sV) ao vulners.com e devolve a lista de CVE. Não ataca o alvo.",
     "contacts": "Serviço externo: vulners.com (só produto/versão)", "module": "engine/port_scan.py",
     "equivalent": "nmap --script vulners, searchsploit"},
    {"area": "Vulnerabilidades", "name": "EPSS (FIRST.org)", "kind": "Serviço online",
     "finds": "Probabilidade de cada CVE ser explorado nos próximos 30 dias.",
     "how": "Consulta a API do EPSS com a lista de CVE.",
     "contacts": "Serviço externo: api.first.org", "module": "engine/vuln_intel.py",
     "equivalent": "first.org/epss"},
    {"area": "Vulnerabilidades", "name": "CISA KEV", "kind": "Serviço online",
     "finds": "Se o CVE já é explorado ativamente, a ação de correção e o prazo.",
     "how": "Descarrega o catálogo KEV (cache de 24 h em data/cache) e procura cada CVE.",
     "contacts": "Serviço externo: cisa.gov", "module": "engine/vuln_intel.py",
     "equivalent": "cisa.gov/known-exploited-vulnerabilities-catalog"},
    {"area": "Vulnerabilidades", "name": "NVD (NIST)", "kind": "Serviço online",
     "finds": "CVSS, vetor de ataque, SSVC e ligações para exploits e patches.",
     "how": "Consulta a API 2.0 da NVD (sem chave só os 10 CVE mais prioritários).",
     "contacts": "Serviço externo: services.nvd.nist.gov", "module": "engine/vuln_intel.py",
     "equivalent": "nvd.nist.gov"},
    {"area": "Vulnerabilidades", "name": "cvedetails.com (opcional)", "kind": "Serviço online",
     "finds": "Indicadores de exploit, EPSS e KEV por CVE.",
     "how": "Consulta a API do cvedetails.com com o token definido em Definições.",
     "contacts": "Serviço externo: cvedetails.com", "module": "engine/vuln_intel.py",
     "equivalent": "cvedetails.com"},
    {"area": "Vulnerabilidades", "name": "Priorização P1 a P4", "kind": "Técnica própria",
     "finds": "A ordem pela qual corrigir: do mais fácil/provável de explorar para o menos.",
     "how": "Combina KEV, exploit público, EPSS e CVSS (P1 explorado ativamente … P4 o resto).",
     "contacts": "Nenhum (local)", "module": "engine/vuln_intel.py (prioritize)",
     "equivalent": "Nessus VPR, OpenVAS"},

    # ---------------------------------------------------------------- E-mail
    {"area": "E-mail", "name": "Módulo email do Python", "kind": "Biblioteca Python",
     "finds": "Remetente, Return-Path, IP de origem, percurso Received com atrasos, resultados SPF/DKIM/DMARC e "
              "software de envio.",
     "how": "Interpreta o cabeçalho colado ou o ficheiro .eml e percorre os Received do mais antigo para o mais recente.",
     "contacts": "Nenhum (local)", "module": "engine/email_analysis.py",
     "equivalent": "MXToolbox Header Analyzer, ipaddresslocation.org email header"},
    {"area": "E-mail", "name": "Deteção de tracking", "kind": "Técnica própria",
     "finds": "Pixels de abertura, links de redirecionamento e serviços de tracking (Mailchimp, HubSpot, SendGrid, "
              "Mailtrack, Yesware…).",
     "how": "Procura padrões conhecidos de cada serviço nas imagens e links da mensagem.",
     "contacts": "Nenhum (local)", "module": "engine/email_analysis.py (TRACKERS)",
     "equivalent": "whoreadme.com, análise manual"},
    {"area": "E-mail", "name": "ipwho.is", "kind": "Serviço online",
     "finds": "País, cidade, operador e ASN do IP de origem da mensagem.",
     "how": "Consulta o ipwho.is com o IP de origem. Pode ser desligado.",
     "contacts": "Serviço externo: ipwho.is", "module": "engine/email_analysis.py (geolocate)",
     "equivalent": "whatismyipaddress.com/trace-email, iplocation"},

    # ---------------------------------------------------------------- Relatórios e automação
    {"area": "Relatórios e automação", "name": "ReportLab", "kind": "Biblioteca Python",
     "finds": "Relatório em PDF (HTML, Markdown e JSON saem do mesmo modelo).",
     "how": "Gera o PDF a partir de um modelo intermédio com as secções escolhidas.",
     "contacts": "Nenhum (local)", "module": "reports/builder.py",
     "equivalent": "—"},
    {"area": "Relatórios e automação", "name": "APScheduler", "kind": "Biblioteca Python",
     "finds": "Rotinas agendadas (uma vez, diária, semanal, mensal).",
     "how": "Corre as análises à hora marcada enquanto a aplicação ou o footprint daemon estiver aberto.",
     "contacts": "Nenhum (local)", "module": "scheduler/scheduler.py",
     "equivalent": "cron, Agendador de Tarefas"},
    {"area": "Relatórios e automação", "name": "smtplib", "kind": "Biblioteca Python",
     "finds": "Envio do relatório por e-mail no fim da análise.",
     "how": "Liga-se ao servidor SMTP definido em Definições (STARTTLS ou SSL).",
     "contacts": "Servidor SMTP configurado", "module": "reports/mailer.py",
     "equivalent": "—"},
]


def matches(tool: Tool, area: str | None = None, text: str = "") -> bool:
    """Filtro da página: área ("Todas"/None para todas) e texto livre em qualquer campo."""
    if area and area != "Todas" and tool["area"] != area:
        return False
    needle = text.strip().lower()
    return not needle or any(needle in str(v).lower() for v in tool.values())
