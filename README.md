# Footprinting Helper

Ferramenta de footprinting defensivo. Uma organização aponta-a aos seus próprios sites e domínios
para saber que informação fica visível a quem a observa de fora, e recebe um relatório com o que
foi encontrado e como corrigir.

Projeto de SRC (MCIF 2026/2027), tema 16, *Development of network testing tools*: a ferramenta
organiza os testes num fluxo configurável, automatiza-os e repete-os em rotinas agendadas.

> Use apenas em sistemas da sua organização ou para os quais tem autorização escrita. A ferramenta
> faz só pedidos HTTP e DNS normais, identifica-se no User-Agent, respeita o `robots.txt` no
> crawler e não tenta explorar nenhuma falha.

## Instalação

Precisa de Python 3.10 ou superior. Tudo o que é preciso para instalar está na pasta `dist/`:

| | Windows | Linux e macOS |
|---|---|---|
| Instalar (ou reparar) | `dist/install.bat` | `dist/install.sh` |
| Desinstalar | `dist/uninstall.bat` | `dist/uninstall.sh` |
| Linha de comandos | `dist/footprint.bat` | `dist/footprint.sh` |

**Windows:** duplo clique em `dist/install.bat`. Abre-se um assistente com o progresso e, no fim, fica
um atalho do Footprinting Helper no ambiente de trabalho e no menu Iniciar. Se o Python não estiver
instalado, abre-se a página de transferência; na instalação do Python marque *Add python.exe to PATH* e
*py launcher*.

**Linux e macOS:** `dist/install.sh` num terminal. Abre o mesmo assistente; sem ambiente gráfico (por
exemplo num servidor) instala em modo texto. Em Linux o Tk vem separado do Python
(`sudo apt install python3-tk`). No fim fica um atalho no menu de aplicações (Linux) ou em
`~/Applications` (macOS).

Opções do instalador (ex.: `dist/install.bat --js`): `--js` instala o Playwright para o crawler
renderizar JavaScript, `--no-nmap` não tenta instalar o nmap, `--no-tests` salta os testes finais,
`--cli` força o modo texto, `--auto` instala sem esperar pelo botão.

O instalador cria `app/.venv`, instala a aplicação e as dependências (a lista está só em
`app/pyproject.toml`), cria os atalhos e verifica que tudo importa e que os testes passam. Voltar a
corrê-lo repara uma instalação estragada.

O instalador tenta instalar o nmap automaticamente (winget no Windows, que já traz o Npcap; Homebrew no
macOS; o gestor de pacotes da distribuição em Linux). Se não conseguir, diz o comando a correr à mão e a
aplicação continua a funcionar sem ele: a Análise de IP usa então um scanner TCP interno, mais limitado.
Se, mesmo com o nmap instalado, as opções de SYN/deteção de SO/MAC-IP falsificados não funcionarem no
Windows, instale o Npcap à parte em https://npcap.com/#download (não existe como pacote no winget).

**Desinstalar:** `dist/uninstall.bat` ou `dist/uninstall.sh` (`--cli --yes` em modo texto). Remove o
`.venv`, os atalhos e **todos os dados do utilizador** (`app/data`: definições, palavra-passe do e-mail,
rotinas, resultados e relatórios), para nada passar por engano de um computador para outro; o código
fica. Só `--keep-data` mantém os dados. Relatórios que guardou fora de `app/data` não são tocados.

**À mão** (sem o assistente, por exemplo num servidor ou num ambiente que já gere):

```
cd app
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e .                 # com JavaScript no crawler: pip install -e ".[js]" e playwright install chromium
```

Com o ambiente ativo fica disponível o comando `footprint`.

O logótipo e os ícones saem de `app/footprinting.png`; para os regenerar depois de trocar a imagem:
`python app/tools/make_icons.py` (precisa de Pillow).

## Utilização

### Aplicação

```
footprint gui            # ou o atalho Footprinting Helper, ou dist/footprint.bat gui
```

Abre a aplicação numa janela própria (Qt). Ao fechar a janela, a aplicação fica na bandeja do
sistema para as rotinas continuarem a correr; para a fechar de vez use Sair no ícone da bandeja ou
no menu Ficheiro. Esse comportamento desliga-se nas Definições. Separadores:

| Separador | Para que serve |
|---|---|
| Analisar | Indicar um ou mais alvos, escolher o fluxo e iniciar. A análise corre em segundo plano. |
| Fluxo de procura | Ver os fluxos, criar os seus (que passos correm, limites do crawler, opções da Análise de IP) e escolher o predefinido. |
| Agendamento | Marcar análises: uma vez, todos os dias, em certos dias da semana ou num dia do mês. |
| Relatório | Escolher as secções que entram no relatório, a gravidade mínima, os formatos e o envio por e-mail no fim. |
| Resultados | Histórico das análises, com os achados, o relatório, exportação/importação em JSON e o botão "Analisar IPs…" para o varrimento de portas. |
| Analisar e-mail | Analisar o cabeçalho de uma mensagem ou um ficheiro `.eml`. |
| Definições | Nome da organização e servidor SMTP. |

No menu da conta (canto inferior esquerdo) estão também duas páginas que abrem dentro da aplicação:
**Ajuda**, com este README, e **Ferramentas usadas**, que mostra com que ferramenta (biblioteca, programa externo,
serviço online ou técnica própria) a aplicação identifica cada coisa, como o faz, a quem faz pedidos e a ferramenta
clássica equivalente, com filtros por área (DNS, portas, e-mail…) e pesquisa. O catálogo está em
`app/footprint/tools_catalog.py`; atualize-o quando um módulo passar a usar outra ferramenta.

### Linha de comandos

```
footprint exemplo.pt                               # análise completa (fluxo predefinido)
footprint -f rapido exemplo.pt loja.exemplo.pt     # vários alvos, outro fluxo
footprint -m http,tech,dns exemplo.pt              # só alguns módulos
footprint -iL alvos.txt -oA relatorios/semana45    # alvos de um ficheiro; PDF, HTML, MD e JSON
footprint exemplo.pt -oP r.pdf --sections resumo,tech,dns --email seguranca@exemplo.pt

footprint schedule add exemplo.pt --weekly seg --at 20:00   # todas as segundas às 20h
footprint schedule list | remove ID | run ID
footprint daemon                                   # só o agendador, sem interface
footprint web                                      # interface no browser, para máquinas sem ambiente gráfico
footprint history | report ID --formats pdf,md | flows
footprint email mensagem.eml

footprint ports 203.0.113.10                       # análise de IP: portas conhecidas, modo conservador
footprint ports 203.0.113.10 --mode rajada         # nmap básico e rápido (top 1000 portas)
footprint ports --from-result 20260101-120000 -y   # usa os IPs de uma análise guardada, sem perguntar
footprint ports 203.0.113.10 --dry-run             # só mostra o comando nmap, não executa nada
footprint ports 203.0.113.10 --scripts vulners -y  # CVE e exploits públicos das versões, priorizados

footprint ports 10.1.1.0/24 --scan-type ping -y    # descoberta de hosts numa rede (nmap -sn -PE)
footprint ports 10.1.1.15 --etapa3 --report -y     # Etapa 3 completa + relatório PDF (ver abaixo)
footprint ports 10.1.1.15 --scan-type xmas -y      # outras técnicas: null, fin, xmas, ack, idle --zombie IP
footprint import-vulns scan.nessus --into ID       # juntar o Nessus (.nessus) ou o OpenVAS (XML) à análise ID
footprint ip-report ID --formats pdf,md            # relatório de uma análise de IP guardada
```

`footprint -h` e `footprint COMANDO -h` mostram todas as opções.

As rotinas só correm enquanto a aplicação (mesmo na bandeja) ou `footprint daemon` estiver aberto.
Para ficarem sempre ativas, ponha `footprint daemon` a arrancar com o sistema (Agendador de Tarefas no Windows,
systemd no Linux).

### Envio por e-mail

Configure o SMTP em Definições e ative o envio no separador Relatório. No Gmail e no Outlook é
preciso uma palavra-passe de aplicação. A palavra-passe fica em `data/settings.json`, só neste
computador e fora do git; em alternativa, defina a variável de ambiente `FOOTPRINT_SMTP_PASSWORD`.

O e-mail vai em HTML, com as cores da aplicação (alvo, nível de risco, exposição, número de achados por
gravidade e os principais achados), e numa versão em texto simples. Seguem sempre 3 PDF em anexo: possíveis
falhas e configurações corretas (detalhados, para a equipa de TI) e o simplificado (direção e RH). Se a
mensagem passar os 25 MB (o limite do Gmail) o envio é recusado com uma mensagem a explicar.

## O que analisa

| Módulo | Conteúdo |
|---|---|
| `http` | Cabeçalhos de toda a cadeia de redirecionamentos, IP, protocolo, explicação de cada cabeçalho, os que revelam informação e avaliação dos cabeçalhos de segurança (HSTS, CSP, X-Frame-Options...). |
| `tech` | ~360 assinaturas (servidor, SO, linguagem, framework, CMS, e-commerce, plugins/temas, bibliotecas JS, CDN, WAF, cache, analytics), com versão, confiança e evidências. A versão sai de cabeçalhos, `meta generator`, nomes de ficheiros e `?ver=`, caminhos de CDN (`cdnjs`, `jsDelivr`, `unpkg`…), banners dentro dos JS/CSS que a página carrega (`jQuery v3.6.0`) e, com a verificação ativa, de ficheiros públicos do CMS (`/feed/`, `readme.txt` dos plugins, `wp-json`, `CHANGELOG.txt`). Com *renderizar JavaScript* (Playwright instalado) lê também o DOM final e variáveis como `React.version`/`jQuery.fn.jquery`. Infere SO, linguagem e base de dados por implicação, e avisa de CDN/proxy, evidências contraditórias e versões diferentes da mesma biblioteca. |
| `source` | Meta author e generator, comentários HTML com alertas (credenciais, IPs, caminhos, SQL), e-mails (incluindo ofuscados e protegidos pelo Cloudflare), telefones, nomes, formulários, scripts (SRI, source maps) e flags dos cookies. |
| `urls` | Árvore de diretorias, parâmetros (os que merecem revisão ficam assinalados), ficheiros por tipo (backups, configuração, documentos), endpoints XHR/fetch, subdomínios, domínios externos e links para urlscan.io, crt.sh, Wayback Machine, BuiltWith e pesquisas Google. |
| `crawler` | Percorre o site respeitando o `robots.txt`, opcionalmente com renderização de JavaScript, recolhe contactos e lê os metadados de PDF, DOCX, XLSX, PPTX e ODT (autor, software, empresa, utilizadores em caminhos). |
| `dns` | Registos A, AAAA, MX, NS, TXT, SOA, CAA e CNAME, DNS inverso (PTR) dos IPs, avaliação de SPF e DMARC, teste de transferência de zona (AXFR) em cada servidor de nomes, serviços revelados por registos TXT e subdomínios em Certificate Transparency (crt.sh). |
| `whois` | WHOIS do domínio: registrar, titular e contactos, servidores de nomes, estado e datas de criação, atualização e expiração, e se usa privacidade WHOIS. Usa o RDAP quando o TLD o tem (servidor indicado pela IANA) e o WHOIS clássico na porta 43 nos outros (o `.pt` vai ao `whois.dns.pt`). |
| `rede` | Network footprinting: para cada IP do site e do DNS, o network range (inetnum e CIDR), o nome do bloco, a organização, o país, a RIR (RIPE NCC, ARIN…), o ASN que o anuncia (RDAP de IP via rdap.org e RIPEstat) e o PTR. Assinala IPs de fornecedores externos (CDN, alojamento, nuvem). |
| `motores` | O que o Shodan já sabe de cada IP (InternetDB, gratuito e sem chave): portas, produtos, CVE e nomes, sem contactar o alvo. Ligações prontas para Netcraft, Censys, Shodan e FOFA. |
| `competitiva` | Informação competitiva: fundação, fundadores, CEO, sede, país, setor e trabalhadores (Wikidata, pelo site oficial), primeira e última captura do site (Wayback Machine), um quadro "quando / como / quem / onde" e pesquisas prontas (Racius, eInforma, relatórios e contas, notícias, reputação, SimilarWeb, ofertas de emprego). |
| `active` | `robots.txt`, `sitemap.xml`, `humans.txt`, `security.txt` e a assinatura da página 404. |
| `ports` | **Análise de IP** (opcional, mais intrusiva — pede confirmação de autorização): varrimento de portas aos IPs do `http`/`dns`, com nmap (ou um scanner interno se não houver nmap). Dois modos: **conservador** (por omissão) só as portas de serviços conhecidos, com intervalos para não disparar alarmes de IDS/IPS; **rajada**, um nmap básico e rápido (top 1000 portas por omissão). Presets de portas (conhecidas, top 100/1000, web, bases de dados, administração remota, correio, todas, UDP comuns) ou uma lista própria; tipo de varrimento (automático/connect/SYN/UDP/ping), deteção de versão e de SO, scripts NSE seguros. Para exercícios de red/blue team: MAC e IP de origem falsificados, decoys e fragmentação de pacotes — só funcionam com o nmap e privilégios de administrador/root, e ficam avisadas e ignoradas sem isso. Mostra o comando nmap exato antes de correr, compara com o varrimento anterior aos mesmos IPs (portas que abriram/fecharam) e guarda um histórico próprio (`data/portscans`). Usa-se dentro de um fluxo (ex.: `infra-portas`) ou à parte, com `footprint ports` ou o botão "Analisar IPs…". |

### Análise de IP: Etapa 3 (scanning, enumeração e vulnerabilidades)

Para a máquina virtual do laboratório (ou qualquer IP autorizado), sem precisar de um domínio. Na aplicação:
**Analisar → Análise de IP → Analisar IPs ou rede…**; na linha de comandos: `footprint ports`.

| Fase (aula) | O que a aplicação faz | Como |
|---|---|---|
| Descoberta de hosts (04) | Lista os anfitriões ativos numa rede ou intervalo, com MAC e fabricante, e guarda a lista (um por linha). | `nmap -sn -PE -PP -PS… -PA…` ("Como verificar: descoberta de hosts") |
| Scanning (04) | Portas TCP e UDP com a técnica escolhida: connect, SYN, UDP, NULL, FIN, Xmas, ACK, IDLE; versões, SO e traceroute; evasão (decoys, fragmentação, MAC/IP de origem, tempos T0-T5). | `nmap -sT/-sS/-sU/-sN/-sF/-sX/-sA/-sI -sV -O --traceroute` |
| Banners (04) | Banner de cada serviço (banner grabbing ativo). | `-sV --script banner` |
| Enumeração (05) | NetBIOS/SMB, SNMP, LDAP, SMTP, DNS, FTP, IPsec, VoIP, HTTP, SSH, RDP, bases de dados, NFS/RPC: nome, domínio, SO, partilhas, utilizadores, grupos e configurações; achados com a contramedida dos slides. | 62 scripts NSE sem força bruta (`engine/enumeration.py`) |
| Vulnerabilidades (06) | CVE pela versão (vulners), falhas confirmadas pelos scripts `vuln`, e os resultados do Nessus e do OpenVAS importados; tudo priorizado por CVSS, EPSS e CISA KEV. | `--script vulners,(vuln and safe)`; `footprint import-vulns` |
| Mitigação e relatório | Relatório PDF/HTML/MD com as 7 secções da Etapa 3, os comandos reais e os equivalentes dos slides (enum4linux, snmpwalk, rpcclient, ldapsearch…). | `--report` ou o botão "Relatório PDF" |

A intensidade **Etapa 3 (laboratório)** junta tudo: portas dos serviços de enumeração em TCP e UDP, SYN, versões,
SO, traceroute e os scripts "auditoria" (`-sC`, banners, enumeração, vulners e `vuln and safe`). Precisa do nmap e
de administrador/root (UDP, SYN, -O e traceroute). Os scripts `vuln` completos (intrusivos) só estão em
"Verificações extra" e avisam antes. O Nessus e o OpenVAS correm à parte no Kali (ver os guias de instalação da
cadeira); exporte o relatório (`.nessus` ou XML) e use **Importar Nessus/OpenVAS…** na janela da análise de IP.

Ordem sugerida: 1) descoberta de hosts na rede do laboratório; 2) Etapa 3 ao IP escolhido; 3) Nessus e OpenVAS ao
mesmo IP e importar para a mesma análise; 4) Relatório PDF.

### Vulnerabilidades (CVE) e prioridade de correção

Com o script NSE **vulners** (`--scripts vulners`, ou "Vulnerabilidades" no menu Scripts; já ligado nos fluxos
`infra-portas`), o nmap cruza o produto/versão de cada serviço (`-sV`, ligado automaticamente) com a base
vulners.com e devolve os CVE e os exploits públicos conhecidos. A aplicação enriquece cada CVE com fontes
gratuitas e ordena-os do mais fácil/provável de explorar para o menos:

| Fonte | O que dá | Chave |
|---|---|---|
| EPSS (FIRST.org) | probabilidade de exploração nos próximos 30 dias | não |
| CISA KEV | se já é explorado ativamente, ação de correção e prazo | não (cache de 24 h em `data/cache`) |
| NVD (NIST) | CVSS, facilidade (vetor/exploitability), SSVC, ligações "Exploit" e "Patch" | opcional: `FOOTPRINT_NVD_API_KEY` (sem chave só os 10 CVE mais prioritários, ~6 s cada) |
| cvedetails.com | indicadores de exploit/EPSS/KEV da API | obrigatória: `FOOTPRINT_CVEDETAILS_TOKEN` (sem token só a ligação) |

Prioridades: **P1** explorado ativamente (KEV/SSVC), ou exploit público/EPSS ≥ 50% com CVSS ≥ 9; **P2** exploit
público, EPSS ≥ 10% ou CVSS ≥ 9 explorável pela rede sem autenticação; **P3** CVSS ≥ 7 ou EPSS ≥ 1%; **P4** o resto.
O relatório (secção "Vulnerabilidades") e o resumo mostram as ligações para NVD, cvedetails, vulners, EUVD
(ENISA), referências de exploits/PoC e correções do fabricante, e um plano de remediação por ordem de prioridade.
O token do cvedetails.com e a chave da NVD preenchem-se em **Definições** (com a ligação e os passos para obter o
token); enquanto o token faltar, a aplicação lembra-o ao arrancar, com a opção "Não mostrar novamente".
O **risco** de cada CVE está na escala do CVSS (0 a 10): parte do CVSS base e sobe com EPSS, CISA KEV e exploit público.
A correspondência é feita pela versão anunciada: pode haver falsos positivos (backports das distribuições). Esse
aviso aparece ao descarregar um relatório com CVE (também com "Não mostrar novamente").
O script vulners não corre exploits nem manda nada de novo ao alvo: só envia o produto/versão ao vulners.com.
`--no-vuln-lookup` desliga as consultas externas.

### Outputs dos comandos

O output de cada comando/ferramenta fica guardado em texto, um ficheiro por comando, numa pasta por fase:
`<pasta escolhida em Definições>/command-output/<fase>/<data-hora>_<ferramenta>_<alvo>.txt`. Fases:
`ip-discovery` (IPs encontrados e de onde vieram), `dns` (registos, PTR, SPF/DMARC, AXFR, subdomínios), `whois`
(resposta RDAP ou WHOIS completa), `network` (dono dos IPs, network range, ASN), `osint` (Shodan InternetDB, Wikidata,
Wayback Machine), `port-scan`
(output normal do nmap, avisos e XML, ou o scanner interno) e `vuln-lookup` (CVE, exploits e correções).
Sem pasta escolhida, usa a pasta de dados da aplicação.

A análise de e-mail mostra remetente, Return-Path, IP de origem, percurso `Received` com atrasos,
SPF, DKIM e DMARC, software de envio, pixels de abertura, links de redirecionamento e serviços de
tracking. A geolocalização do IP usa o ipwho.is e pode ser desligada.

Cada achado tem gravidade (alta, média, baixa) e recomendação. A pontuação de exposição (0 a 100)
soma 15, 6 e 2 pontos por achado de cada gravidade; serve para comparar análises do mesmo alvo ao
longo do tempo, não é uma medida de risco absoluta.

## Reproduzir a validação

O projeto traz um site de laboratório local com fugas de informação plantadas
(`app/lab/lab_server.py`, dicionário `EXPECTED`). Os testes correm a ferramenta contra ele e confirmam
que encontra todas, que o crawler não visita o caminho proibido no `robots.txt`, que os relatórios
respeitam as secções escolhidas e que o e-mail chega com o anexo (a um servidor SMTP falso local).

```
cd app && python -m unittest discover -s tests -v   # 112 testes, cerca de 10 segundos, sem Internet
```

Para ver o mesmo à mão:

```
footprint lab                                  # num terminal
footprint http://127.0.0.1:8099 -v -oA demo    # noutro
```

## Estrutura

```
dist/              instalar, desinstalar e linha de comandos (.bat para Windows, .sh para Linux e macOS)
  installer/       o assistente de instalação/desinstalação (Tk) e a sua lógica (core.py)
app/               o projeto Python (pyproject.toml com as dependências)
  footprint/
    engine/        módulos de análise e orquestrador (scan.py); port_scan.py é a Análise de IP (nmap/scanner interno),
                   enumeration.py a enumeração e os scripts vuln, scanner_import.py a importação Nessus/OpenVAS
    pipeline.py    analisar -> guardar -> relatório -> e-mail; execução em background
    scheduler/     rotinas (APScheduler)
    reports/       PDF, HTML, Markdown, JSON e envio SMTP; ip_report.py é o relatório da Análise de IP (Etapa 3)
    desktop/       aplicação de janela (Qt, PySide6)
    web/           interface alternativa no browser (FastAPI), para servidores sem ecrã
    assets/        logótipo e ícones
    cli.py         linha de comandos
  lab/             site de laboratório
  tests/           validação
  tools/           geração dos ícones
  exemplos/        relatório e capturas de exemplo
  data/            resultados, relatórios, rotinas, varrimentos de portas e definições (criada ao usar)
```

A pasta `app/data` (definições com palavras-passe, chaves e tokens, resultados, relatórios, varrimentos e
outputs dos comandos) e a pasta `app/validacao` (análises reais feitas para testar) estão no `.gitignore` e
nunca vão para o repositório. Sem `settings.json` a aplicação usa os valores por omissão;
`app/data/settings.example.json` mostra todas as definições, sem segredos.

Decisões de desenho: o trabalho é quase todo espera de rede, por isso o motor é assíncrono
(`asyncio` + `httpx`) e analisa vários alvos e páginas em paralelo. O CLI, a interface e o
agendador chamam o mesmo `pipeline.execute`, para darem sempre o mesmo resultado. Os relatórios
PDF, HTML e Markdown saem de um único modelo intermédio. Tudo é guardado localmente em JSON e não
há telemetria. A aplicação de janela chama o motor diretamente, sem servidor nem portas abertas. A
interface alternativa no browser só aceita ligações de `127.0.0.1` e rejeita pedidos de outras origens.

## Limitações conhecidas

- Em 2026-12-05 os módulos `dns` (registos, AXFR e PTR), `whois` (RDAP e WHOIS na porta 43, incluindo o
  `.pt` no `whois.dns.pt`), `rede` (RDAP de IP e RIPEstat), `motores` (Shodan InternetDB) e `competitiva`
  (Wikidata e Wayback Machine) foram validados em Windows contra a Internet real, com `zonetransfer.me`
  (AXFR aberto), `nmap.org`, `hackthissite.org`, `certifiedhacker.com`, `ulo.pt` e `sapo.pt`.
- O crt.sh (subdomínios nos registos de certificados) falha muitas vezes do lado deles (HTTP 502/404 ou
  timeout); quando falha, a análise continua e o erro fica em `ct_error`.
- A geolocalização de IP (análise de cabeçalhos de e-mail) não foi validada contra o serviço real.
- A deteção de tecnologias depende de assinaturas; uma CDN ou um proxy escondem a origem.
- A Análise de IP (varrimento de portas) foi corrida em Windows com o nmap real (`footprint ports
  scanme.nmap.org -y`); o scanner interno (sem nmap) foi validado com testes. Os nomes são resolvidos para
  IPv4 quando existe, e os alvos só IPv6 correm num comando nmap à parte, com `-6`. SYN, UDP, deteção de
  SO, MAC/IP falsificados, decoys e fragmentação de pacotes só funcionam com o nmap e privilégios de
  administrador/root.
- A renderização de JavaScript precisa do Playwright (`pip install playwright` e
  `playwright install chromium`) e não foi testada.
- O crawler fica no host indicado; não segue para subdomínios.
- Testado em Linux com Python 3.13 e, na linha de comandos e nos testes unitários, em Windows 11 com
  Python 3.12. Em macOS deve funcionar mas não foi verificado. No Windows ainda não foram verificados
  `dist/install.bat`, os atalhos criados pelo instalador e a escala em ecrãs de alta resolução. O instalador
  gráfico foi testado em Linux (Tk sob Xvfb) até ao fim da instalação.
- Para validar os certificados TLS com o repositório do sistema operativo (necessário para raízes recentes
  que o `certifi` ainda não tem, como a "ISRG Root YR" da Let's Encrypt), instale o `truststore`
  (`pip install "truststore>=0.9"`); sem ele, a aplicação usa os certificados do `certifi`.
- `app/footprinting.png` é uma imagem de banco de imagens com marca de água; antes de distribuir a
  ferramenta troque-a por uma versão licenciada ou original e regenere os ícones.
- A aplicação de janela foi testada sem ecrã (modo offscreen do Qt); o ícone da bandeja não pôde
  ser testado nesse modo.
- Em Linux a janela precisa de bibliotecas de sistema (`libegl1`, `libxkbcommon-x11-0`,
  `libxcb-cursor0`); o `dist/install.sh` avisa se faltarem.
