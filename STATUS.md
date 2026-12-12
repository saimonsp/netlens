# STATUS — ponto de retomada do NetLens

> Documento de handoff para continuar o projeto numa nova sessão do OpenCode
> (ou por outra pessoa). Snapshot do estado em **2026-12-12 20:15 (-03)**.
> Para o panorama do produto, ver `README.md`; para parcerias, `docs/`.

## Estado resumido

- **Aplicação parada de propósito** (pedido do autor): serviços
  `netmonitor`/`netmonitor-web` = `inactive` + `disabled` (sem autostart).
  Para ligar: `./start.sh` → http://127.0.0.1:8787 · Para parar: `./start.sh stop`.
  Autostart de volta: `systemctl --user enable --now netmonitor netmonitor-web`.
- **Git:** `main` em `f0ccc94` (publicado em https://github.com/saimonsp/netlens),
  tags `v0.1.0`/`v0.2.0` publicadas, árvore limpa antes deste arquivo.
- **Última coleta:** 2026-12-12 20:09 via **cabo** (`enp2s0`, gateway 0,28 ms).

## Contexto da casa (rede principal)

| Item | Valor |
|---|---|
| Roteador principal | Mercusys **MR30G** (firmware 1.15.1), SSID `SAIMON_2G`, gateway `192.168.1.1`, WAN PPPoE em CGNAT `100.66.x` |
| Rede secundária | `RozeAlcans` — Huawei/CRAVNET (`192.168.3.1`), gerência TCP **bloqueada** pelo provedor |
| PC | Fedora; Wi-Fi ath9k AR9565 (só 2,4 GHz), MAC permanente `f8:da:0c:ff:84:b7`, cabo `enp2s0` (`84:7b:eb:fb:ec:cc`) |
| Provedor | CRAVNET INFORMATICA LTDA (detectado; salvo nas configurações) |

## Conclusões já provadas com dados

1. **Lentidão ~16h = trecho 1 (Wi-Fi)** nas duas redes: retries 75–148%,
   sinal −73…−80 dBm, gateway p95 da tarde ~83–107 ms. **Teste do cabo (12/dez):**
   gateway **0,2 ms** pelo cabo vs **193 ms** de média nas últimas 30 amostras
   Wi-Fi — mesmo roteador/provedor, só mudou o último metro.
2. **Mercusys reiniciou 3× em 12/dez** (~16:16, ~17:22, ~18:39; uptime do
   aparelho nos `syslog.txt` dos snapshots + quedas de uptime UPnP), sempre na
   janela de degradação. De manhã: ~70 sondas em 7 h **sem** reiniciar.
   Custo medido por sonda: HTTP 0,18 s, UPnP ~3,3 s (maioria espera SSDP),
   <250 KB/sonda a cada 5 min; log interno sem CPU/temperatura/memória;
   firmware inalterado. **Não atribuído às sondas** — hipóteses: instabilidade
   do firmware na janela quente, reinício/agendamento, fonte/ventilação
   (item: "Auto update prepare to upgrade" aparece no log de exceções).
3. **Serviço web do MR30G travou na noite de 12/dez** (HTTP timeout com ping/
   UPnP normais) — por isso `web` aparece como erro/timeout nos registros do
   fim do dia; o agente entra em cooldown e retenta sozinho.

## Arquitetura (mapa rápido)

| Arquivo | Papel |
|---|---|
| `netmonitor.py` | Agente: ping segmentado, Wi-Fi (`iw`), MTR/traceroute, DNS/HTTP, throughput, snapshots, webhook automático |
| `dashboard.py` + `dashboard.html` | Web local `:8787`: abas (Visão geral/Roteador/Logs/Config/Ajuda), gráficos canvas, wizard, assistente de chamado, ingestão NOC-lite |
| `router.py` | Sondas ao roteador: HTTP, UPnP IGD, SNMP, cliente web SU/GDPR (Mercusys/TP-Link), parser SU, AES puro, cofre de segredos |
| `report.py` | Consolida `data/` → `reports/report.html|md` (veredito + texto ao provedor) |
| `config.json` | Defaults (janelas, intervalos, limiares) |
| `data/settings.json` | Config do wizard **sem segredos** (marca, provedor, modelo, toggles, WhatsApp, central, residência) |
| `data/secrets.json` + `data/.secrets.key` | Segredos **AES-GCM**, ambos `0600`, gitignored (ver invariantes) |
| `data/metrics-*.jsonl|csv` | Coleta bruta por dia (fonte do relatório) |
| `snapshots/<ts>_<motivo>/` | Evidência da anomalia (MTR, log do roteador, journal, throughput…) |
| `assets/help-*.jpg` | Prints das telas usados na Ajuda visual |
| `install.sh`, `*.service` | Instalação systemd de usuário (templates com `__PROJECT_DIR__`) |
| `docs/` | Prompt mestre, proposta a provedores e playbook de parceria |

## Persistência e segredos — invariantes (não quebrar)

- Senhas/comunidades/tokens **só** em `data/secrets.json` **v2 criptografado**
  (AES-128-GCM, chave separada `data/.secrets.key`, ambos modo `0600`).
- **Leitura** de segredos sempre via `router.decrypt_secrets()` /
  `load_effective_router_cfg()`; **escrita** sempre via
  `router.encrypt_secrets()`. (Bug histórico corrigido: o salvamento do wizard
  lia o arquivo cifrado como claro e aninhava camadas — a senha foi recuperada
  desembrulhando as camadas; o legado `~/.config/netmonitor/router-password`
  foi apagado na migração e só é fallback se recriado.)
- APIs nunca devolvem valores secretos (só `has_*` booleanos/host); nada de
  segredo em log. Webhook externo **nunca** recebe o token de ingestão.
- Sonda web ao roteador: **somente leitura**, sessão cacheada + logout no
  encerramento do agente, cooldown de 30 min após login recusado e de 10 min
  após timeout (anti-bloqueio). Nenhuma tentativa de senha padrão/"adivinhação".

## Como retomar / validar

```bash
./start.sh                                   # sobe agente + dashboard
curl -s localhost:8787/api/settings          # marca/provedor/segredos (resumo)
curl -s localhost:8787/api/latest            # última medição (iface/cabo ou Wi-Fi)
python3 -m py_compile router.py netmonitor.py dashboard.py report.py
python3 tests/smoke_test.py                  # AES/GCM, su_encrypt, parser SU, stats
./start.sh stop                              # volta ao estado parado
```

## Pendências priorizadas

1. **Operacional da casa:** observar o padrão de reinícios do MR30G
   (ventilação/fonte/auto-update/reinício agendado em `Advanced → System`);
   avaliar A/B de 1 dia desligando o "Login web" no wizard. Manter cabo nos
   horários críticos ou melhorar o AP (posição, 20 MHz, canal menos ocupado).
2. **Roadmap parceria:** leitura TR-069/USP **via API do ACS do provedor**
   (direção correta — não fingir ser CPE), painel NOC completo sobre a
   ingestão atual (`/api/ingest` + `/api/noc` já funcionam), piloto com
   provedor regional (roteiro em `docs/playbook-parcerias.md`).
3. **Portabilidade:** instalador Windows/macOS completo (hoje há fallbacks
   básicos de gateway/ping/Wi-Fi Win/Mac e caminho Linux completo);
   cliente web para Huawei/outros fabricantes (hoje SU Mercusys/TP-Link).
4. **Polimento:** anonimizar os prints públicos em `assets/` (contêm IPs/MACs/
   nomes de dispositivos reais), CI só com smoke tests (sem cobertura de
   rede), i18n EN, vizinhos ARP mais confiáveis.

## Troubleshooting rápido

- **Dashboard não abre:** `./start.sh`; `journalctl --user -u netmonitor-web`;
  `ss -ltn | grep 8787`.
- **Web do roteador timeout:** conhecido na noite de 12/dez (serviço web do
  aparelho travado) — UPnP/ping seguem; religar o roteador na tomada volta o
  painel, e o agente retenta após o cooldown.
- **"Login web recusado":** corrija a senha na aba Configuração (não a envie
  no chat) e aguarde o cooldown anti-bloqueio.
- **"Medições paradas" no topo:** snapshot em andamento (1–3 min) ou PC
  suspenso; volta sozinho.
