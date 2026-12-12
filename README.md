# NetLens — raio-X da sua internet

Identifique **onde** a conexão degrada (PC→roteador, roteador→provedor ou
provedor→internet) com evidências coletadas automaticamente — antes de abrir
chamado no provedor. Aba **Ajuda** no dashboard explica cada tela.

Agente local em Python (só stdlib) que roda continuamente, coleta evidências
segmentadas do caminho e gera um veredito: o gargalo é **local** (PC→roteador)
ou **do provedor** (roteador→internet)?

```
PC ──WiFi──▶ roteador 192.168.3.1 ──▶ CRAVNET (172.31.38.x, CGNAT 100.127.x) ──▶ 1.1.1.1 / 8.8.8.8
└──────── trecho 1 (LOCAL) ────────┘└────────────── trecho 2 (PROVEDOR) ──────────────┘
```

- Ping pro **gateway** ruim ⇒ problema local (rádio/roteador/LAN), não do provedor.
- Gateway bom (<10 ms) e externo/MTR ruim ⇒ problema além do roteador (provedor).

## Quickstart (qualquer máquina Linux, sem dependências além do Python 3)

```bash
git clone <url-do-seu-fork> netmonitor && cd netmonitor
./install.sh            # instala os 2 serviços systemd de usuário (sem sudo)
./start.sh              # liga agente + dashboard sob demanda (./start.sh stop para)
# ou, sem systemd:  python3 netmonitor.py   (coletor)  +  python3 dashboard.py  (web)
```

Abra **http://127.0.0.1:8787** e faça a configuração no **assistente** (seção
“Configuração do roteador”): escolha a marca, informe a senha da página web
(se o modelo tiver — fica só neste PC, arquivo `0600` ignorado pelo git),
veja o MAC detectado para liberar em *Local Management* e clique em
**Testar conexão** e **Salvar**. A partir daí o agente coleta também os dados
do próprio roteador a cada ~5 min.

**Roteadores suportados hoje**

| Marca/família | UPnP | Web autenticada (log/clientes) | SNMP |
|---|---|---|---|
| Mercusys MR30G e TP-Link (SU/GDPR) | ✅ | ✅ (login concedido) | — (firmware não expõe) |
| Huawei (ONT de provedor) | ✅ quando responde | ⚠️ gerência costuma vir bloqueada pelo provedor | ⚠️ idem |
| Qualquer um com UPnP IGD | ✅ modelo/IP WAN/uptime/bytes | — | — |
| Qualquer um com SNMP somente-leitura habilitado | ✅ | — | ✅ (comunidade do wizard) |

## Fluxo antes de abrir chamado no provedor

1. Deixe o agente rodar por **2–3 dias cobrindo o horário do problema**
   (a janela intensa coleta a cada 5 s; ajuste `window_start/end` no
   `config.json` para o seu horário/fuso);
2. Configure o roteador no assistente e rode o **teste decisivo com cabo**
   Ethernet no horário ruim (separa Wi-Fi de provedor em um dia);
3. Abra `reports/report.html`: o veredito compara manhã × horário problema
   por trecho (PC→roteador, roteador→provedor, provedor→internet);
4. Anexe ao chamado `reports/report.md` + a pasta `snapshots/` do horário
   (MTR, log do roteador `router_web_syslog.txt`, throughput, journal) —
   evidência segmentada, não "reinicie tudo e veja amanhã".

## O que já se viu na primeira inspeção (11/dez, ~16h15)

Exemplos reais do dia em que o agente foi criado — o agente vai confirmar/refutar
com dias de coleta:

- Ping ao roteador: média **73 ms**, máx 234 ms (local sadio é <5 ms).
- WiFi: sinal **−76 dBm**, bitrate travado em 6,5/14,4 Mbps (MCS 0/1),
  **`tx retries` ≈ 98% dos pacotes**, `beacon loss` alto, reconexões
  (`authentication timed out` no kernel às 16:14, reconectou 16:15).
- 32 APs vizinhos em 2,4 GHz; o mais forte (`MOTT`, 94%) está no **canal 9**,
  sobreposto ao seu canal 1 com largura de 40 MHz (canal 1 em 40 MHz ocupa 1–9).
- Load alto de swap (6,7/8 GiB) — registrado, mas não explica ping ao roteador.

## Arquivos

| arquivo | para quê |
|---|---|
| `netmonitor.py` | agente coletor (daemon) |
| `report.py` | consolida `data/` → `reports/report.html` + `report.md` com veredito |
| `config.json` | intervalos, janela intensa (15:30–18:30) e limiares de anomalia |
| `netmonitor.service` / `netmonitor-web.service` | templates systemd (placeholders substituídos pelo `install.sh`) |
| `install.sh` | instala e liga os serviços de usuário na máquina atual |
| `STATUS.md` | ponto de retomada: estado atual, arquitetura, segredos e pendências |
| `data/settings.json` / `data/secrets.json` | configuração do wizard (marca/IP/toggles) e segredos (`0600`, gitignored) |
| `dashboard.py` + `dashboard.html` | página web **ao vivo** em http://127.0.0.1:8787 (gráficos, filtros, problemas identificados) |
| `netmonitor-web.service` | unit do dashboard (também `enabled`, automático no boot) |
| `data/metrics-AAAA-MM-DD.jsonl` | 1 registro/ciclo (fonte do relatório) |
| `data/metrics-AAAA-MM-DD.csv` | mesmo dado achatado, para planilha |
| `snapshots/<data-hora>_<motivo>/` | evidência completa da anomalia (MTR, traceroute, iw, journal, throughput…) |
| `logs/agent.log` | log do agente (anomalias, snapshots, relatórios) |
| `reports/report.html` · `report.md` | veredito + tabela por hora/período; `.md` já traz texto p/ CRAVNET |

## Rodando

```bash
# estado / logs / veredito
systemctl --user status netmonitor
journalctl --user -u netmonitor -f
tail -f logs/agent.log
python3 report.py            # regenera reports/ e imprime o veredito

# controle
systemctl --user restart netmonitor
systemctl --user stop netmonitor
systemctl --user disable --now netmonitor   # remover do boot

# testes avulsos (não precisam do serviço parado)
python3 netmonitor.py --once       # 1 ciclo completo com tudo (MTR, DL/UL) e sai
python3 netmonitor.py --snapshot   # força snapshot de evidência agora
```

O serviço é de usuário com `Linger=yes` neste sistema: roda no boot e sobrevive
ao logout. Se um dia o ping/snapshot "morrer", `Restart=on-failure` religa.

## Dashboard web (tempo real)

Abra **http://127.0.0.1:8787** no navegador (sobe sozinho com
`systemctl --user enable --now netmonitor-web`; é só local, sem exposição à
internet). A página atualiza a cada 5 s e traz:

- **Veredito** + **problemas identificados** calculados dos dados (prioridade
  alta/média/baixa, com evidência numérica e ação sugerida);
- KPIs do período (gateway p95, externo p95, sinal, retries, DL/UL);
- **Filtros**: presets (15 min, 1 h, 3 h, hoje, última 15–18h, tudo),
  período personalizado (de/até), "só anomalias", séries ligáveis, escala log;
- Gráficos de latência por trecho (gateway × salto CRAVNET × 1.1.1.1, com
  tooltip) e de WiFi (sinal × retries), tabela por hora, amostras recentes,
  links dos snapshots e cauda do log do agente.

APIs (JSON): `/api/latest`, `/api/data`, `/api/stats`, `/api/findings`,
`/api/settings` (GET/POST do wizard) e `/api/settings/test`,
`/api/log`, `/api/snapshots` (+ arquivos em `/snapshots/<dir>/<file>`).
Para acessar de outro device da LAN: `dashboard.py --host 0.0.0.0 --port 8787`
(não exponha à internet — contém logs/dados da sua conexão).

## Integração com o roteador

Sim — o agente sonda o **gateway atual** (descoberto pela rota padrão) a cada
~5 min, **sem senha**, pelo módulo `router.py`: página web (HTTP), **UPnP IGD**
(modelo, IP da WAN, uptime, status, bytes enviados/recebidos na WAN) e
**SNMPv2c somente-leitura** (sysDescr/uptime + interfaces/erros), além do MAC
do gateway com fabricante pelo OUI. Os dados aparecem na seção
**"Dados do roteador"** do dashboard, entram nos snapshots
(`router.json`/`router_upnp_describe.xml`) e geram achados automáticos
(reinícios detectados por queda de uptime, IP WAN em CGNAT etc.).
Chaves em `config.json → router` (ligar/desligar fontes, comunidade SNMP).

**Estado atual (12/dez):** rede principal `SAIMON_2G` → gateway **Mercusys
MR30G** (`192.168.1.1`), com **acesso web somente-leitura implementado e
validado**: login oficial da página (desafio `su.encrypt` + sessão por token),
canal GDPR (RSA `setParams` + AES-128-CBC assinado) para as leituras de blocos
e `syslog.txt` completo. A sonda coleta log interno do sistema, clientes
DHCP e clientes Wi-Fi (STARTTABLE), além de UPnP (modelo, uptime, IP WAN
`100.66.x` em CGNAT, contadores). Sessão cacheada no processo com cooldown
anti-bloqueio após login recusado; senha apenas no arquivo local `0600`
(`router.web_password_file`), MAC do PC liberado em *Local Management →
Specified Devices* no roteador. Na rede secundária `RozeAlcans` o gateway é um
**Huawei** de provedor cuja gerência TCP **não responde da LAN** — lá seguem
só UPnP/HTTP sem credencial (sem resposta) até a CRAVNET liberar.

**Assistente (dashboard → Configuração).** Na primeira abertura o dashboard
detecta automaticamente: rede/SSID atual, gateway e seu MAC/fabricante, modelo
via UPnP, IP público e sugestão de provedor (PTR/ASN dos saltos), MAC
permanente deste PC e dispositivos da rede (DHCP/ARP). Você só confirma
marca/provedor/modelo e, se o aparelho tiver login web, informa a senha uma
vez no assistente (com botão **Testar conexão**).

**Credenciais em formato seguro.** Senhas e comunidades SNMP são gravadas em
`data/secrets.json` **criptografadas (AES-GCM)**, com chave local separada em
`data/.secrets.key` — ambos modo `0600` e fora do git (ver `.gitignore`). A
API de configurações nunca devolve os valores (só “há senha salva?”), nada é
registrado em log, e o checkbox “remover senha salva” apaga na hora. O arquivo
legado `~/.config/netmonitor/router-password` continua aceito como fonte até
você salvar pelo assistente (depois pode apagá-lo).

**Acesso concedido (sem parecer ataque).** A regra é simples: nada de varredura
de portas, tentativa de senhas (nem padrão) ou exploração. Só canais que o
administrador do aparelho **habilita de propósito para leitura**, identificados
pelo nosso agente (`User-Agent: netmonitor-router/1.0`):

1. **Syslog enviado pelo roteador** (preferido para logs): no painel, ativar
   "Syslog"/"Log remoto" → servidor = IP deste PC na LAN, **porta 5514/UDP**.
   O `dashboard.py` já escuta (thread UDP, sem privilégio), grava em
   `logs/router-syslog.log`, expõe em `/api/routerlog` e mostra o status na
   seção "Dados do roteador". Nós só escutamos — zero sondagem.
2. **UPnP IGD** (já em uso onde responde): padrão de descoberta da LAN para
   o gateway; o admin pode desligar no roteador se não quiser.
3. **SNMP somente-leitura habilitado pelo admin**: ativar no roteador e
   preencher `config.json → router.snmp_community` com a comunidade criada
   por ele (ideal: aleatória, só-leitura; SNMPv3 em aparelhos profissionais).
   Desligado por padrão aqui — sem comunidade concedida, nem tentamos.
4. **Conta/API somente-leitura criada pelo admin** (ex.: API key do UniFi,
   grupo `read` do MikroTik, usuário de leitura do OpenWrt): o ideal quando
   o firmware oferece papéis. Em roteador doméstico com um único admin
   (Mercusys/Huawei), a alternativa é a **senha da própria página web**:
   guarde-a você mesmo num arquivo local `0600`
   (`~/.config/netmonitor/router-password`, fora do chat) — **já implementado
   para o MR30G**: cliente em `router.py` (login SU + canal GDPR
   RSA/AES somente-leitura) restrito ao MAC deste PC no *Local Management*
   do roteador, com cooldown anti-bloqueio se o login for recusado.
5. **SSH com chave** e usuário só-leitura: excelente em MikroTik/Ubiquiti/
   OpenWrt/pfSense; não se aplica a Huawei ONT/Mercusys domésticos.

**O que só com credencial de administrador** (não tentamos adivinhar senhas):
log interno do roteador, potência do sinal de fibra (ONT Huawei), lista de
clientes/DHCP e estatísticas de rádio do lado do AP. Para liberar um ou mais:

1. **Syslog remoto** (item 1 acima) — já implementado, falta só ligar no roteador;
2. **Senha da página web** do roteador (etiqueta do aparelho ou suporte),
   via arquivo local `0600` (nunca pelo chat);
3. Pedir à **CRAVNET** para habilitar web/SNMP na LAN ou exportar o log/sinal
   óptico no horário da lentidão (no Huawei da `RozeAlcans` a gerência está
   filtrada — quem concede é o provedor).

## O que é coletado

- **A cada 5 s (15:30–18:30) / 15 s**: ping 5× gateway, 5× 1.1.1.1, 3× 8.8.8.8 e
  3× 1º salto da CRAVNET (aprendido do traceroute/MTR, ex. `172.31.38.249`).
- **WiFi** (`iw station dump`): sinal, bitrate TX/RX, retries **por intervalo**
  (delta — é o número que importa), beacon loss, tempo de conexão/reconexões.
- **Interface**: throughput RX/TX (Mbps) e erros — detecta upload local saturando.
- **A cada 60 s**: DNS via gateway/1.1.1.1/8.8.8.8, timing HTTP (DNS/TCP/TLS/TTFB)
  e processos com conexões abertas (`ss`).
- **Periodicamente**: MTR (gateway e 1.1.1.1), traceroute, grade de APs vizinhos
  (`nmcli`), download/upload Cloudflare (10 MB/5 MB), IP público (contexto CGNAT).
- **Snapshot automático** (cooldown 5 min) quando: gateway >25 ms ou com perda,
  externo >250 ms, retries >30%, sinal ≤−75 dBm com gateway lento, beacon loss
  ou reconexão WiFi. Contém MTR/traceroute crus, `iw scan`, journal do
  NetworkManager/kernel dos últimos 60 min, `ss`, top processos e throughput.

Configuração em `config.json` (janela, intervalos, limiares).

## Hipóteses que o relatório discrimina

| hipótese | assinatura nos dados |
|---|---|
| **H1 WiFi/rádio degradado ~16h** (interferência, vizinhos chegando, canal 9 forte) | gateway lento **e** retries↑, sinal↓, bitrate↓, beacon loss/reconexões correlacionados à hora |
| **H2 roteador/outro device da LAN** (upload de backup, câmera, torrent às 16h) | gateway lento com WiFi ok; TX de alguma interface/processo dispara |
| **H3 CRAVNET** (backhaul/CGNAT congestionado no pico da tarde) | gateway <10 ms, mas latência/perda nasce nos saltos `172.31.38.x` no MTR |
| **H4 máquina local** (DNS, processo, swap) | rede ok nos pings; DNS/HTTP ou CPU/memoria anormais — `swap_used` alto hoje é fator a observar |

## Experimento decisivo (faça num dia de semana, 15:30–17:30)

Plugar **cabo Ethernet** (`enp2s0`, hoje DOWN/sem cabo) do PC ao roteador e deixar
o agente rodar. Ele detecta a rota sozinho:

- Cabo **bom** às 16h + WiFi **ruim** noutro dia ⇒ **H1 provada** (rádio).
- Cabo **também ruim** ⇒ sai do WiFi: compare gateway (roteador) × além-gateway
  (provedor/LAN) no veredito do dia de cabo.

## Veredito típico e próximos passos locais (se H1/H2)

1. Aproximar o AP do PC ou o PC do AP (hoje −76 dBm é muito fraco).
2. No roteador: largura **20 MHz** e canal 1/6/11 **o menos ocupado** na grade
   do relatório/scan (hoje: canal 1/40 MHz colidindo com canal 9 a 94%).
3. Se o roteador tiver 5 GHz: seu adaptador atual (ath9k AR9565) é só 2,4 GHz —
   considere cabo ou adaptador USB 5 GHz.
4. Verificar se algum device/processo sobe upload às 16h (`tx_mbps`, `ss_top`).

Não reinicie tudo antes de coletar: o snapshot automático já guarda o horário
ruim. Reiniciar apaga a evidência e é exatamente o "resolve até amanhã" do suporte.
