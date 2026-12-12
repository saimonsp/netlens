# NetLens para provedores — diagnóstico remoto de lentidão, antes da visita

> Proposta de parceria para ISPs: reduzir visitas técnicas improdutivas e
> resolver chamados de "internet lenta" com evidência, não com chute.

## O problema que você já conhece

O chamado chega assim: *"minha internet está lenta"*. Sem diagnóstico, o roteiro é
conhecido: reinicia modem/roteador, testa velocidade, **despacha técnico**.
No endereço, o técnico descobre que era Wi-Fi fraco, canal congestionado,
um device subindo upload, ou um roteador travado — ou seja, **problema que
dava para diagnosticar (e em parte resolver) remotamente**. Quando a causa é
na rede, ele volta sem resolver e alguém precisa ir a campo de novo.

Referências públicas de mercado (valide com os seus números no piloto):
uma visita técnica no Brasil custa da ordem de **R$ 100** somando combustível,
hora do técnico, veículo, material, atendimento/agendamento e retrabalho;
estimativas internacionais falam em **US$ 150–500 por deslocamento**, com
**20–40% das visitas** terminando em "nenhuma falha encontrada" ou em problema
resolvível remotamente. Operadoras que adotaram triagem remota estruturada
reportam ter evitado **dezenas de milhares de visitas** com economia de
milhões — o ganho existe quando o diagnóstico chega **estruturado**, não
como impressão do atendente.

## A solução: evidência segmentada antes do despacho

O **NetLens** é um agente local (código aberto, roda no PC do assinante, sem
servidor nosso no caminho) que mede continuamente os **três trechos** da conexão:

```
PC ──Wi-Fi──▶ roteador ──▶ rede do provedor ──▶ internet
└─ trecho 1: local ──┘└─ trecho 2: provedor ─┘└── trecho 3 ──┘
```

- **Por trecho:** ping/latência e perda ao gateway, ao primeiro salto do
  provedor e à internet; MTR/traceroute; DNS; HTTP; download/upload.
- **Wi-Fi do ponto de vista do cliente:** sinal (dBm), reenvios (retries),
  bitrate negociado, perda de beacons e reconexões — correlacionados por horário.
- **Dados do próprio roteador (somente leitura):** modelo, uptime (reinícios),
  IP da WAN/CGNAT e tráfego via UPnP; log interno, clientes DHCP e clientes
  Wi-Fi via página web autenticada quando o aparelho permite (Mercusys/
  TP-Link); SNMP somente-leitura se habilitado; syslog UDP quando o CPE envia.
- **Snapshot automático da anomalia:** no momento da lentidão, o agente guarda
  MTR, traceroute, journal, throughput e log do roteador — o técnico não
  precisa "pegar o problema acontecendo".

O resultado é um **veredito por trecho** (ex.: "gargalo local no Wi-Fi" ×
"latência nasce além do roteador") e um **pacote padronizado do chamado**
(texto pronto + relatório + CSVs + snapshots), gerado em um clique pelo
assinante a partir do dashboard.

## O que o seu NOC recebe (em vez de "internet lenta")

Um `.zip` com:

| Arquivo | O que prova |
|---|---|
| `chamado.md` | Texto pronto com números comparados (horário problema × horário normal), por trecho |
| `resumo-evidencias.md` | Veredito, métricas p95, sinal/retries, roteador/WAN, lista de evidências |
| `relatorio/report.html|md` | Relatório completo com gráficos por hora |
| `medicoes/*.csv` | Série temporal para reproduzir a análise |
| `snapshots/<horário>/` | MTR/traceroute, log do roteador, journal, throughput, estado do Wi-Fi |
| `diagnostico.txt` | Contexto do equipamento do assinante |

Com isso, a decisão vira: **resolver remoto** (orientação de canal/posição do
roteador, troca de senha/DNS, reboot programado, ajuste no CPE), **corrigir na
rede sem visita** (CTO/splitter/CGNAT) ou **despachar já sabendo** o que levar
e onde mexer — aumentando o *first-visit fix* e cortando o retrabalho.

## Por que funciona onde o speedtest sozinho não funciona

Speedtest mede o fim; ele não diz **onde** a lentidão nasce. A maior parte dos
chamados "lento" é trecho 1 (Wi-Fi dentro da residência): sinal fraco,
interferência em horário de pico vizinho, roteador antigo em 2,4 GHz
congestionado. Isso não aparece em nenhuma ferramenta de rede do provedor —
mas aparece em segundos no NetLens, com retries e sinal por minuto.

## Piloto proposto (45 dias, risco baixo)

1. **Coorte:** 50–200 assinantes com chamados recorrentes de lentidão
   (quem mais gera visita improdutiva) — instalação feita pelo próprio
   assinante com o assistente do produto ou pelo técnico na ativação.
2. **Baseline (semana 1):** visitas, retrabalho em 15 dias e tempo médio de
   diagnóstico atuais dessa coorte.
3. **Operação (30–40 dias):** chamado só é despachado com o pacote (ou com
   triagem registrada); NOC classifica a causa por trecho.
4. **Critérios de sucesso combinados antes de começar** (exemplos a ajustar):
   % de chamados com pacote completo; % de visitas evitadas com resolução
   remota; taxa de retorno em 15 dias; tempo médio até o diagnóstico.
5. **Go/no-go:** se as metas não baterem, encerramos sem custo de plataforma.

## Modelos comerciais (vamos escolher o que faz sentido para você)

| Modelo | Como funciona | Para quem |
|---|---|---|
| **Success fee por visita evitada** | Você paga uma fração do custo da visita evitada comprovada no piloto | Porta de entrada natural: risco zero |
| **Por assinante ativo/mês** | Plataforma + agente por residência monitorada | Operações que querem cobertura contínua |
| **White-label** | NetLens com a marca do provedor, distribuído na ativação | Redes maiores e franquias |

## Segurança e privacidade (LGPD desde o desenho)

- **Local-first:** nenhuma telemetria; dado só sai da casa do assinante quando
  **ele** gera o pacote do chamado (consentimento explícito).
- **Credenciais** do roteador ficam **criptografadas em repouso** (AES-GCM,
  arquivo `0600`) **no PC do assinante** — nunca em servidor nosso.
- **Somente leitura:** o agente não altera configuração alguma do CPE;
  acesso por MAC liberado no roteador (*Local Management*) quando disponível,
  senão UPnP/SNMP somente-leitura.
- **Minimização:** o pacote contém IPs/MACs da rede local do assinante —
  tratamos como dado pessoal e recomendamos retenção alinhada à sua política.

## Limitações atuais (transparência)

- O agente roda **no PC do assinante** (hoje Linux; Windows/macOS no roadmap).
- Em ONTs de provedor com gerência bloqueada (ex.: Huawei de algumas redes),
  valem UPnP + medições segmentadas — que já isolam o trecho; log interno
  depende de liberação do acesso web/SNMP pelo provedor.
- Webhook de saída (provedor/central) e ingestão NOC-lite multi-residências
  já existem; integração com ACS/TR-069 (via API do provedor) e painel NOC
  completo estão no roadmap — o piloto começa pelo **pacote** padronizado,
  sem depender dessas integrações.

## Próximo passo

Uma call de 30 min para: (1) rodar um pacote real de teste na sua frente
(10 min, sem instalar nada na sua rede), (2) desenhar o piloto com os seus
números (custo/visita, taxa de retorno, volume de chamados de lentidão) e
(3) acordar os critérios de sucesso. Se não fizer sentido, encerramos aí.

*NetLens — raio-X da sua internet. Código aberto, executável localmente;
dashboard em http://127.0.0.1:8787 após o `./install.sh`.*
