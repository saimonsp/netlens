# Prompt mestre — proposta de parceria NetLens × provedores

Cole o bloco abaixo no Claude (ou outro LLM) trocando apenas os `colchetes`.
Ele foi montado a partir do que o produto **já faz hoje** — nada além disso é
prometido como existente; o que ainda é roadmap está sinalizado como roadmap.

## Como este prompt foi construído (anatomia)

| Bloco do prompt | Para que serve |
|---|---|
| **Papel** ("especialista em parcerias B2B para ISPs") | Fixa tom consultivo-técnico, não vendedor de software genérico |
| **Contexto verificado do produto** | Impede alucinar recursos que não existem (TR-069, painel NOC etc. ficam como roadmap) |
| **Público decisor** (diretor técnico/operações de ISP regional) | Linguagem e métricas certas (visita técnica, retrabalho, first-visit fix) |
| **Números de mercado com fonte** | Dá munição econômica sem prometer resultado garantido |
| **Entregáveis numerados** | Uma-pager + e-mail + roteiro de deck + FAQ + plano de piloto, em uma rodada |
| **Restrições explícitas** | Proíbe inventar clientes/números, exige marcar o que é hipótese a validar no piloto |
| **Placeholders** (`[PROVEDOR]`, `[ASSINANTES]`…) | O mesmo prompt serve para qualquer provedor trocando 4 campos |

Dica de uso: rode o prompt completo **uma vez** para gerar o pacote base;
depois itere com pedidos curtos ("transforme a seção 3 em 3 slides", "encurte
o e-mail para 120 palavras", "responda à objeção de segurança em 3 frases").

---

## O prompt (copiar a partir daqui)

```text
Você é um consultor sênior de parcerias B2B para provedores de internet (ISPs),
com experiência em operações de suporte/NOC, gestão de CPEs (roteadores/ONTs)
e redução de visitas técnicas (truck roll). Escreva em português brasileiro,
tom consultivo e técnico, objetivo, sem hype de marketing vazio. Baseie-se
SOMENTE nos fatos abaixo; onde houver hipótese, marque como hipótese a validar
no piloto. Não invente clientes, números próprios da empresa nem resultados
garantidos.

CONTEXTO — o produto (NetLens, já funcional hoje):
- Agente local (código aberto, Python stdlib, roda no PC do assinante) que
  coleta continuamente e de forma segmentada: PC → roteador (gateway) →
  primeiro salto do provedor → internet. Mede ping/latência e perda por
  trecho, MTR/traceroute, DNS, HTTP e velocidade (download/upload).
- Coleta estatísticas do Wi-Fi no PC: sinal (dBm), reenvios/retries, bitrate
  negociado, beacon loss e reconexões — com correlação por horário.
- Coleta dados do roteador do assinante SEM alterar nada nele (somente
  leitura): UPnP IGD (modelo, IP da WAN, uptime, tráfego), SNMP somente-
  leitura se habilitado, página web autenticada em roteadores da família
  Mercusys/TP-Link (SU/GDPR) com senha salva criptografada no PC do cliente
  (log interno do sistema, clientes DHCP e clientes Wi-Fi) e syslog UDP
  quando o aparelho envia.
- Diante de lentidão recorrente (ex.: todo dia ~16h), gera snapshots
  automáticos da anomalia (MTR ao gateway e à internet, traceroute, iw,
  journal, throughput, log do roteador) e um veredito por trecho:
  local (Wi-Fi/LAN) vs além do roteador (provedor/CGNAT/backhaul).
- O usuário abre o chamado com UM clique a partir do dashboard: o NetLens
  monta o texto do chamado com os números e gera um pacote .zip padronizado
  (chamado.md, resumo de evidências, relatório HTML/MD, CSVs das medições e
  snapshots do horário) para anexar ao ticket.
- Tudo local-first: nenhum dado sai da rede do assinante sem o usuário gerar
  o pacote; credenciais ficam em arquivo 0600 criptografado (AES-GCM); o
  agente nunca escreve configuração no roteador.

LIMITAÇÕES ATUAIS (declarar com transparência na proposta):
- O agente roda no endpoint do assinante (hoje Linux; Windows/macOS no roadmap);
  a coleta rica do roteador depende do modelo/firmware (ex.: ONTs Huawei de
  provedor costumam bloquear a gerência na LAN — nesse caso valem UPnP e as
  medições segmentadas, que já isolam o trecho com problema).
- Integração com ACS/TR-069, API/webhook para o CRM do provedor e painel
  NOC multi-residências são roadmap, não produto atual.

DOR ECONÔMICA (usar com referência, sem prometer resultado):
- Referências públicas de mercado: uma visita técnica custa da ordem de
  R$ 100 no Brasil (combustível é a menor fatia; entram hora do técnico,
  veículo, material, atendimento/agendamento e retrabalho); estimativas
  internacionais falam em US$ 150–500 por deslocamento, com 20–40% das
  visitas terminando em "nenhuma falha encontrada" ou problema resolvível
  remotamente. Operadoras que adotaram triagem remota reportam evitar
  dezenas de milhares de visitas. Apresente esses números como referência
  de mercado e proponha VALIDAR os ganhos no piloto do próprio provedor.

PÚBLICO: [CARGO: diretor técnico / gerente de operações] do provedor
[PROVEDOR], ISP regional de fibra com ~[N] assinantes, operação de suporte
enxuta, CPEs heterogêneos (ONTs Huawei e roteadores Mercusys/TP-Link).

TAREFA — produza, nesta ordem:
1. ONE-PAGER (1 página): problema, solução em 3 trechos (diagrama textual),
   o que o NOC recebe (conteúdo do pacote), 3 benefícios mensuráveis e o
   convite para um piloto de 45 dias.
2. E-MAIL DE OUTREACH (2 versões: curta ≤120 palavras e padrão ≤220),
   assumindo primeiro contato frio, com CTA para call de 30 min.
3. ROTEIRO DE APRESENTAÇÃO em 10 slides (título + bullets curtos por slide),
   com um slide só de economia (fórmula: visitas/mês × custo por visita × %
   evitável no piloto — com variáveis do provedor, sem números inventados).
4. PLANO DE PILOTO 45 dias: desenho (coorte de 50–200 assinantes com chamados
   recorrentes de lentidão), baseline a medir antes, KPIs de sucesso
   (ex.: % de chamados com pacote completo, % de visitas evitadas, taxa de
   retorno em 15 dias, tempo médio de diagnóstico), critério go/no-go e
   papéis (provedor × nossa parte).
5. MODELOS COMERCIAIS (2–3 opções comparadas em tabela): piloto sem custo de
   plataforma com success fee por visita evitada; SaaS por assinante ativo/
   mês; white-label para redes maiores. Indique qual empurrar primeiro e por quê.
6. FAQ DE OBJEÇÕES (máx. 8): segurança/LGPD, CPE heterogêneo e ONT bloqueada,
   "já temos ACS/TR-069", custo, privacidade do assinante, suporte a Windows,
   lock-in/código aberto, o que acontece se o cliente desinstalar.
7. CHECKLIST TÉCNICO PARA O PROVEDOR: o que preparar antes do piloto
   (canal para receber o pacote, verificações no CPE desejáveis — UPnP ligado,
   acesso web/SNMP somente-leitura quando disponível — e quem valida os
   resultados no NOC).

REGRAS:
- Números de mercado sempre com ressalva "validar no piloto"; nada de
  prometer percentuais de economia como garantia.
- Separar claramente HOJE (produto atual) de ROADMAP (integrações futuras).
- Linguagem de operador: fale em visita técnica evitada, retrabalho,
  first-visit fix, tempo de diagnóstico e abertura de chamado qualificada —
  não em "sinergia" ou "disruptivo".
- Feche com um CTA único e de baixo atrito (call de 30 min ou piloto).
```

---

## Variações rápidas (depois do pacote base)

- **"Transforme em e-mail de 3 toques"**: versão 1 (dor + números), versão 2
  (prova: descreva o pacote .zip em 5 linhas), versão 3 (convite ao piloto).
- **"Gere o roteiro do técnico de campo"**: checklist de 1 página do que
  fazer na visita quando o pacote indica causa local vs. causa na rede.
- **"Escreva a página do site do produto para provedores"**: hero + 3
  benefícios + como funciona + segurança/LGPD + CTA piloto.
- **"Simule o Q&A de um diretor técnico cético"**: 10 perguntas duras seguidas
  das respostas usando só fatos do contexto do prompt mestre.

## O que preencher antes de enviar

1. `[PROVEDOR]`, `[N]` (assinantes), cidade/região de atendimento;
2. Um exemplo real anonimizado do pacote (gere um `.zip` de teste do seu
   próprio chamado e anexe prints);
3. O link do repositório público e o canal de contato do piloto.
