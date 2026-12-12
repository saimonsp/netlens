# Playbook de parcerias — provedores (uso interno)

Como transformar o NetLens em parceria comercial com ISPs, sem prometer o
que o produto ainda não é. Fonte dos números de mercado: referências
públicas citadas na proposta (custo/visita BR ≈ R$ 94–100 em exemplos
detalhados; US$ 150–500 e 20–40% de visitas sem falha em estimativas
internacionais; cases públicos de operadoras com triagem remota).

## 1. Cliente ideal (comece pequeno e técnico)

- **Perfil:** provedor regional de fibra, 3–50 mil assinantes, NOC/suporte
  enxuto, dono ou diretor técnico acessível (decide em uma conversa).
- **Evite no início:** grandes carriers e grupos com procurement formal
  (ciclo de 12–18 meses mata o aprendizado).
- **Sinal de dor bom:** muito chamado de "lentidão", visita de troca de
  senha/canal, retrabalho alto, base com roteadores antigos 2,4 GHz.

## 2. Porta de entrada: a dor do suporte, não a tecnologia

- Fale com **quem despacha técnico** (gerente de suporte/operações), não com
  marketing. A unidade econômica é **a visita evitada**, não "monitoramento".
- Leve uma **amostra real anonimizada** do pacote `.zip` (ou gere um chamado
  de teste com o dashboard aberto ao vivo): o NOC entende em 2 minutos.
- Gancho de abertura (60 s): *"Hoje, quando o cliente diz 'internet lenta',
  vocês conseguem separar em 5 minutos se é o Wi-Fi dele, o roteador ou a
  rede de vocês? Se não, ele vira visita. Eu tenho um pacote que mostra isso
  por trecho, com log do roteador — quer ver um exemplo real?"*

## 3. Desenho do piloto (o contrato importa menos que a métrica)

| Elemento | Recomendação |
|---|---|
| Duração | 45 dias (1 sem. baseline + 30–40 operação) |
| Coorte | 50–200 assinantes com chamados recorrentes de lentidão |
| Instalação | Assistente do dashboard pelo próprio assinante; ou técnico instala na ativação |
| Pré-requisito no CPE | UPnP ligado; ideal: liberar acesso web/SNMP **somente-leitura** e o MAC do PC em *Local Management* |
| Baseline | visitas/mês, custo/visita, retorno em 15 d, tempo de diagnóstico |
| KPIs de go/no-go | % chamados com pacote; % visitas evitadas c/ resolução remota; retorno 15 d; satisfação do assinante |
| Critério de parada | Se não mover visita evitada/retrabalho, encerrar sem custo de plataforma |

Success fee (fração do custo da visita evitada) é a melhor porta: o provedor
só paga pelo resultado medido. Depois do piloto, migra-se para R$/assinante/mês
ou white-label com o histórico do piloto como prova.

## 4. Objeções e respostas honestas

- **"Já temos ACS/TR-069."** — Ótimo: o ACS vê o CPE pela rede do provedor;
  o NetLens vê o que o ACS não vê: o **último metro** (PC, Wi-Fi dentro da casa,
  retries do cliente). São complementares; o pacote entra no ticket que o ACS gera.
- **"Segurança/LGPD?"** — Local-first, consentimento para gerar o pacote,
  credencial criptografada no PC do cliente, somente leitura, retenção pela
  política do provedor. Nada de telemetria para nós.
- **"CPE heterogêneo / Huawei bloqueado."** — UPnP + medições segmentadas já
  isolam o trecho; log interno depende de liberação. Comece pela coorte com
  Mercusys/TP-Link e expanda conforme liberar acesso.
- **"Cliente não vai instalar nada."** — Instalação de 3 cliques pelo
  assistente; alternativa: técnico instala na ativação/manutenção (5 min).
- **"Quanto custa?"** — Piloto com success fee sobre visita evitada
  comprovada; sem custo de plataforma. Preço final sai da conta dele
  (custo/visita × % evitada medida no piloto).

## 5. Canais que destravam pilotos

1. **Associações e eventos regionais de provedores** (encontros de ISPs,
   feiras do setor): demo de 10 min com pacote real vale mais que slide.
2. **Instaladores parceiros** que já visitam as casas: eles viram o canal de
   instalação do agente na ativação.
3. **Um provedor-âncora por região**: case local com números abre os vizinhos.
4. **Código aberto como prova**: o NOC pode auditar tudo antes de qualquer
   contrato — use isso a favor ("baixe, rode nos seus 5 clientes problemáticos").

## 6. Roadmap produto → parceria durável

1. **Agora:** pacote `.zip` + texto de chamado + relatório (piloto manual).
2. **Curto:** API/webhook (ticket entra no CRM/ACS com o resumo anexado),
   instalador Windows/macOS, exportação JSON do resumo.
3. **Médio:** leitura via TR-069/USP onde o provedor já gerencia o CPE
   (o agente vira complemento, não concorrente do ACS).
4. **Multi-residência:** painel NOC agregado por provedor (só com contrato),
   alertas automáticos de degradação por região/CTO.

## 7. Primeiras 3 ações (esta semana)

1. Gerar um pacote `.zip` anonimizado de demonstração (seus dados reais de
   teste, sem IPs públicos/MACs da sua casa expostos).
2. Mapear 5 provedores regionais da sua região e o contato técnico de cada um.
3. Agendar a primeira call de 30 min com o roteiro: demo do pacote (10 min) →
   números dele (10 min) → desenho do piloto (10 min).
