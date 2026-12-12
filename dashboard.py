#!/usr/bin/env python3
"""
dashboard.py - servidor web local do netmonitor (somente stdlib).

Sirve dashboard.html + APIs JSON calculadas de data/metrics-*.jsonl:
  /api/latest     amostra mais recente + idade
  /api/data       amostras (slim) filtradas por periodo/anomalia, com downsample
  /api/stats      agregados por hora do periodo filtrado (usa report.stats)
  /api/findings   problemas identificados + veredito (base completa)
  /api/log        cauda do logs/agent.log
  /api/snapshots  lista de snapshots; arquivos via /snapshots/<dir>/<file>

Padrao: 127.0.0.1:8787 (uso local). Rode como servico systemd de usuario
(netmonitor-web.service) para subir sozinho no boot.
"""
import argparse
import base64
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse, unquote

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
import report as report_mod  # noqa: E402
import router as router_mod  # noqa: E402

DATA = BASE / "data"
SNAPSHOTS = BASE / "snapshots"
LOGS = BASE / "logs"
LOCK = threading.Lock()
CACHE = {}  # path -> (mtime_ns, size, records)

# --- coletor syslog do roteador (acesso concedido: o roteador envia, nos escutamos)
# Porta 5514/UDP (>=1024, sem privilegio). No painel do roteador: ativar Syslog
# remoto apontando para o IP deste PC, porta 5514. Ver README.
SYSLOG_PORT = 5514
SYSLOG_STATE = {"listening": False, "error": None, "count": 0, "last_at": None}
SYSLOG_LINES = deque(maxlen=500)
SYSLOG_LOCK = threading.Lock()


def _syslog_loop(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.settimeout(1.0)
        with SYSLOG_LOCK:
            SYSLOG_STATE.update(listening=True, error=None)
    except OSError as e:
        with SYSLOG_LOCK:
            SYSLOG_STATE.update(listening=False, error=f"{type(e).__name__}: {e}")
        return
    LOGS.mkdir(parents=True, exist_ok=True)
    logpath = LOGS / "router-syslog.log"
    while True:
        try:
            data, addr = s.recvfrom(65536)
        except socket.timeout:
            continue
        except OSError:
            continue
        raw = data.decode(errors="replace").strip()
        if not raw:
            continue
        m = re.match(r"<(\d+)>?(.*)", raw, re.S)
        if m:
            pri = int(m.group(1)); message = m.group(2).strip()
            facility, severity = pri // 8, pri % 8
        else:
            facility = severity = None; message = raw
        entry = {"received_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                 "from": addr[0], "facility": facility, "severity": severity,
                 "message": message[:500]}
        with SYSLOG_LOCK:
            SYSLOG_LINES.append(entry)
            SYSLOG_STATE["count"] += 1
            SYSLOG_STATE["last_at"] = entry["received_at"]
        try:
            with open(logpath, "a", encoding="utf-8") as f:
                f.write(f"{entry['received_at']} {addr[0]} {raw}\n")
        except OSError:
            pass


def load_all():
    """Registros de todos os jsonl, com cache por (mtime,size) de arquivo."""
    recs = []
    for p in sorted(DATA.glob("metrics-*.jsonl")):
        try:
            st = p.stat()
        except OSError:
            continue
        key = (st.st_mtime_ns, st.st_size)
        with LOCK:
            hit = CACHE.get(str(p))
            if hit and hit[0] == key[0] and hit[1] == key[1]:
                recs.extend(hit[2])
                continue
        parsed = []
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    parsed.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        with LOCK:
            CACHE[str(p)] = (key[0], key[1], parsed)
        recs.extend(parsed)
    recs.sort(key=lambda r: r.get("ts", ""))
    return recs


def parse_dt(s):
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return d


def rec_dt(r):
    try:
        return datetime.fromisoformat(r.get("ts", ""))
    except ValueError:
        return None


def slim(r):
    w = r.get("wifi") or {}
    ic = r.get("iface_stats") or {}
    dns = r.get("dns") or {}
    thr = r.get("throughput") or {}
    http = r.get("http") or {}
    sysd = r.get("system") or {}
    ph = r.get("prov_hop") or {}
    gw = r.get("gateway") or {}
    e1 = r.get("ext_1111") or {}
    e8 = r.get("ext_8888") or {}
    return {
        "ts": r.get("ts"), "ts_local": r.get("ts_local"), "hour": r.get("hour"),
        "intensive": r.get("intensive_window"), "iface": r.get("iface"),
        "connection_type": r.get("connection_type") or (
            "ethernet" if str(r.get("iface") or "").startswith(("enp", "eth", "eno", "enx"))
            else "wifi" if str(r.get("iface") or "").startswith(("wl", "wlan")) else "other"),
        "gateway_ip": r.get("gateway_ip"),
        "gw_avg": gw.get("avg_ms"), "gw_max": gw.get("max_ms"), "gw_loss": gw.get("loss_pct"),
        "ext_avg": e1.get("avg_ms"), "ext_loss": e1.get("loss_pct"),
        "ext8_avg": e8.get("avg_ms"),
        "provhop_ip": ph.get("target"), "provhop_avg": ph.get("avg_ms"),
        "signal": w.get("signal_dbm"), "signal_avg": w.get("signal_avg_dbm"),
        "retry": w.get("retry_ratio_delta"), "beacon_delta": w.get("beacon_loss_delta"),
        "reconnected": bool(w.get("reconnected")), "conn_time": w.get("connected_time_s"),
        "tx_bitrate": w.get("tx_bitrate_mbps"), "rx_bitrate": w.get("rx_bitrate_mbps"),
        "expected": w.get("expected_mbps"), "channel": w.get("channel"), "ssid": w.get("ssid"),
        "rx_mbps": ic.get("rx_mbps"), "tx_mbps": ic.get("tx_mbps"),
        "dns_gw": (dns.get("via_gateway") or {}).get("query_ms"),
        "dns_1111": (dns.get("via_1111") or {}).get("query_ms"),
        "http_total": http.get("total_s"),
        "dl": thr.get("dl_mbps"), "ul": thr.get("ul_mbps"),
        "load1": sysd.get("load1"), "mem_avail_mb": sysd.get("mem_avail_mb"),
        "swap_used_mb": sysd.get("swap_used_mb"),
        "flags": r.get("flags") or [], "anomaly": bool(r.get("anomaly")),
    }


def filter_recs(recs, qs):
    frm = parse_dt(qs.get("from", [None])[0])
    to = parse_dt(qs.get("to", [None])[0])
    anomaly_only = qs.get("anomaly_only", ["0"])[0] in ("1", "true", "True")
    out = []
    for r in recs:
        d = rec_dt(r)
        if frm and d and d < frm:
            continue
        if to and d and d > to:
            continue
        if anomaly_only and not r.get("anomaly"):
            continue
        out.append(r)
    return out


def downsample(recs, max_points=2500):
    """Reduz p/ grafico preservando picos: em cada bucket fica a amostra de maior gateway."""
    if len(recs) <= max_points:
        return recs
    bucket = (len(recs) + max_points - 1) // max_points
    out = []
    for i in range(0, len(recs), bucket):
        chunk = recs[i:i + bucket]
        best = max(chunk, key=lambda r: (r.get("gateway") or {}).get("avg_ms") or -1)
        out.append(best)
    return out


# ---------------------------------------------------------------- findings
SEV_ORDER = {"alta": 0, "media": 1, "baixa": 2, "info": 3}


def collect_findings(recs):
    findings = []

    def add(sev, title, evidence, interp, action):
        findings.append({"severity": sev, "title": title, "evidence": evidence,
                         "interpretation": interp, "action": action})

    if not recs:
        return [{"severity": "info", "title": "Sem dados ainda",
                 "evidence": "data/metrics-*.jsonl vazio", "interpretation": "O agente ainda não coletou.",
                 "action": "Aguardar o próximo ciclo do netmonitor."}]
    ps = {}
    for name, (a, b) in report_mod.PERIODS.items():
        ps[name] = report_mod.stats([r for r in recs if isinstance(r.get("hour"), int) and a <= r["hour"] < b])
    tarde = ps["tarde-problema 15-18"]
    manha = ps["manha 08-12"]
    noite = ps["noite 22-24"]
    latest = recs[-1]

    def p95(s, k):
        v = (s.get(k) or {}).get("p95")
        return None if v is None else round(v)

    gw_t, gw_m = p95(tarde, "gateway_ms"), p95(manha, "gateway_ms")
    ext_t = p95(tarde, "ext_ms")
    bey_t = p95(tarde, "beyond_gw_ms")
    sig_t = (tarde.get("signal_dbm") or {}).get("mean")
    sig_all = report_mod.stats(recs).get("signal_dbm", {}).get("mean")
    retry_t = (tarde.get("retry_ratio") or {}).get("mean")
    retry_max = (report_mod.stats(recs).get("retry_ratio") or {}).get("max")
    txbr_t = (tarde.get("tx_bitrate") or {}).get("p50")
    dl_t = (tarde.get("dl_mbps") or {}).get("mean")
    dl_m = (manha.get("dl_mbps") or {}).get("mean")
    n_tarde = tarde.get("n_samples", 0)

    if gw_t is not None and gw_t > 25:
        add("alta", f"Latência alta já no 1º salto (PC→roteador) na tarde",
            f"gateway p95 15–18h = {gw_t} ms (manhã: {report_mod.fmt(gw_m)} ms, n={n_tarde}). Local sadio é <5–10 ms.",
            "O problema nasce ANTES do provedor: rádio WiFi, roteador ou outro device da LAN. "
            "Se fosse só a CRAVNET, o ping ao próprio roteador ficaria <10 ms.",
            "Teste decisivo: cabo Ethernet 15:30–17:30. Se o cabo ficar bom, é WiFi (ver itens abaixo).")
    elif gw_t is not None and gw_t <= 10 and ext_t is not None and ext_t > 150:
        add("alta", "Gateway rápido, externo lento — suspeito: provedor",
            f"gateway p95={gw_t} ms, externo p95={ext_t} ms, além-gateway p95={report_mod.fmt(bey_t)} ms.",
            "A latência nasce depois do roteador (CRAVNET/CGNAT/backhaul).",
            "Enviar reports/report.md + snapshots/ ao suporte e pedir análise de congestionamento do link/CGNAT e níveis ópticos.")
    if retry_t is not None and retry_t > 0.3:
        add("alta", f"Retries WiFi altíssimos na tarde ({report_mod.fmt(retry_t * 100)}% dos pacotes)",
            f"Média 15–18h = {report_mod.fmt((retry_t or 0) * 100)}%, pico = "
            f"{report_mod.fmt((retry_max or 0) * 100)}% (normal: <5%).",
            "O rádio está retransmitindo quase todo pacote: interferência forte, sinal muito fraco ou AP sobrecarregado no horário.",
            "Aproximar o AP, 20 MHz + canal menos ocupado (1/6/11), e testar por cabo para isolar.")
    if sig_t is not None and sig_t < -72:
        add("alta", f"Sinal WiFi fraco (média {report_mod.fmt(sig_t)} dBm na tarde)",
            f"Média 15–18h = {report_mod.fmt(sig_t)} dBm; média geral = {report_mod.fmt(sig_all)} dBm. "
            "Bom seria >−65 dBm; abaixo de −75 dBm o MCS desaba para 6,5–14 Mbps.",
            "Distância/obstáculos entre PC e AP e/ou interferência: o link negocia as taxas mínimas.",
            "Reposicionar AP/PC sem paredes no caminho; cabo Ethernet elimina a variável.")
    if txbr_t is not None and txbr_t < 30:
        add("media", f"Bitrate negociado baixo (mediana TX {report_mod.fmt(txbr_t)} Mbps na tarde)",
            f"TX mediana 15–18h = {report_mod.fmt(txbr_t)} Mbps (manhã: {report_mod.fmt((manha.get('tx_bitrate') or {}).get('p50'))} Mbps).",
            "Com bitrate nessa faixa, qualquer congestionamento vira lentidão perceptível.",
            "Mesmas correções de sinal/canal; seu adaptador ath9k é só 2,4 GHz (sem 5 GHz).")
    # reconexoes / beacon
    reconn = sum(1 for r in recs if (r.get("wifi") or {}).get("reconnected"))
    beacon_ev = sum(1 for r in recs if ((r.get("wifi") or {}).get("beacon_loss_delta") or 0) > 0)
    if reconn or beacon_ev:
        add("media", "Instabilidade de associação WiFi (reconexões/beacon loss)",
            f"{reconn} amostras marcando reconexão e {beacon_ev} com beacon loss no período "
            "(ver journal_kernel_wifi nos snapshots: auth timeout + reauth).",
            "O PC perde beacons do AP e reassocia: sintoma clássico de rádio degradado/interferência no horário, "
            "e explica por que 'reiniciar' alivia até o próximo ciclo.",
            "Observar se as reautenticações concentram ~16h; cabo elimina de vez esse sintoma.")
    # perda gateway
    gw_loss_recs = [r for r in recs if ((r.get("gateway") or {}).get("loss_pct") or 0) > 0]
    if gw_loss_recs:
        mx = max((r.get("gateway") or {}).get("loss_pct") or 0 for r in gw_loss_recs)
        add("media", f"Perda de pacotes até o roteador ({len(gw_loss_recs)} amostras, máx {mx:g}%)",
            f"{len(gw_loss_recs)}/{len(recs)} amostras com perda no ping ao gateway.",
            "Perda já no 1º salto reforça gargalo local (rádio saturado descarta/retransmite até cair).",
            "Corrigir o rádio/LAN antes de cobrar o provedor.")
    # vizinhos / canal
    scan = None
    for r in reversed(recs):
        if (r.get("wifi_scan") or {}).get("top"):
            scan = r["wifi_scan"]; break
    own_ssid = (latest.get("wifi") or {}).get("ssid")
    own_ch = (latest.get("wifi") or {}).get("channel")
    if scan and scan.get("top"):
        top = scan["top"][0]
        own = next((a for a in scan["top"] if a.get("ssid") == own_ssid), None)
        overlap = (top.get("freq_mhz") is not None and own_ch is not None
                   and abs(top["freq_mhz"] - (2407 + 5 * (own_ch or 1))) <= 40)
        add("media", "Canal 2,4 GHz congestionado por vizinhos",
            f"Scan mais recente: {scan.get('total_aps')} APs; mais forte: '{top.get('ssid')}' "
            f"{top.get('signal_pct')}% no canal {top.get('channel')} "
            f"(seu AP '{own_ssid}': {report_mod.fmt((own or {}).get('signal_pct'))}% canal {report_mod.fmt((own or {}).get('channel'))}).",
            ("Vizinho forte sobreposto ao seu canal (40 MHz ocupa 1–9): seus pacotes disputam o ar "
             "com ele, sobretudo quando ele está ativo no fim da tarde." if overlap else
             "Há muitos APs em 2,4 GHz no entorno; mesmo sem sobreposição direta de canal, o ar está disputado."),
            "No roteador: largura 20 MHz e canal 1/6/11 com menor soma de sinais vizinhos (grade nos snapshots).")
    if dl_t is not None and dl_t < 5:
        add("alta", f"Velocidade despenca na tarde (download médio {dl_t:.1f} Mbps)",
            f"DL Cloudflare 15–18h: média {dl_t:.1f} Mbps (manhã: {report_mod.fmt(dl_m,)} Mbps). "
            "Amostras parciais por timeout contam como evidência de colapso, não de erro de medição.",
            "Sintoma final do usuário: com retries >100%, a banda útil cai para 1–5 Mbps mesmo com fibra na porta.",
            "Após corrigir o rádio, re-medir: se o DL continuar caindo com gateway <10 ms, aí sim é provedor.")
    # concentracao de anomalias a tarde
    anoms = [r for r in recs if r.get("anomaly")]
    if anoms:
        tarde_an = sum(1 for r in anoms if 15 <= (r.get("hour") or -1) < 18)
        add("info", f"{len(anoms)} amostras anômalas coletadas; {tarde_an} entre 15–18h",
            f"Total de anomalias = {len(anoms)} ({tarde_an} na janela 15–18h) de {len(recs)} amostras; "
            f"período {recs[0].get('ts_local')} → {recs[-1].get('ts_local')}.",
            "A concentração horária é o padrão a provar com mais dias (o suporte costuma pedir 'reiniciar e observar').",
            "Manter o agente por 2–3 tardes; o veredito em reports/report.html consolida manhã × tarde.")
    # DNS
    dns_gw = (report_mod.stats(recs).get("dns_gw_ms") or {})
    dns_11 = (report_mod.stats(recs).get("dns_1111_ms") or {})
    if dns_gw.get("mean") is not None and dns_11.get("mean") is not None:
        if dns_gw["mean"] > 3 * max(dns_11["mean"], 1) and dns_gw["mean"] > 100:
            add("baixa", "DNS do roteador muito mais lento que DNS público",
                f"DNS via gateway: média {dns_gw['mean']:.0f} ms; via 1.1.1.1: {dns_11['mean']:.0f} ms.",
                "Resolver nomes pelo roteador pode adicionar lentidão percebida ao abrir sites, mesmo com ping ok.",
                "Testar DNS 1.1.1.1/8.8.8.8 direto no sistema/roteador (a coleta já compara os dois).")
    # swap / maquina
    sysd = latest.get("system") or {}
    if sysd.get("swap_used_mb") is not None and sysd.get("mem_total_mb"):
        frac = sysd["swap_used_mb"] / max(sysd["mem_total_mb"], 1)
        if frac > 0.5:
            add("baixa", f"Máquina sob pressão de memória (swap {sysd.get('swap_used_mb')} MB em uso)",
                f"Última amostra: swap usado {sysd.get('swap_used_mb')} MB de ~{sysd.get('mem_total_mb')} MB de RAM, "
                f"load1={sysd.get('load1')}.",
                "Swap alto pode deixar o PC 'pesado', mas NÃO explica ping de 70–150 ms ao roteador — são fenômenos separados.",
                "Observar consumo (navegadores devs abertos); não confundir com a causa de rede.")
    if n_tarde < 20:
        add("info", "Coleta da tarde ainda curta para veredito final",
            f"Apenas n={n_tarde} amostras entre 15–18h até agora.",
            "Os números acima são do que já foi coletado hoje; o padrão fica conclusivo com mais tardes.",
            "Deixar o agente rodar; o veredito preliminar já aparece em reports/report.html.")
    # ---- roteador (sondas ao gateway em rec["router"]) ----
    rprobes = [r for r in recs if r.get("router")]
    if rprobes:
        def _rok(rp):
            return bool((rp.get("http") or {}).get("status") or (rp.get("upnp") or {}).get("found")
                        or (rp.get("snmp") or {}).get("sysDescr"))
        n_ok = sum(1 for r in rprobes if _rok(r["router"]))
        reboots = []
        prev_by_gw = {}
        for r in rprobes:
            rp = r["router"]; gwk = rp.get("gateway_ip")
            up_s = (rp.get("upnp") or {}).get("uptime_s") or (rp.get("snmp") or {}).get("uptime_s")
            if gwk in prev_by_gw and isinstance(up_s, int) and isinstance(prev_by_gw[gwk], (int, float)) \
                    and up_s < prev_by_gw[gwk] - 900:
                reboots.append(r.get("ts_local"))
            if isinstance(up_s, int):
                prev_by_gw[gwk] = up_s
        if reboots:
            add("alta", f"O roteador reiniciou {len(reboots)} vez(es) no período",
                "Uptime do roteador (UPnP/SNMP) caiu entre coletas em: " + ", ".join(str(x) for x in reboots) + ".",
                "Reinício/queda do aparelho explica 'voltou ao normal depois de reiniciar' pelo outro motivo: "
                "o equipamento estava travado ou caindo — veja se coincide com os horários de lentidão.",
                "Conferir no log dos snapshots se há quedas de WAN associadas; se reinicia sozinho todo dia ~16h, cobrar troca/manutenção.")
        last_rp = rprobes[-1]["router"]
        u = last_rp.get("upnp") or {}
        ext_ip = u.get("external_ip") or ""
        if ext_ip.startswith("100."):
            try:
                second = int(ext_ip.split(".")[1])
            except (ValueError, IndexError):
                second = -1
            if 64 <= second <= 127:
                add("media", "Seu roteador está atrás de CGNAT (IP compartilhado do provedor)",
                    f"IP da WAN do roteador: {ext_ip} (faixa 100.64.0.0/10, CGNAT).",
                    "O provedor compartilha um IP público entre vários clientes. Congestionamento no CGNAT no pico da tarde "
                    "também derruba a velocidade — mas só é a causa se o trecho local estiver bom (gateway <10 ms).",
                    "Se após corrigir o Wi-Fi o gateway ficar rápido e a internet continuar lenta às 16h, "
                    "este item vira a evidência principal para cobrar a CRAVNET (anexar report.md + snapshots).")
        web = last_rp.get("web") or {}
        if web.get("authenticated"):
            add("info", f"Acesso web ao roteador ativo: {web.get('sys_log_count', 0)} eventos de log e "
                        f"{len(web.get('clients') or [])} clientes Wi-Fi",
                f"Login somente-leitura concedido (arquivo de senha local 0600) no gateway "
                f"{last_rp.get('gateway_ip')}; log interno, DHCP e clientes coletados a cada ~5 min.",
                "O log completo do aparelho fica nos snapshots (router_web_syslog.txt) para correlacionar "
                "quedas/reinícios com os horários de lentidão.",
                "Nenhuma ação: manter a liberação por MAC no roteador e o arquivo de senha protegido.")
        elif web.get("error"):
            add("baixa", "Login web do roteador não autenticou",
                f"Última sonda: {str(web.get('error'))[:160]}"
                + (f" (detalhe: {web.get('auth_status')})" if web.get("auth_status") else ""),
                "A senha pode ter mudado ou foi digitada errada no arquivo local; o agente entra em cooldown "
                "anti-bloqueio e não fica tentando.",
                "Corrigir o arquivo ~/.config/netmonitor/router-password (sem enviá-la no chat) e aguardar o cooldown.")
        if n_ok == 0 and len(rprobes) >= 3:
            add("info", "Não foi possível ler dados do roteador (gerência sem resposta)",
                f"{len(rprobes)} sondas ao gateway ({rprobes[-1]['router'].get('gateway_ip')}): "
                "página web, UPnP e SNMP não responderam (timeout/filtrado).",
                "É comum o provedor desativar a administração remota do aparelho. Sem isso, log interno, "
                "sinal da fibra e lista de clientes do roteador ficam inacessíveis sem a senha de administrador.",
                "Pedir ao suporte a liberação do acesso web/SNMP ou a senha de administrador; o agente já tenta a cada ciclo e passa a coletar assim que responder.")
        elif u.get("modelName") or u.get("friendlyName"):
            add("info", f"Roteador identificado: {u.get('friendlyName') or u.get('modelName')}",
                f"Gateway {last_rp.get('gateway_ip')} · MAC {last_rp.get('mac') or '—'} · "
                f"uptime na última sonda: {u.get('uptime_s')} s · IP WAN: {ext_ip or '—'}.",
                "Identificação automática via UPnP — incluindo reinícios (uptime) e tráfego total da WAN.",
                "Nenhuma ação: item informativo para correlacionar reinícios/quedas com os horários de lentidão.")
    with SYSLOG_LOCK:
        syslog_snapshot = list(SYSLOG_LINES)
        syslog_count = SYSLOG_STATE["count"]
    if syslog_snapshot:
        last_msg = syslog_snapshot[-1].get("message", "")
        add("info", f"Logs do roteador chegando por syslog ({syslog_count} mensagens)",
            f"Canal concedido pelo roteador na porta {SYSLOG_PORT}/UDP — última: {last_msg[:160]}",
            "O próprio roteador envia seus logs para este PC: nenhuma sondagem nossa. "
            "Quedas de WAN, DHCP e eventos de Wi-Fi do aparelho aparecem aqui com horário.",
            "Nenhuma ação: manter o syslog ativado no roteador; as linhas completas ficam em logs/router-syslog.log.")
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return findings


def service_active():
    try:
        r = subprocess.run(["systemctl", "--user", "is-active", "netmonitor"],
                           capture_output=True, text=True, timeout=3)
        return r.stdout.strip()
    except Exception:  # noqa: BLE001
        return "desconhecido"


# ---------------------------------------------------------------- settings (wizard)
def _read_json_safe(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _write_json_atomic(path, obj, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode or 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    if mode:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _base_router_cfg():
    cfg = _read_json_safe(BASE / "config.json")
    r = cfg.get("router") if isinstance(cfg, dict) else None
    return dict(r) if isinstance(r, dict) else {}


def _run_text(cmd, timeout=4):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:  # noqa: BLE001
        return ""


_PROVIDER_CACHE = {"at": 0.0, "data": None}


def _detect_provider(latest):
    """Sugestao de provedor: IP publico + PTR reverso dos saltos + org (best-effort)."""
    if _PROVIDER_CACHE["data"] is not None and time.monotonic() - _PROVIDER_CACHE["at"] < 600:
        return dict(_PROVIDER_CACHE["data"])
    pub = None
    loc = None
    txt = _run_text(["curl", "-sL", "--max-time", "4", "https://www.cloudflare.com/cdn-cgi/trace"])
    for line in txt.splitlines():
        k, _, v = line.partition("=")
        if k.strip() == "ip" and v.strip():
            pub = v.strip()
        elif k.strip() == "loc":
            loc = v.strip()
    if not pub:
        cand = _run_text(["curl", "-s", "--max-time", "4", "https://api.ipify.org"]).strip()
        pub = cand if re.fullmatch(r"[\d.]+", cand or "") else None
    ips = []
    if pub:
        ips.append(pub)
    mtr = (latest.get("mtr") or {}) if latest else {}
    for hop in (mtr.get("external_hops") or []):
        h = hop.get("host")
        if h and h not in ips and not h.startswith(
                ("192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "10.")):
            ips.append(h)
    ptrs = {}
    if ips:
        def _ptr(ip):
            try:
                return ip, socket.gethostbyaddr(ip)[0]
            except Exception:  # noqa: BLE001
                return ip, None
        try:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=6) as ex:
                for ip, host in ex.map(_ptr, ips[:7], timeout=4):
                    if host:
                        ptrs[ip] = host
        except Exception:  # noqa: BLE001
            pass
    org = None
    if pub:
        o = _run_text(["curl", "-s", "--max-time", "4", f"https://ipapi.co/{pub}/org/"]).strip()
        if o and len(o) > 2 and "Reserved" not in o and "error" not in o.lower():
            org = o[:120]
    name = org
    if not name:
        for host in ptrs.values():
            labels = [x for x in host.rstrip(".").split(".") if x]
            if len(labels) >= 2:
                cand = ".".join(labels[-2:])
                if cand != "co.br" and not re.fullmatch(r"[0-9.]+", cand):
                    name = cand
                    break
    data = {"public_ip": pub, "country": loc, "org": org, "ptrs": ptrs,
            "suggested_name": name}
    _PROVIDER_CACHE.update(at=time.monotonic(), data=data)
    return dict(data)


def _detected_info():
    recs = load_all()
    last = recs[-1] if recs else {}
    iface = last.get("iface") or "wlp1s0"
    mac_cur = mac_perm = None
    out = _run_text(["ip", "link", "show", iface])
    m = re.search(r"link/ether ([\da-f:]+)", out)
    if m:
        mac_cur = m.group(1)
    m = re.search(r"permaddr ([\da-f:]+)", out)
    mac_perm = m.group(1) if m else mac_cur
    if not mac_perm:
        out2 = _run_text(["iw", "dev", iface, "info"])
        m = re.search(r"permaddr ([\da-f:]+)", out2)
        mac_perm = m.group(1) if m else mac_cur
    pc_ip = None
    gw = last.get("gateway_ip")
    if gw:
        out3 = _run_text(["ip", "route", "get", gw])
        m = re.search(r"src ([\d.]+)", out3)
        pc_ip = m.group(1) if m else None
    # ultimo registro com sonda ao roteador; para modelo/WAN prefere o mais
    # recente que tenha UPnP com modelo (uma sonda isolada pode falhar)
    rp = {}
    rp_model = {}
    for r in reversed(recs):
        if r.get("router"):
            if not rp:
                rp = r["router"]
            if (r["router"].get("upnp") or {}).get("modelName"):
                rp_model = r["router"]
                break
    upnp = (rp_model or rp).get("upnp") or {}
    web = (rp_model or rp).get("web") or {}
    txt_brand = " ".join(str(x) for x in [upnp.get("manufacturer"), upnp.get("modelName"),
                                          upnp.get("friendlyName"), rp.get("vendor")] if x).upper()
    if "MERCUSYS" in txt_brand:
        suggested_brand = "mercusys_su"
    elif "TP-LINK" in txt_brand or "TPLINK" in txt_brand:
        suggested_brand = "tplink_su"
    elif "HUAWEI" in txt_brand:
        suggested_brand = "huawei"
    else:
        suggested_brand = None
    neighbors = []
    for line in _run_text(["ip", "neigh", "show", "dev", iface]).splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+(?:lladdr\s+(\S+)\s+)?(\w+)", line)
        if m:
            neighbors.append({"ip": m.group(1), "mac": m.group(2) or "", "state": m.group(3)})
    neighbors.sort(key=lambda x: [int(p) if p.isdigit() else p for p in x["ip"].split(".")])
    ssid = last.get("ssid")
    if not ssid:
        m = re.search(r"^\s*SSID: (.+)$", _run_text(["iw", "dev", iface, "link"]), re.M)
        ssid = m.group(1).strip() if m else None
    return {"gateway_ip": gw, "ssid": ssid, "iface": iface,
            "pc_ip": pc_ip, "mac_current": mac_cur, "mac_permanent": mac_perm,
            "gateway_mac": rp.get("mac"), "gateway_vendor": rp.get("vendor"),
            "router_model": upnp.get("modelName") or upnp.get("friendlyName"),
            "wan_ip": upnp.get("external_ip"), "wan_uptime_s": upnp.get("uptime_s"),
            "clients_count": len(web.get("clients") or []),
            "dhcp_count": len(web.get("dhcp_clients") or []),
            "neighbors": neighbors[:32],
            "suggested_brand": suggested_brand,
            "provider": _detect_provider(last)}


def _host_only(url):
    try:
        p = urlparse(url)
        if not p.hostname:
            return ""
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{p.hostname}{port}"
    except Exception:  # noqa: BLE001
        return ""


def _settings_view():
    base = _base_router_cfg()
    eff = router_mod.load_effective_router_cfg(base)
    settings_path, secrets_path = router_mod.settings_paths()
    stored = _read_json_safe(settings_path)
    st = router_mod.password_status(base)
    secrets_raw = _read_json_safe(secrets_path)
    secrets_mode = None
    try:
        secrets_mode = oct(secrets_path.stat().st_mode & 0o777)[2:]
    except OSError:
        pass
    return {
        "configured": settings_path.exists(),
        "brand": eff.get("brand", "auto"),
        "gateway_ip": stored.get("gateway_ip", ""),
        "username": eff.get("username", "admin"),
        "web_enabled": bool(eff.get("web_enabled", True)),
        "upnp_enabled": bool(eff.get("upnp_enabled", True)),
        "snmp_enabled": bool(eff.get("snmp_enabled", False)),
        "router_interval_s": int(eff.get("router_interval_s") or 300),
        "has_password": st["has_password"],
        "password_source": st["source"],
        "has_snmp_community": st["has_snmp_community"],
        "secrets_encrypted": bool(secrets_raw.get("_v") == 2),
        "secrets_mode": secrets_mode,
        "secrets_protected": secrets_mode == "600",
        "provider": stored.get("provider", ""),
        "model": stored.get("model", ""),
        "provider_url": stored.get("provider_url", ""),
        "whatsapp": stored.get("whatsapp", ""),
        "webhook_enabled": bool(eff.get("webhook_enabled", False)),
        "has_webhook_url": bool(st.get("has_webhook_url")),
        "webhook_host": _host_only(eff.get("webhook_url") or ""),
        "residence_id": stored.get("residence_id", ""),
        "central_url": stored.get("central_url", ""),
        "has_ingest_token": bool(st.get("has_ingest_token")),
        "presets": [{"id": k, "label": v["label"], "web_client": v["web_client"],
                     "hint": v["hint"]} for k, v in router_mod.BRANDS.items()],
        "detected": _detected_info(),
    }


def _clean_settings_body(body):
    """Valida o corpo do wizard; devolve (settings_dict, secrets_updates)."""
    if not isinstance(body, dict):
        raise ValueError("corpo JSON invalido")
    out = {}
    brand = body.get("brand")
    if brand is not None:
        if brand not in router_mod.BRANDS:
            raise ValueError(f"marca invalida: {brand!r}")
        out["brand"] = brand
    if "gateway_ip" in body:
        gw = str(body.get("gateway_ip") or "").strip()
        if gw and not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", gw):
            raise ValueError("gateway_ip invalido")
        out["gateway_ip"] = gw
    if "username" in body:
        out["username"] = str(body.get("username") or "admin")[:64]
    if "provider" in body:
        out["provider"] = str(body.get("provider") or "")[:128]
    if "provider_url" in body:
        u = str(body.get("provider_url") or "").strip()[:300]
        if u and not re.match(r"https?://", u):
            raise ValueError("provider_url deve comecar com http:// ou https://")
        out["provider_url"] = u
    if "residence_id" in body:
        out["residence_id"] = str(body.get("residence_id") or "")[:64]
    if "central_url" in body:
        cu = str(body.get("central_url") or "").strip()[:300]
        if cu and not re.match(r"https?://", cu):
            raise ValueError("central_url deve comecar com http:// ou https://")
        out["central_url"] = cu
    if "model" in body:
        out["model"] = str(body.get("model") or "")[:128]
    if "whatsapp" in body:
        digits = re.sub(r"\D", "", str(body.get("whatsapp") or ""))
        if digits and not (10 <= len(digits) <= 15):
            raise ValueError("whatsapp invalido (use DDI+DDD+numero, ex. 5511999999999)")
        out["whatsapp"] = digits
    if "webhook_enabled" in body:
        out["webhook_enabled"] = bool(body["webhook_enabled"])
    for k in ("web_enabled", "upnp_enabled", "snmp_enabled"):
        if k in body:
            out[k] = bool(body[k])
    if "router_interval_s" in body:
        try:
            iv = int(body["router_interval_s"])
        except (TypeError, ValueError):
            raise ValueError("router_interval_s invalido")
        out["router_interval_s"] = min(max(iv, 30), 86400)
    secrets_upd = {}
    if body.get("password"):
        secrets_upd["web_password"] = str(body["password"])[:256]
    if body.get("clear_password"):
        secrets_upd["web_password"] = None
    if body.get("snmp_community"):
        secrets_upd["snmp_community"] = str(body["snmp_community"])[:128]
    if body.get("clear_snmp_community"):
        secrets_upd["snmp_community"] = None
    if body.get("webhook_url"):
        u = str(body["webhook_url"]).strip()[:500]
        if not re.match(r"https?://", u):
            raise ValueError("webhook_url deve comecar com http:// ou https://")
        secrets_upd["webhook_url"] = u
    if body.get("clear_webhook_url"):
        secrets_upd["webhook_url"] = None
    if body.get("ingest_token"):
        secrets_upd["ingest_token"] = str(body["ingest_token"])[:128]
    if body.get("clear_ingest_token"):
        secrets_upd["ingest_token"] = None
    return out, secrets_upd


def _save_settings(body):
    clean, secrets_upd = _clean_settings_body(body)
    settings_path, secrets_path = router_mod.settings_paths()
    settings = _read_json_safe(settings_path)
    settings.update(clean)
    settings["saved_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    _write_json_atomic(settings_path, settings)
    if secrets_upd:
        secrets = router_mod.decrypt_secrets()  # plano (descriptografado), nunca o bruto cifrado
        for k, v in secrets_upd.items():
            if v is None:
                secrets.pop(k, None)
            else:
                secrets[k] = v
        _write_json_atomic(secrets_path, router_mod.encrypt_secrets(secrets), mode=0o600)
    return _settings_view()


def _test_summary(rp):
    u = rp.get("upnp") or {}
    w = rp.get("web") or {}
    s = rp.get("snmp") or {}
    h = rp.get("http") or {}
    return {
        "gateway_ip": rp.get("gateway_ip"), "brand": rp.get("brand"),
        "mac": rp.get("mac"), "vendor": rp.get("vendor"),
        "skipped_probe": rp.get("skipped"),
        "http": {"status": h.get("status"), "title": h.get("title"), "error": h.get("error")},
        "upnp": {"found": u.get("found"), "model": u.get("modelName") or u.get("friendlyName"),
                 "external_ip": u.get("external_ip"), "uptime_s": u.get("uptime_s"),
                 "error": u.get("error")},
        "web": {"authenticated": w.get("authenticated"), "error": w.get("error"),
                "skipped": w.get("skipped"), "auth_status": w.get("auth_status"),
                "sys_log_count": w.get("sys_log_count"),
                "clients": len(w.get("clients") or []),
                "dhcp_clients": len(w.get("dhcp_clients") or [])},
        "snmp": {"sysDescr": (str(s.get("sysDescr") or "")[:120] or None),
                 "error": s.get("error"), "skipped": s.get("skipped")},
    }


def _run_settings_test(body):
    eff = router_mod.load_effective_router_cfg(_base_router_cfg())
    if isinstance(body, dict) and body:
        clean, secrets_upd = _clean_settings_body(body)
        eff.update(clean)
        if secrets_upd.get("web_password"):
            eff["_web_password"] = secrets_upd["web_password"]
        if secrets_upd.get("snmp_community"):
            eff["snmp_community"] = secrets_upd["snmp_community"]
    detected = _detected_info()
    gw = str(eff.get("gateway_ip") or detected.get("gateway_ip") or "")
    if not gw:
        raise ValueError("gateway nao detectado; informe o IP do roteador")
    rp = router_mod.probe_router(gw, detected.get("iface"), eff)
    return _test_summary(rp)


# ---------------------------------------------------------------- ticket do provedor
def _ticket_summary():
    recs = load_all()
    bundle = report_mod.build(recs)
    ps = bundle["period_stats"]

    def slim(s):
        return {"n": s.get("n_samples"),
                "gateway_p95": (s.get("gateway_ms") or {}).get("p95"),
                "external_p95": (s.get("ext_ms") or {}).get("p95"),
                "beyond_p95": (s.get("beyond_gw_ms") or {}).get("p95"),
                "signal_mean": (s.get("signal_dbm") or {}).get("mean"),
                "retry_mean": (s.get("retry_ratio") or {}).get("mean"),
                "dl_mean": (s.get("dl_mbps") or {}).get("mean"),
                "ul_mean": (s.get("ul_mbps") or {}).get("mean")}

    rp = {}
    last_anom = None
    for r in reversed(recs):
        if r.get("router"):
            if not rp:
                rp = r["router"]
            # prefere o registro mais recente com clientes (uma sonda pode falhar neles)
            w = (r["router"].get("web") or {})
            if w.get("clients"):
                rp = r["router"]
                if last_anom is not None:
                    break
        if last_anom is None and r.get("anomaly"):
            last_anom = {"ts": r.get("ts_local"), "flags": r.get("flags") or []}
        if rp and last_anom and (rp.get("web") or {}).get("clients"):
            break
    up = rp.get("upnp") or {}
    web = rp.get("web") or {}
    settings = _read_json_safe(BASE / "data" / "settings.json")
    snaps = []
    if SNAPSHOTS.exists():
        for d in sorted(SNAPSHOTS.iterdir(), key=lambda x: x.name, reverse=True)[:5]:
            if d.is_dir():
                snaps.append({"name": d.name,
                              "has_syslog": (d / "router_web_syslog.txt").exists()})
    evid = []
    if ps["tarde-problema 15-18"]["n_samples"] >= 20:
        evid.append("relatorio comparativo tarde x manha (report.html/report.md)")
    if snaps:
        evid.append(f"{len(snaps)} snapshot(s) de anomalia (MTR/traceroute, journal, throughput)")
    if any(s["has_syslog"] for s in snaps):
        evid.append("log interno do roteador (router_web_syslog.txt nos snapshots)")
    if web.get("authenticated"):
        evid.append("dados do roteador via web (log interno, DHCP e clientes Wi-Fi)")
    if up.get("found"):
        evid.append("dados UPnP do roteador (modelo, IP WAN, uptime, trafego)")
    last_rec = recs[-1] if recs else {}
    conn_type = last_rec.get("connection_type") or (
        "ethernet" if str(last_rec.get("iface") or "").startswith(("enp", "eth", "eno", "enx"))
        else "wifi" if str(last_rec.get("iface") or "").startswith(("wl", "wlan")) else "other")
    return {
        "connection_type": conn_type, "iface": last_rec.get("iface"),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "provider": settings.get("provider") or bundle.get("provider") or "seu provedor",
        "provider_url": settings.get("provider_url") or "",
        "samples": len(recs), "first_day": bundle["first_day"], "last_day": bundle["last_day"],
        "verdict_title": bundle["title"], "verdict_body": bundle["body"],
        "evidence": bundle["evidence"],
        "periods": {"tarde": slim(ps["tarde-problema 15-18"]),
                    "manha": slim(ps["manha 08-12"])},
        "last_anomaly": last_anom,
        "router_model": settings.get("model") or up.get("modelName") or up.get("friendlyName"),
        "router_wan": up.get("external_ip"), "router_uptime_s": up.get("uptime_s"),
        "clients_count": len(web.get("clients") or []),
        "dhcp_count": len(web.get("dhcp_clients") or []),
        "sys_log_count": web.get("sys_log_count"),
        "evidences": evid, "snapshots": snaps,
    }


def _ticket_text(summary, client):
    t = summary["periods"]["tarde"]
    m = summary["periods"]["manha"]
    f = report_mod.fmt
    freq = client.get("freq") or "todos os dias"
    when = client.get("when") or "por volta das 16h"
    lines = [f"Assunto: lentidão recorrente {freq} {when} — evidências de diagnóstico anexas", ""]
    who = " · ".join(x for x in [client.get("name"), client.get("address"), client.get("phone")] if x)
    if who:
        lines.append(f"Cliente: {who}")
    if client.get("protocol"):
        lines.append(f"Protocolo anterior: {client['protocol']}")
    lines.append(f"Provedor: {summary['provider']}")
    if summary.get("router_model"):
        lines.append(f"Roteador: {summary['router_model']}")
    if summary.get("connection_type"):
        via = "cabo Ethernet" if summary["connection_type"] == "ethernet" else "Wi-Fi" if summary["connection_type"] == "wifi" else summary["connection_type"]
        lines.append(f"Conexão do PC de diagnóstico: via {via} ({summary.get('iface') or ''})")
    lines.append("")
    lines.append("Problema: lentidão acentuada (páginas e serviços lentos) sem queda total do link, repetindo no horário acima.")
    la = summary.get("last_anomaly")
    if la:
        lines.append(f"Última ocorrência registrada pelo monitoramento: {la.get('ts')} ({', '.join(la.get('flags') or [])})")
    lines.append("")
    lines.append("Veredito do diagnóstico local (NetLens):")
    lines.append(summary["verdict_title"])
    lines.append(summary["verdict_body"])
    lines.append("")
    lines.append("Números (p95 = 95% das medições; tarde 15–18h vs manhã):")
    lines.append(f"- Tempo até meu roteador (1º salto): tarde {f(t['gateway_p95'])} ms vs manhã {f(m['gateway_p95'])} ms")
    lines.append(f"- Tempo até a internet: tarde {f(t['external_p95'])} ms vs manhã {f(m['external_p95'])} ms")
    lines.append(f"- Latência além do roteador: tarde {f(t['beyond_p95'])} ms")
    retry_t = f"{t['retry_mean'] * 100:.0f}%" if t.get("retry_mean") is not None else "—"
    lines.append(f"- Sinal Wi-Fi médio na tarde: {f(t['signal_mean'])} dBm · reenvios (retries): {retry_t}")
    lines.append(f"- Download médio medido: tarde {f(t['dl_mean'], 1)} Mbps vs manhã {f(m['dl_mean'], 1)} Mbps")
    if summary.get("router_wan"):
        uptxt = f"{summary['router_uptime_s'] // 60} min" if summary.get("router_uptime_s") is not None else "—"
        lines.append(f"- Roteador: WAN {summary['router_wan']}, ligado há {uptxt}, {summary['clients_count']} clientes Wi-Fi")
    lines.append("")
    tried = client.get("tried") or []
    if tried:
        lines.append("Já tentei: " + "; ".join(tried) + ".")
        lines.append("")
    lines.append("Peço, por favor: (1) verificar saturação/congestionamento do meu link e do CGNAT nesse horário; (2) conferir registros de queda e níveis ópticos (se aplicável); (3) informar a causa raiz e as providências. Seguem em anexo relatório completo, séries de medição e snapshots do horário (MTR/traceroute, log do roteador e testes de velocidade).")
    lines.append("")
    lines.append(f"Gerado automaticamente pelo NetLens em {summary['generated_at']} a partir de {summary['samples']} medições ({summary['first_day']} a {summary['last_day']}).")
    return "\n".join(lines) + "\n"


def _ticket_text_whatsapp(summary, client):
    """Versao curta para WhatsApp (limite pratico de URL wa.me ~1800 chars)."""
    t = summary["periods"]["tarde"]
    m = summary["periods"]["manha"]
    f = report_mod.fmt
    freq = client.get("freq") or "todos os dias"
    when = client.get("when") or "por volta das 16h"
    lines = [f"*NetLens — chamado de lentidão* ({freq} {when})", ""]
    who = " · ".join(x for x in [client.get("name"), client.get("address"), client.get("phone")] if x)
    if who:
        lines.append(who)
    if client.get("protocol"):
        lines.append(f"Protocolo anterior: {client['protocol']}")
    lines.append(f"Provedor: {summary['provider']}")
    lines.append("")
    lines.append("Problema: internet lenta no horário acima, sem queda total do link.")
    la = summary.get("last_anomaly")
    if la:
        lines.append(f"Última ocorrência: {la.get('ts')} ({', '.join(la.get('flags') or [])})")
    lines.append("")
    lines.append(f"*Diagnóstico NetLens:* {summary['verdict_title']}")
    lines.append(f"- Até o roteador (tarde): {f(t['gateway_p95'])} ms (normal <10 ms)")
    lines.append(f"- Até a internet (tarde): {f(t['external_p95'])} ms")
    retry_t = f"{t['retry_mean'] * 100:.0f}%" if t.get("retry_mean") is not None else "—"
    lines.append(f"- Wi-Fi: sinal {f(t['signal_mean'])} dBm · reenvios {retry_t}")
    lines.append(f"- Download (tarde/manhã): {f(t['dl_mean'], 1)} / {f(m['dl_mean'], 1)} Mbps")
    if summary.get("router_model"):
        lines.append(f"- Roteador: {summary['router_model']}" + (f" · WAN {summary['router_wan']}" if summary.get("router_wan") else ""))
    tried = client.get("tried") or []
    if tried:
        lines.append(f"Já tentei: {'; '.join(tried)}.")
    lines.append("")
    lines.append("Peço verificação de saturação/CGNAT e níveis ópticos no horário. Tenho pacote de evidências (.zip com relatório, medições e log do roteador) para enviar se precisarem.")
    text = "\n".join(lines)
    if len(text) > 1850:
        text = text[:1820].rstrip() + "\n…(detalhes no pacote de evidências)"
    return text + "\n"


def _ticket_summary_md(summary):
    t = summary["periods"]["tarde"]
    m = summary["periods"]["manha"]
    f = report_mod.fmt
    lines = [f"# Resumo de evidências — NetLens ({summary['generated_at']})", "",
             f"Provedor: {summary['provider']} · Amostras: {summary['samples']} ({summary['first_day']} a {summary['last_day']})", "",
             f"## {summary['verdict_title']}", summary["verdict_body"], "",
             "## Números (tarde 15–18h vs manhã)", "",
             "| métrica | tarde | manhã |", "|---|---|---|",
             f"| gateway p95 (ms) | {f(t['gateway_p95'])} | {f(m['gateway_p95'])} |",
             f"| externo p95 (ms) | {f(t['external_p95'])} | {f(m['external_p95'])} |",
             f"| além do gateway p95 (ms) | {f(t['beyond_p95'])} | {f(m['beyond_p95'])} |",
             f"| sinal Wi-Fi médio (dBm) | {f(t['signal_mean'])} | {f(m['signal_mean'])} |",
             f"| retries médio | {f(t['retry_mean'] * 100 if t['retry_mean'] is not None else None)}% | {f(m['retry_mean'] * 100 if m['retry_mean'] is not None else None)}% |",
             f"| download médio (Mbps) | {f(t['dl_mean'], 1)} | {f(m['dl_mean'], 1)} |", "",
             "## Evidências no pacote", ""]
    lines += [f"- {e}" for e in summary["evidence"]]
    lines += ["", "## Anexos incluídos", ""]
    lines += [f"- snapshots/{s['name']}/" for s in summary["snapshots"]]
    lines += ["- relatorio/report.html e report.md", "- medicoes/*.csv (séries recentes)", "- diagnostico.txt"]
    return "\n".join(lines) + "\n"


def _diagnostico_txt():
    parts = [f"netmonitor diagnostico — {datetime.now().astimezone().isoformat(timespec='seconds')}",
             f"host: {socket.gethostname()}", "", "== ip route ==",
             _run_text(["ip", "route"]).strip(), "", "== ip addr ==",
             _run_text(["ip", "-br", "addr"]).strip()]
    return "\n".join(parts) + "\n"


def _ticket_zip(client):
    import io
    import zipfile
    summary = _ticket_summary()
    try:
        report_mod.generate()
    except Exception:  # noqa: BLE001
        pass
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("chamado.md", _ticket_text(summary, client))
        z.writestr("resumo-evidencias.md", _ticket_summary_md(summary))
        for name in ("report.html", "report.md"):
            p = report_mod.REPORTS / name
            if p.exists():
                z.write(p, f"relatorio/{name}")
        for p in sorted(DATA.glob("metrics-*.csv"))[-3:]:
            z.write(p, f"medicoes/{p.name}")
        total = 0
        if SNAPSHOTS.exists():
            dirs = sorted((d for d in SNAPSHOTS.iterdir() if d.is_dir()),
                          key=lambda x: x.name, reverse=True)[:3]
            for d in dirs:
                for f in sorted(d.iterdir()):
                    if f.is_file() and f.stat().st_size <= 3_000_000 and total <= 30_000_000:
                        z.write(f, f"snapshots/{d.name}/{f.name}")
                        total += f.stat().st_size
        z.writestr("diagnostico.txt", _diagnostico_txt())
    return buf.getvalue(), summary


# ---------------------------------------------------------------- NOC-lite (ingestao)
def _noc_events_path():
    return DATA / "noc-events.jsonl"


def _noc_summary():
    path = _noc_events_path()
    events = []
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except Exception:  # noqa: BLE001
                    continue
    by_res = {}
    for ev in events:
        rid = str(ev.get("residence_id") or ev.get("host") or ev.get("source_ip") or "desconhecida")
        cur = by_res.setdefault(rid, {"residence_id": rid, "events": 0})
        cur["events"] += 1
        cur["last_seen"] = ev.get("received_at") or cur.get("last_seen")
        cur["provider"] = ev.get("provider") or cur.get("provider")
        cur["last_event"] = ev.get("event") or cur.get("last_event")
        cur["last_flags"] = ev.get("flags") or cur.get("last_flags")
        cur["last_snapshot"] = ev.get("snapshot") or cur.get("last_snapshot")
        gw = (ev.get("gateway") or {}).get("avg_ms")
        if gw is not None:
            cur["last_gateway_avg_ms"] = gw
    residences = sorted(by_res.values(), key=lambda x: x.get("last_seen") or "", reverse=True)
    return {"configured": bool(router_mod.decrypt_secrets().get("ingest_token")),
            "total_events": len(events), "residences": residences}


def _ingest_token_generate():
    tok = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
    secrets = router_mod.decrypt_secrets()
    secrets["ingest_token"] = tok
    _sp, secrets_path = router_mod.settings_paths()
    _write_json_atomic(secrets_path, router_mod.encrypt_secrets(secrets), mode=0o600)
    return tok


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "netmonitor-web/1.0"

    def log_message(self, fmt, *args):  # silencioso (journal ficaria poluido)
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path, ctype):
        try:
            data = Path(path).read_bytes()
        except OSError:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        path = unquote(u.path)
        qs = parse_qs(u.query)
        try:
            if path == "/" or path == "/index.html":
                self._file(BASE / "dashboard.html", "text/html; charset=utf-8"); return
            if path == "/favicon.ico":
                self.send_response(204); self.end_headers(); return
            if path == "/api/noc":
                self._json(_noc_summary()); return
            if path == "/api/ticket":
                self._json(_ticket_summary()); return
            if path == "/api/ticket.zip":
                client = {
                    "name": (qs.get("nome") or [""])[0],
                    "address": (qs.get("endereco") or [""])[0],
                    "phone": (qs.get("telefone") or [""])[0],
                    "protocol": (qs.get("protocolo") or [""])[0],
                    "freq": (qs.get("freq") or [""])[0],
                    "when": (qs.get("horario") or [""])[0],
                    "tried": [x for x in ((qs.get("tentativas") or [""])[0].split(",")) if x],
                }
                data, _summary = _ticket_zip(client)
                fname = "netlens-chamado-" + datetime.now().strftime("%Y%m%d-%H%M") + ".zip"
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/relatorio":
                try:
                    report_mod.generate()
                except Exception:  # noqa: BLE001
                    pass
                self._file(report_mod.REPORTS / "report.html", "text/html; charset=utf-8"); return
            if path == "/api/settings":
                self._json(_settings_view()); return
            if path == "/api/latest":
                recs = load_all()
                if not recs:
                    self._json({"error": "sem dados"}); return
                last = recs[-1]
                d = rec_dt(last)
                age = (datetime.now().astimezone() - d).total_seconds() if d else None
                self._json({"record": slim(last), "raw_ts": last.get("ts"),
                            "age_s": round(age, 1) if age is not None else None,
                            "total": len(recs), "first_ts": recs[0].get("ts_local"),
                            "service": service_active()}); return
            if path == "/api/data":
                recs = load_all()
                filt = filter_recs(recs, qs)
                shown = downsample(filt)
                self._json({"count_total": len(filt), "count_shown": len(shown),
                            "downsampled": len(shown) < len(filt),
                            "records": [slim(r) for r in shown],
                            "first": filt[0].get("ts_local") if filt else None,
                            "last": filt[-1].get("ts_local") if filt else None}); return
            if path == "/api/stats":
                recs = filter_recs(load_all(), qs)
                by_hour = {}
                for h in range(24):
                    by_hour[str(h)] = report_mod.stats([r for r in recs if r.get("hour") == h])
                self._json({"n": len(recs), "hours": by_hour,
                            "overall": report_mod.stats(recs),
                            "first": recs[0].get("ts_local") if recs else None,
                            "last": recs[-1].get("ts_local") if recs else None}); return
            if path == "/api/findings":
                recs = load_all()
                bundle = report_mod.build(recs)
                self._json({"findings": collect_findings(recs),
                            "verdict": {"title": bundle["title"], "body": bundle["body"],
                                        "evidence": bundle["evidence"]},
                            "records": len(recs),
                            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds")}); return
            if path == "/api/router":
                recs = load_all()
                for r in reversed(recs):
                    if r.get("router"):
                        self._json({"router": r["router"], "sampled_at": r.get("ts_local"),
                                    "gateway_ip": r["router"].get("gateway_ip")})
                        return
                self._json({"router": None}); return
            if path == "/api/routerlog":
                n = min(int(qs.get("lines", ["50"])[0] or 50), 200)
                with SYSLOG_LOCK:
                    lines = list(SYSLOG_LINES)[-n:]
                    state = dict(SYSLOG_STATE)
                self._json({"listening": state["listening"], "error": state["error"],
                            "count": state["count"], "last_at": state["last_at"],
                            "port": SYSLOG_PORT, "lines": lines}); return
            if path == "/api/log":
                n = min(int(qs.get("lines", ["120"])[0] or 120), 500)
                p = LOGS / "agent.log"
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-n:] if p.exists() else []
                self._json({"lines": lines}); return
            if path == "/api/snapshots":
                out = []
                if SNAPSHOTS.exists():
                    for d in sorted(SNAPSHOTS.iterdir(), key=lambda x: x.name, reverse=True):
                        if d.is_dir():
                            out.append({"name": d.name,
                                        "mtime": datetime.fromtimestamp(d.stat().st_mtime).astimezone().isoformat(timespec="seconds"),
                                        "files": sorted(f.name for f in d.iterdir() if f.is_file())})
                self._json({"snapshots": out}); return
            if path.startswith("/assets/"):
                rel = path[len("/assets/"):]
                target = (BASE / "assets" / rel).resolve()
                if (BASE / "assets").resolve() not in target.parents or not target.is_file():
                    self.send_response(404); self.end_headers(); return
                ctype = "image/png" if target.suffix == ".png" else "image/jpeg" if target.suffix in (".jpg", ".jpeg") else "application/octet-stream"
                self._file(target, ctype); return
            if path.startswith("/snapshots/"):
                rel = path[len("/snapshots/"):]
                target = (SNAPSHOTS / rel).resolve()
                if SNAPSHOTS.resolve() not in target.parents or not target.is_file():
                    self.send_response(404); self.end_headers(); return
                ctype = "application/json; charset=utf-8" if target.suffix == ".json" else "text/plain; charset=utf-8"
                self._file(target, ctype); return
            self._json({"error": "rota nao encontrada", "path": path}, code=404)
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa: BLE001
            try:
                self._json({"error": f"{type(e).__name__}: {e}"}, code=500)
            except Exception:  # noqa: BLE001
                pass


    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        path = unquote(u.path)
        if path not in ("/api/settings", "/api/settings/test", "/api/ticket/text", "/api/ticket/webhook",
                        "/api/ingest", "/api/settings/ingest-token"):
            self._json({"error": "rota nao encontrada", "path": path}, code=404)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 65536:
                self._json({"error": "corpo grande demais"}, code=413)
                return
            raw = self.rfile.read(length) if length else b"{}"
            body = json.loads(raw.decode(errors="replace") or "{}")
        except Exception as e:  # noqa: BLE001
            self._json({"error": f"JSON invalido: {e}"}, code=400)
            return
        try:
            if path == "/api/settings":
                self._json(_save_settings(body))
            elif path == "/api/ticket/text":
                client = {k: body.get(k) for k in ("name", "address", "phone", "protocol", "freq", "when")}
                client["tried"] = body.get("tried") or []
                summary = _ticket_summary()
                if isinstance(body, dict) and body.get("format") == "whatsapp":
                    self._json({"text": _ticket_text_whatsapp(summary, client)})
                else:
                    self._json({"text": _ticket_text(summary, client)})
            elif path == "/api/ticket/webhook":
                eff = router_mod.load_effective_router_cfg(_base_router_cfg())
                url = eff.get("webhook_url") or ""
                if not url:
                    self._json({"error": "webhook nao configurado (aba Configuracao)"}, code=400)
                else:
                    summary = _ticket_summary()
                    payload = {"event": "netlens.ticket", "generated_at": summary["generated_at"],
                               "provider": summary["provider"], "summary": summary,
                               "ticket_text": _ticket_text(summary, {})}
                    if isinstance(body, dict) and body.get("include_zip"):
                        zipdata, _sm = _ticket_zip({})
                        payload["package_zip_base64"] = base64.b64encode(zipdata).decode()
                    res = router_mod.send_ticket_webhook(url, payload)
                    self._json({"ok": bool(res.get("ok")), "status": res.get("status"),
                                "error": res.get("error")})
            elif path == "/api/settings/ingest-token":
                tok = _ingest_token_generate()
                self._json({"ok": True, "token": tok, "has_ingest_token": True})
            elif path == "/api/ingest":
                expected = router_mod.decrypt_secrets().get("ingest_token") or ""
                if not expected:
                    self._json({"error": "ingestao nao configurada neste painel (defina o token na aba Configuracao)"}, code=503)
                elif self.headers.get("X-NetLens-Token") != expected:
                    self._json({"error": "token invalido"}, code=401)
                elif not isinstance(body, dict):
                    self._json({"error": "evento invalido"}, code=400)
                else:
                    rec = {"received_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                           "source_ip": self.client_address[0]}
                    rec.update(body)
                    p = _noc_events_path()
                    p.parent.mkdir(parents=True, exist_ok=True)
                    with open(p, "a", encoding="utf-8") as f:
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    self._json({"ok": True})
            else:
                self._json({"ok": True, "result": _run_settings_test(body)})
        except ValueError as e:
            self._json({"error": str(e)}, code=400)
        except Exception as e:  # noqa: BLE001
            self._json({"error": f"{type(e).__name__}: {e}"}, code=500)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1] if __doc__ else "")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--syslog-port", type=int, default=SYSLOG_PORT,
                    help="porta UDP do coletor syslog do roteador (0 desliga)")
    args = ap.parse_args()
    if args.syslog_port:
        threading.Thread(target=_syslog_loop, args=(args.syslog_port,), daemon=True).start()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"netmonitor-web em http://{args.host}:{args.port}/ "
          f"(syslog do roteador: UDP {args.syslog_port or 'desligado'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
