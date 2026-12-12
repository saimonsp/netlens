#!/usr/bin/env python3
"""
report.py - consolida data/metrics-*.jsonl em reports/report.html + report.md
e emite o VEREDITO (local x provedor) comparando a janela ~15-18h com o resto
do dia. Uso: python3 report.py [--print]   (importado pelo netmonitor tambem)
"""
import argparse
import html
import json
import statistics
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
REPORTS = BASE / "reports"

PERIODS = {
    "madrugada 00-06": (0, 6),
    "manha 08-12": (8, 12),
    "tarde-problema 15-18": (15, 18),
    "noite 22-24": (22, 24),
}


def load_records():
    recs = []
    for p in sorted(DATA.glob("metrics-*.jsonl")):
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    recs.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    recs.sort(key=lambda r: r.get("ts", ""))
    return recs


def vals(recs, getter):
    out = []
    for r in recs:
        try:
            v = getter(r)
        except Exception:  # noqa: BLE001
            v = None
        if isinstance(v, (int, float)):
            out.append(float(v))
    return out


def pct(data, p):
    if not data:
        return None
    s = sorted(data)
    k = min(len(s) - 1, max(0, int(round(p / 100 * (len(s) - 1)))))
    return s[k]


def fmt(v, nd=0, suffix=""):
    if v is None:
        return "—"
    return f"{v:.{nd}f}{suffix}"


def stats(recs):
    gw = vals(recs, lambda r: (r.get("gateway") or {}).get("avg_ms"))
    ext = vals(recs, lambda r: (r.get("ext_1111") or {}).get("avg_ms"))
    ph = vals(recs, lambda r: (r.get("prov_hop") or {}).get("avg_ms"))
    gw_loss = vals(recs, lambda r: (r.get("gateway") or {}).get("loss_pct"))
    ext_loss = vals(recs, lambda r: (r.get("ext_1111") or {}).get("loss_pct"))
    sig = vals(recs, lambda r: (r.get("wifi") or {}).get("signal_dbm"))
    retry = vals(recs, lambda r: (r.get("wifi") or {}).get("retry_ratio_delta"))
    txbr = vals(recs, lambda r: (r.get("wifi") or {}).get("tx_bitrate_mbps"))
    rxbr = vals(recs, lambda r: (r.get("wifi") or {}).get("rx_bitrate_mbps"))
    rxmb = vals(recs, lambda r: (r.get("iface_stats") or {}).get("rx_mbps"))
    txmb = vals(recs, lambda r: (r.get("iface_stats") or {}).get("tx_mbps"))
    dns_gw = vals(recs, lambda r: ((r.get("dns") or {}).get("via_gateway") or {}).get("query_ms"))
    dns_11 = vals(recs, lambda r: ((r.get("dns") or {}).get("via_1111") or {}).get("query_ms"))
    http = vals(recs, lambda r: (r.get("http") or {}).get("total_s"))
    dl = vals(recs, lambda r: (r.get("throughput") or {}).get("dl_mbps"))
    ul = vals(recs, lambda r: (r.get("throughput") or {}).get("ul_mbps"))
    beacon = vals(recs, lambda r: (r.get("wifi") or {}).get("beacon_loss_delta"))
    # latencia alem do gateway = externo - gateway (so quando ambos existem)
    beyond = []
    for r in recs:
        g = (r.get("gateway") or {}).get("avg_ms"); e = (r.get("ext_1111") or {}).get("avg_ms")
        if isinstance(g, (int, float)) and isinstance(e, (int, float)):
            beyond.append(e - g)

    def agg(d):
        return {"n": len(d), "mean": statistics.mean(d) if d else None,
                "p50": pct(d, 50), "p95": pct(d, 95), "min": min(d) if d else None,
                "max": max(d) if d else None}

    return {"n_samples": len(recs), "gateway_ms": agg(gw), "ext_ms": agg(ext),
            "provhop_ms": agg(ph), "beyond_gw_ms": agg(beyond),
            "gw_loss": agg(gw_loss), "ext_loss": agg(ext_loss),
            "signal_dbm": agg(sig), "retry_ratio": agg(retry),
            "tx_bitrate": agg(txbr), "rx_bitrate": agg(rxbr),
            "rx_mbps": agg(rxmb), "tx_mbps": agg(txmb),
            "dns_gw_ms": agg(dns_gw), "dns_1111_ms": agg(dns_11),
            "http_s": agg(http), "dl_mbps": agg(dl), "ul_mbps": agg(ul),
            "beacon_loss": agg(beacon)}


def verdict(period_stats):
    tarde = period_stats.get("tarde-problema 15-18") or {}
    manha = period_stats.get("manha 08-12") or {}
    gw_p95 = (tarde.get("gateway_ms") or {}).get("p95")
    gw_n = (tarde.get("gateway_ms") or {}).get("n", 0)
    ext_p95 = (tarde.get("ext_ms") or {}).get("p95")
    beyond_p95 = (tarde.get("beyond_gw_ms") or {}).get("p95")
    sig_mean = (tarde.get("signal_dbm") or {}).get("mean")
    retry_mean = (tarde.get("retry_ratio") or {}).get("mean")
    txbr_med = (tarde.get("tx_bitrate") or {}).get("p50")
    dl_tarde = (tarde.get("dl_mbps") or {}).get("mean")
    dl_manha = (manha.get("dl_mbps") or {}).get("mean")
    ev = []
    if gw_p95 is not None:
        ev.append(f"ping ao roteador (1º salto) na tarde: p95={fmt(gw_p95)}ms (log normal: <5ms; "
                  f"manha p95={fmt((manha.get('gateway_ms') or {}).get('p95'))}ms, n={gw_n})")
    if sig_mean is not None:
        ev.append(f"sinal WiFi na tarde: media {fmt(sig_mean)} dBm (bom: >-65; manha: "
                  f"{fmt((manha.get('signal_dbm') or {}).get('mean'))} dBm)")
    if retry_mean is not None:
        ev.append(f"retries WiFi (delta) na tarde: media {fmt(retry_mean * 100)}% dos pacotes "
                  f"(normal: <5%; manha: {fmt(((manha.get('retry_ratio') or {}).get('mean') or 0) * 100)}%)")
    if txbr_med is not None:
        ev.append(f"bitrate TX negociado na tarde: mediana {fmt(txbr_med)} Mbps "
                  f"(manha: {fmt((manha.get('tx_bitrate') or {}).get('p50'))} Mbps)")
    if beyond_p95 is not None:
        ev.append(f"latencia ALEM do roteador (externo-gateway) na tarde: p95={fmt(beyond_p95)}ms "
                  f"(externo p95={fmt(ext_p95)}ms)")
    if dl_tarde is not None:
        ev.append(f"download (Cloudflare) tarde: media {fmt(dl_tarde)} Mbps vs manha {fmt(dl_manha)} Mbps")

    local_bad = (gw_p95 is not None and gw_p95 > 25) and (
        (retry_mean is not None and retry_mean > 0.2) or
        (sig_mean is not None and sig_mean < -72) or
        (txbr_med is not None and txbr_med < 30))
    provider_bad = (gw_p95 is not None and gw_p95 <= 10) and (
        (beyond_p95 is not None and beyond_p95 > 80) or (ext_p95 is not None and ext_p95 > 150))
    both_bad = (gw_p95 is not None and gw_p95 > 25) and (beyond_p95 is not None and beyond_p95 > 80)
    dl_crash = (dl_tarde is not None and dl_manha is not None and dl_manha > 0 and dl_tarde < 0.5 * dl_manha)

    if gw_n < 20:
        title = "VEREDITO PRELIMINAR — coleta insuficiente na janela 15-18h"
        body = ("Ainda nao ha amostras suficientes da tarde (n<20). Mantenha o agente rodando "
                "ate pelo menos 2 ciclos completos das 16h e rode `python3 netmonitor.py --report`.")
    elif both_bad:
        title = "VEREDITO: DOIS gargalos (local E provedor)"
        body = ("O 1º salto (PC->roteador) ja esta ruim E a latencia alem do roteador tambem "
                "dispara. Corrija primeiro o lado local (ver README) e re-meça: a evidencia "
                "do provedor so fica limpa com o gateway pingando <10ms.")
    elif local_bad:
        title = "VEREDITO: gargalo LOCAL no 1º salto (PC -> roteador WiFi/LAN)"
        body = ("O ping ao proprio roteador dispara a tarde, com retries/sinal/bitrate "
                "compativeis com radio degradado. Nesse caso o provedor nao e a causa "
                "primaria: reiniciar modem/roteador 'resolve' porque forca reconexao/reassociacao. "
                "Correcoes: cabo Ethernet neste horario (teste decisivo), aproximar AP, "
                "largura 20 MHz/canal menos congestionado no roteador, verificar vizinhos.")
    elif provider_bad:
        title = "VEREDITO: gargalo ALEM do roteador (provedor/CGNAT/backhaul)"
        body = ("O roteador responde rapido (<10ms) mas a latencia/perda nasce nos saltos "
                "seguintes (MTR/traceroute nos snapshots). Envie reports/report.md e a "
                "pasta snapshots/ do horario ao provedor e peca analise de saturacao do "
                "link/CGNAT e niveis opticos, citando os numeros abaixo.")
    elif dl_crash and not local_bad:
        title = "VEREDITO PRELIMINAR: latencia ok, banda cai a tarde"
        body = ("Ping nao explica a lentidao; o download desaba (ver numeros). Suspeitos: "
                "saturacao de upload local (tx signing), rate-limit/polkit do provedor ou "
                "plano degradado em horario de pico local. Compare tx_mbps na tarde.")
    else:
        title = "VEREDITO: sem padrao claro 15-18h ate aqui"
        body = ("Nenhum limiar critico disparou de forma consistente. Continue coletando "
                "(dias diferentes variam) e confira os snapshots de anomalia.")
    return title, body, ev


def _provider_name():
    try:
        settings = json.loads((BASE / "data" / "settings.json").read_text(encoding="utf-8"))
        name = str(settings.get("provider") or "").strip()
    except Exception:  # noqa: BLE001
        name = ""
    return name or "seu provedor"


def build(records):
    by_hour = {}
    for r in records:
        by_hour.setdefault(r.get("hour"), []).append(r)
    hour_stats = {h: stats(by_hour.get(h, [])) for h in range(24)}
    period_stats = {}
    for name, (a, b) in PERIODS.items():
        rs = [r for r in records if isinstance(r.get("hour"), int) and a <= r["hour"] < b]
        period_stats[name] = stats(rs)
    title, body, ev = verdict(period_stats)
    period = records[0].get("ts", "?")[:10] if records else "sem-dados"
    last = records[-1].get("ts", "?")[:10] if records else "?"
    counts = {}
    for r in records:
        k = r.get("connection_type") or (
            "ethernet" if str(r.get("iface") or "").startswith(("enp", "eth", "eno", "enx"))
            else "wifi" if str(r.get("iface") or "").startswith(("wl", "wlan")) else "other")
        counts[k] = counts.get(k, 0) + 1
    conn_mix = ", ".join(f"{k} n={v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])) or "—"
    return {"records": records, "hour_stats": hour_stats, "period_stats": period_stats,
            "title": title, "body": body, "evidence": ev, "first_day": period, "last_day": last,
            "provider": _provider_name(), "connection_mix": conn_mix}


def _bar_row(label, value, maxv, unit=""):
    width = 0 if (value is None or maxv in (None, 0)) else min(100.0, value / maxv * 100)
    color = "#ff6b57" if (value is not None and maxv and value / maxv > 0.8) else "#4da3ff"
    return (f'<tr><td>{html.escape(label)}</td><td style="width:45%">'
            f'<div style="background:{color};color:#fff;font-size:11px;'
            f'width:{width:.1f}%;min-width:26px;padding:1px 4px;border-radius:3px">'
            f'{fmt(value, 0)}{unit}</div></td></tr>')


def write_reports(bundle):
    REPORTS.mkdir(parents=True, exist_ok=True)
    ps = bundle["period_stats"]; hs = bundle["hour_stats"]
    provider = bundle.get("provider") or "seu provedor"
    # ---- HTML
    rows = ""
    max_ext = max([(hs[h]["ext_ms"]["p95"] or 0) for h in hs] + [1])
    max_gw = max([(hs[h]["gateway_ms"]["p95"] or 0) for h in hs] + [1])
    for h in range(24):
        s = hs[h]
        if s["n_samples"] == 0:
            continue
        rows += (f"<tr><td><b>{h:02d}h</b> (n={s['n_samples']})</td>"
                 f"<td>{fmt(s['gateway_ms']['p95'])} / {fmt(s['ext_ms']['p95'])}</td>"
                 f"<td>{fmt(s['provhop_ms']['p95'])}</td>"
                 f"<td>{fmt(s['signal_dbm']['mean'])}</td>"
                 f"<td>{fmt((s['retry_ratio']['mean'] or 0) * 100 if s['retry_ratio']['mean'] is not None else None)}%</td>"
                 f"<td>{fmt(s['tx_bitrate']['p50'])}</td>"
                 f"<td>{fmt(s['dl_mbps']['mean'], 1)}</td>"
                 f"<td>{fmt(s['tx_mbps']['mean'], 1)}</td></tr>\n")
    gw_bars = "".join(_bar_row(f"{h:02d}h gateway p95", hs[h]["gateway_ms"]["p95"], max_gw, "ms")
                      for h in range(24) if hs[h]["n_samples"]) or "<tr><td>sem dados</td></tr>"
    ext_bars = "".join(_bar_row(f"{h:02d}h externo p95", hs[h]["ext_ms"]["p95"], max_ext, "ms")
                       for h in range(24) if hs[h]["n_samples"]) or "<tr><td>sem dados</td></tr>"
    ev_html = "".join(f"<li>{html.escape(e)}</li>" for e in bundle["evidence"]) or "<li>sem evidencias ainda</li>"
    per_rows = ""
    for name, s in ps.items():
        per_rows += (f"<tr><td><b>{html.escape(name)}</b> (n={s['n_samples']})</td>"
                     f"<td>{fmt(s['gateway_ms']['p95'])}</td><td>{fmt(s['ext_ms']['p95'])}</td>"
                     f"<td>{fmt(s['beyond_gw_ms']['p95'])}</td><td>{fmt(s['signal_dbm']['mean'])}</td>"
                     f"<td>{fmt((s['retry_ratio']['mean'] or 0) * 100 if s['retry_ratio']['mean'] is not None else None)}%</td>"
                     f"<td>{fmt(s['tx_bitrate']['p50'])}</td><td>{fmt(s['dl_mbps']['mean'], 1)}</td>"
                     f"<td>{fmt(s['ul_mbps']['mean'], 1)}</td><td>{fmt(s['dns_gw_ms']['mean'])}</td></tr>\n")
    doc = f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<title>NetLens — raio-X da sua internet | lentidão ~16h ({provider})</title>
<style>:root{{color-scheme:dark}}body{{font-family:sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;background:#081020;color:#e8eff9}}
table{{border-collapse:collapse;margin:12px 0}}td,th{{border:1px solid #263b63;padding:4px 8px;font-size:13px;color:#dce8f7}}
th{{background:#16294a;color:#bcd7ff}} .veredito{{background:rgba(255,107,87,.12);border-left:6px solid #ff6b57;padding:12px 16px;border-radius:8px}}
code{{background:#0c1628;color:#a9d3ff;padding:1px 4px}} a{{color:#6cb2ff}}</style></head><body>
<h1>NetLens — Investigação de lentidão (~16h) — base {bundle['first_day']} a {bundle['last_day']}</h1>
<p>Conexões no período: {html.escape(bundle.get('connection_mix') or '—')}</p>
<div class="veredito"><h2>{html.escape(bundle['title'])}</h2><p>{html.escape(bundle['body'])}</p>
<ul>{ev_html}</ul></div>
<h2>Períodos (p95 de ping em ms)</h2>
<table><tr><th>período</th><th>gateway p95</th><th>externo p95</th><th>além-gateway p95</th>
<th>sinal méd</th><th>retries</th><th>bitrate TX méd</th><th>DL méd</th><th>UL méd</th><th>DNS gw méd</th></tr>
{per_rows}</table>
<h2>Por hora do dia</h2>
<table><tr><th>hora</th><th>gateway/ext p95</th><th>1º salto provedor p95</th><th>sinal méd dBm</th>
<th>retries méd</th><th>bitrate TX</th><th>DL méd Mbps</th><th>TX local méd Mbps</th></tr>
{rows}</table>
<h2>Gráfico — p95 do gateway (PC→roteador)</h2><table>{gw_bars}</table>
<h2>Gráfico — p95 externo (1.1.1.1)</h2><table>{ext_bars}</table>
<p>Como ler: gateway ruim = problema local (WiFi/roteador/LAN) <b>antes</b> do provedor.
Gateway bom + externo ruim = problema além do roteador (provedor). Detalhes em
<code>snapshots/</code> (MTR/traceroute/journal do horário). Gerado por <code>report.py</code>.</p>
</body></html>"""
    (REPORTS / "report.html").write_text(doc, encoding="utf-8")
    # ---- MD (copiar para o provedor)
    def cell(v, nd=0):
        return "—" if v is None else f"{v:.{nd}f}"
    tarde = ps.get("tarde-problema 15-18", {})
    md = f"""# Investigação de lentidão diária ~16h — evidências (provedor {provider})

Período dos dados: {bundle['first_day']} a {bundle['last_day']} (fuso America/Sao_Paulo).
Conexões no período: {bundle.get('connection_mix') or '—'}.
Coleta automática a cada 5-15s com ping segmentado PC→roteador→provedor→internet,
MTR/traceroute, estatísticas WiFi (sinal/bitrate/retries), throughput e DNS.

## {bundle['title']}

{bundle['body']}

### Números (tarde 15-18h vs manhã 08-12h)
"""
    for e in bundle["evidence"]:
        md += f"- {e}\n"
    md += """
| período | gateway p95 | externo p95 | além-gateway p95 | sinal méd | retries | bitrate TX | DL méd | UL méd |
|---|---|---|---|---|---|---|---|---|
"""
    for name, s in ps.items():
        md += (f"| {name} (n={s['n_samples']}) | {cell(s['gateway_ms']['p95'])}ms | "
               f"{cell(s['ext_ms']['p95'])}ms | {cell(s['beyond_gw_ms']['p95'])}ms | "
               f"{cell(s['signal_dbm']['mean'])} dBm | "
               f"{cell((s['retry_ratio']['mean'] or 0) * 100 if s['retry_ratio']['mean'] is not None else None)}% | "
               f"{cell(s['tx_bitrate']['p50'])} Mbps | {cell(s['dl_mbps']['mean'], 1)} | {cell(s['ul_mbps']['mean'], 1)} |\n")
    md += f"""
## Texto sugerido para enviar ao suporte {provider}

> Olá, estou com lentidão recorrente todos os dias por volta das 16h (horário de Brasília),
> e montei uma coleta automática para separar o trecho local do trecho do provedor.
> Na janela 15-18h, o ping ao meu roteador (1º salto) ficou em p95={cell(tarde.get('gateway_ms', {}).get('p95'))}ms
> e o ping externo (1.1.1.1) em p95={cell(tarde.get('ext_ms', {}).get('p95'))}ms
> (além do roteador: p95={cell(tarde.get('beyond_gw_ms', {}).get('p95'))}ms),
> com download médio de {cell(tarde.get('dl_mbps', {}).get('mean'), 1)} Mbps.
> Tenho MTR/traceroute e logs do horário anexos (pasta snapshots/).
> Podem verificar saturação/congestão no meu link ou no CGNAT nesse horário,
> e os níveis ópticos (sinal de fibra) do meu ONT? Obrigado.

(Se o veredito acima for LOCAL, ajuste o texto: primeiro corrija o WiFi/cabo —
a evidência contra o provedor só é limpa com o gateway pingando <10ms na tarde.)
"""
    (REPORTS / "report.md").write_text(md, encoding="utf-8")
    return REPORTS / "report.html"


def generate():
    recs = load_records()
    bundle = build(recs)
    out = write_reports(bundle)
    bundle["_reports_dir"] = str(REPORTS)
    global _LAST
    _LAST = bundle
    return str(out)


_LAST = None


def verdict_text():
    if _LAST is None:
        generate()
    b = _LAST
    return (f"{b['title']}\n{b['body']}\n" +
            "".join(f"- {e}\n" for e in b["evidence"]) +
            f"Relatorios: {REPORTS}/report.html e report.md "
            f"({b['first_day']} a {b['last_day']}, {len(b['records'])} amostras)")


def main():
    argparse.ArgumentParser().parse_args()
    print(generate())
    print(verdict_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
