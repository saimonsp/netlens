#!/usr/bin/env python3
"""
netmonitor - agente de investigacao de lentidao de internet (CRAVNET, ~16h).

Isola cada trecho do caminho a cada ciclo:
  PC --(WiFi/ethernet)--> gateway local (192.168.3.1)
       --(rede CRAVNET/CGNAT)--> 1o salto do provedor
       --(internet)--> 1.1.1.1 / 8.8.8.8

Se o ping pro gateway esta ruim, o problema e LOCAL (radio/roteador/LAN),
nao do provedor. Se o gateway esta bom e o externo esta ruim, o problema
esta alem do roteador (provedor/backhaul/CGNAT). Ver README.md.

Uso:
  ./netmonitor.py            daemon (o normal; via systemd)
  ./netmonitor.py --once     executa um ciclo completo (com MTR/testes) e sai
  ./netmonitor.py --snapshot forca um snapshot de anomalia agora e sai
Somente stdlib. Nunca trava: toda sonda tem timeout e erro vira campo no log.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
SNAPSHOTS = BASE / "snapshots"
LOGS = BASE / "logs"
ENV = {**os.environ, "LC_ALL": "C"}
STOP = threading.Event()


def load_config():
    defaults = {
        "window_start": "15:30", "window_end": "18:30",
        "fast_interval_s": 15, "fast_interval_window_s": 5,
        "slow_interval_s": 60, "mtr_interval_s": 300, "mtr_interval_window_s": 120,
        "mtr_cycles": 10, "traceroute_interval_s": 600, "scan_interval_s": 1800,
        "throughput_interval_s": 1800, "throughput_interval_window_s": 900,
        "download_mb": 10, "upload_mb": 5, "public_ip_interval_s": 1800,
        "snapshot_cooldown_s": 300, "report_interval_s": 3600,
        "router_interval_s": 300,
        "router": {"brand": "auto", "http_enabled": True, "http_timeout_s": 3, "upnp_enabled": True,
                   "upnp_timeout_s": 3, "snmp_enabled": False,
                   "snmp_community": "", "snmp_timeout_s": 1.5,
                   "web_enabled": True,
                   "web_password_file": "~/.config/netmonitor/router-password"},
        "anomaly": {"gateway_avg_ms": 25, "gateway_loss_pct": 0,
                    "external_avg_ms": 250, "retry_ratio_delta": 0.3,
                    "signal_dbm_weak": -75},
        "targets": {"primary_external": "1.1.1.1", "secondary_external": "8.8.8.8",
                    "dns_names": ["google.com", "cloudflare.com"],
                    "http_url": "https://www.google.com/generate_204"},
    }
    p = BASE / "config.json"
    if p.exists():
        try:
            user = json.loads(p.read_text(encoding="utf-8"))
            user.pop("_comment", None)
            for k, v in defaults.items():
                if isinstance(v, dict):
                    defaults[k] = {**v, **user.get(k, {})}
                elif k in user:
                    defaults[k] = user[k]
        except Exception as e:
            print(f"[config] erro ao ler config.json, usando padrao: {e}", flush=True)
    return defaults


def log(msg):
    ts = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} {msg}"
    print(line, flush=True)
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        with open(LOGS / "agent.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def run(cmd, timeout=20):
    """Retorna (rc, stdout, stderr); rc=-1 em timeout/erro."""
    try:
        env = dict(ENV)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=env, errors="replace")
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return -1, out, "TIMEOUT"
    except Exception as e:  # noqa: BLE001
        return -1, "", f"{type(e).__name__}: {e}"


# ---------------------------------------------------------------- probes
def ping(target, count=5, interval=0.2, timeout_each=1):
    if not target or not shutil.which("ping"):
        return {"target": target, "error": "ping indisponivel/alvo vazio"}
    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout_each * 1000)), target]
        rc, out, err = run(cmd, timeout=count * (timeout_each + 1) + 5)
    else:
        cmd = ["ping", "-n", "-c", str(count), "-i", str(interval), "-W", str(timeout_each), target]
        rc, out, err = run(cmd, timeout=count * (interval + timeout_each) + 5)
    times = [float(x) for x in re.findall(r"time[=<]\s*([\d.]+)\s*ms", out)]
    res = {"target": target, "sent": count, "times_ms": [round(t, 2) for t in times]}
    m = re.search(r"(\d+) packets transmitted, (\d+) received, (?:\+?\d+ errors?, )?([\d.]+)% packet loss", out)
    if not m:  # Windows: "Packets: Sent = 5, Received = 5, Lost = 0"
        mw = re.search(r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+).*?Lost\s*=\s*\d+\s*\(([\d.]+)% loss\)", out, re.S)
        if mw:
            m = mw
    if m:
        res["recv"] = int(m.group(2)); res["loss_pct"] = float(m.group(3))
    else:
        res["recv"] = len(times); res["loss_pct"] = round(100.0 * (count - len(times)) / count, 1)
    m = re.search(r"min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", out)
    if m:
        res["min_ms"], res["avg_ms"], res["max_ms"], res["mdev_ms"] = [float(x) for x in m.groups()]
    elif times:
        res["min_ms"] = min(times); res["max_ms"] = max(times); res["avg_ms"] = round(sum(times) / len(times), 2)
    if rc != 0 and not times:
        res["error"] = (err or out or f"rc={rc}").strip().splitlines()[-1][:200] if (err or out) else f"rc={rc}"
    return res


def default_route():
    gw = iface = None
    if shutil.which("ip"):  # Linux
        rc, out, _ = run(["ip", "route", "show", "default"], timeout=5)
        if rc == 0 and out.strip():
            m = re.search(r"default via ([\d.]+) dev (\S+)", out)
            if m:
                gw, iface = m.group(1), m.group(2)
    if not gw and shutil.which("netstat"):  # macOS/BSD: "default  GW  UGSc  en0"
        _rc, out, _ = run(["netstat", "-rn"], timeout=5)
        m = re.search(r"^default\s+([\d.]+)\s+\S+\s+(\S+)", out, re.M)
        if m:
            gw, iface = m.group(1), m.group(2)
    if not gw and sys.platform.startswith("win"):  # Windows: route print -4
        _rc, out, _ = run(["route", "print", "-4"], timeout=8)
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+([\d.]+)\s+([\d.]+)", out, re.M)
        if m:
            gw, iface = m.group(1), m.group(2)
    return gw, iface


def _num(pat, text):
    m = re.search(pat, text)
    return float(m.group(1)) if m else None


def _int(pat, text):
    m = re.search(pat, text)
    return int(float(m.group(1))) if m else None


def wifi_stats(iface):
    """iw link + station dump (Linux). Fallbacks best-effort Win/macOS."""
    w = {"iface": iface, "delta_base": False}
    if sys.platform.startswith("win") and shutil.which("netsh"):
        _rc, out, _ = run(["netsh", "wlan", "show", "interfaces"], timeout=12)
        if "SSID" not in out:
            w["error"] = "netsh sem interface Wi-Fi ativa"
            return w
        w["ssid"] = (_int(r"^\s*SSID\s*:\s*(.+)$", out) and re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M).group(1).strip()) or None
        w["bssid"] = (re.search(r"^\s*BSSID\s*:\s*([0-9a-fA-F:]+)", out, re.M) or [None, None])[1]
        pct = _num(r"Signal\s*:\s*(\d+)%", out)
        w["signal_dbm"] = int(round(pct / 2 - 100)) if pct is not None else None  # aproximacao usual %->dBm
        w["channel"] = _int(r"Channel\s*:\s*(\d+)", out)
        w["rx_bitrate_mbps"] = _num(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)", out)
        w["tx_bitrate_mbps"] = _num(r"Transmit rate \(Mbps\)\s*:\s*([\d.]+)", out)
        w["raw_link"] = out.strip()
        return w
    if sys.platform == "darwin" and shutil.which("system_profiler"):
        _rc, out, _ = run(["system_profiler", "SPAirPortDataType"], timeout=25)
        m = re.search(r"Current Network Information:\s*\n\s*([^:\n]+):", out)
        w["ssid"] = m.group(1).strip() if m else None
        w["signal_dbm"] = _int(r"Signal / Noise:\s*(-?\d+)\s*dBm", out)
        w["tx_bitrate_mbps"] = _num(r"Transmit Rate:\s*([\d.]+)", out)
        w["raw_link"] = out[:2000]
        if not w["ssid"]:
            w["error"] = "system_profiler sem rede atual (permissao/localizacao no macOS pode ser necessaria)"
        return w
    if not iface or not shutil.which("iw"):
        w["error"] = "iw indisponivel ou sem iface padrao"
        return w
    rc, link, _ = run(["iw", "dev", iface, "link"], timeout=10)
    rc2, st, _ = run(["iw", "dev", iface, "station", "dump"], timeout=10)
    if rc != 0 and "Not connected" in link:
        w["error"] = "nao conectado (iw link: Not connected)"
        return w
    m_ssid = re.search(r"SSID: (.+)", link)
    w["ssid"] = m_ssid.group(1).strip() if m_ssid else None
    m = re.search(r"Connected to ([\da-f:]+)", link)
    w["bssid"] = m.group(1) if m else None
    w["freq_mhz"] = _int(r"freq:\s*([\d.]+)", link)
    if w["freq_mhz"] and 2400 < w["freq_mhz"] < 2500:
        w["channel"] = (w["freq_mhz"] - 2407) // 5
    w["signal_dbm"] = _int(r"signal:\s*(-?\d+)", st) or _int(r"signal:\s*(-?\d+)", link)
    w["signal_avg_dbm"] = _int(r"signal avg:\s*(-?\d+)", st)
    w["beacon_signal_avg_dbm"] = _int(r"beacon signal avg:\s*(-?\d+)", st)
    w["tx_bitrate_mbps"] = _num(r"tx bitrate:\s*([\d.]+)", st)
    w["rx_bitrate_mbps"] = _num(r"rx bitrate:\s*([\d.]+)", st)
    w["expected_mbps"] = _num(r"expected throughput:\s*([\d.]+)", st)
    for key, pat in [("tx_retries_cum", r"tx retries:\s*(\d+)"), ("tx_failed_cum", r"tx failed:\s*(\d+)"),
                     ("beacon_loss_cum", r"beacon loss:\s*(\d+)"), ("beacon_rx_cum", r"beacon rx:\s*(\d+)"),
                     ("rx_drop_misc_cum", r"rx drop misc:\s*(\d+)"),
                     ("connected_time_s", r"connected time:\s*(\d+)"),
                     ("station_rx_packets", r"rx packets:\s*(\d+)"),
                     ("station_tx_packets", r"tx packets:\s*(\d+)"),
                     ("station_rx_bytes", r"rx bytes:\s*(\d+)"),
                     ("station_tx_bytes", r"tx bytes:\s*(\d+)")]:
        w[key] = _int(pat, st)
    w["raw_link"] = link.strip()
    w["raw_station"] = st.strip()
    return w


def iface_counters(iface):
    out = {"iface": iface}
    stats = Path(f"/sys/class/net/{iface}/statistics")
    for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors",
              "tx_errors", "rx_dropped", "tx_dropped"):
        try:
            out[k] = int((stats / k).read_text().strip())
        except Exception:  # noqa: BLE001
            out[k] = None
    return out


def system_stats():
    s = {}
    try:
        la = Path("/proc/loadavg").read_text().split()
        s["load1"], s["load5"], s["load15"] = [float(x) for x in la[:3]]
    except Exception:  # noqa: BLE001
        pass
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            if v.strip():
                mem[k] = int(v.split()[0])
        s["mem_avail_mb"] = round(mem.get("MemAvailable", 0) / 1024)
        s["swap_used_mb"] = round((mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)) / 1024)
        s["mem_total_mb"] = round(mem.get("MemTotal", 0) / 1024)
    except Exception:  # noqa: BLE001
        pass
    try:
        s["uptime_s"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception:  # noqa: BLE001
        pass
    return s


def dig_ms(server, name):
    if not shutil.which("dig"):
        return {"error": "dig indisponivel"}
    cmd = ["dig", f"@{server}", name, "+tries=1", "+time=3", "+stats"]
    rc, out, _ = run(cmd, timeout=8)
    r = {"server": server, "name": name}
    m = re.search(r"status:\s*(\w+)", out)
    r["status"] = m.group(1) if m else None
    m = re.search(r"Query time:\s*(\d+)\s*msec", out)
    r["query_ms"] = int(m.group(1)) if m else None
    if r["query_ms"] is None:
        r["error"] = f"rc={rc} sem resposta em 3s"
    return r


def http_timing(url):
    if not shutil.which("curl"):
        return {"error": "curl indisponivel"}
    fmt = "%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}|%{speed_download}|%{http_code}"
    rc, out, err = run(["curl", "-s", "-o", "/dev/null", "-w", fmt, "--max-time", "20", url], timeout=30)
    p = out.strip().split("|")
    if rc != 0 or len(p) != 7:
        return {"error": f"rc={rc} {(err or out).strip()[:160]}", "url": url}
    keys = ["dns_s", "connect_s", "tls_s", "ttfb_s", "total_s", "speed_Bps"]
    r = {k: round(float(v), 4) for k, v in zip(keys, p[:6])}
    r["http_code"] = p[6]; r["url"] = url
    return r


def mtr_run(target, cycles=10):
    """CSV do mtr; cai para --tcp se ICMP nao for permitido."""
    if not shutil.which("mtr"):
        return {"target": target, "error": "mtr indisponivel", "hops": []}
    timeout = cycles + 20
    for extra in ([], ["--tcp", "--port", "443"]):
        cmd = ["mtr", "--csv", "-n", "--report-cycles", str(cycles), *extra, target]
        rc, out, err = run(cmd, timeout=timeout)
        hops = []
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("Mtr_Version"):
                continue
            # mtr antigo (0.96): CSV com virgula e prefixo MTR.x,data,OK,host,hop,ip,...
            # mtr novo: separado por ';' com hop como primeiro campo.
            if line.startswith("MTR") and "," in line:
                parts = line.split(",")
                if len(parts) < 14:
                    continue
                fields = {"hop": parts[4], "host": parts[5], "loss": parts[6], "snt": parts[7],
                          "last": parts[9], "avg": parts[10], "best": parts[11],
                          "wrst": parts[12], "stdev": parts[13]}
            else:
                parts = line.split(";")
                if len(parts) < 9 or not parts[0].isdigit():
                    continue
                fields = {"hop": parts[0], "host": parts[1], "loss": parts[2], "snt": parts[3],
                          "last": parts[4], "avg": parts[5], "best": parts[6],
                          "wrst": parts[7], "stdev": parts[8]}
            try:
                hops.append({
                    "hop": int(fields["hop"]), "host": fields["host"].strip(),
                    "loss_pct": float(fields["loss"]), "snt": int(float(fields["snt"])),
                    "last_ms": round(float(fields["last"]), 1), "avg_ms": round(float(fields["avg"]), 1),
                    "best_ms": round(float(fields["best"]), 1), "wrst_ms": round(float(fields["wrst"]), 1),
                    "stdev_ms": round(float(fields["stdev"]), 1),
                })
            except ValueError:
                continue
        if hops:
            return {"target": target, "mode": "tcp" if extra else "icmp",
                    "cycles": cycles, "hops": hops, "raw": out}
        last_err = (err or out or "")[:200]
    return {"target": target, "error": f"mtr sem hops: {last_err}", "hops": []}


def traceroute_run(target):
    if sys.platform.startswith("win") and shutil.which("tracert"):
        rc, out, _ = run(["tracert", "-d", "-h", "15", "-w", "2000", target], timeout=90)
        lines = [l.rstrip() for l in out.splitlines()]
        hops = []
        for line in lines:
            m = re.match(r"\s*(\d+)\s+", line)
            ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
            if m and ip:
                hops.append({"hop": int(m.group(1)), "ip": ip.group(1), "rest": line.strip()})
        return {"target": target, "rc": rc, "lines": lines, "hops": hops}
    if not shutil.which("traceroute"):
        return {"target": target, "error": "traceroute indisponivel", "lines": []}
    rc, out, _ = run(["traceroute", "-n", "-w", "2", "-q", "1", "-m", "15", target], timeout=90)
    lines = [l.rstrip() for l in out.splitlines()]
    hops = []
    for line in lines:
        m = re.match(r"\s*(\d+)\s+(\S+)(.*)", line)
        if m and m.group(2) != "*":
            hops.append({"hop": int(m.group(1)), "ip": m.group(2), "rest": m.group(3).strip()})
    return {"target": target, "rc": rc, "lines": lines, "hops": hops}


def wifi_scan(iface):
    """Grade de APs vizinhos via nmcli (cache, sem derrubar a conexao)."""
    r = {"iface": iface}
    if not shutil.which("nmcli"):
        r["error"] = "nmcli indisponivel"; return r
    # Sem BSSID: os ':' dele (escapados como '\:') quebrariam o split do -t.
    rc, out, err = run(["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,FREQ", "dev", "wifi", "list"], timeout=30)
    if rc != 0:
        r["error"] = (err or out).strip()[:200]; return r
    aps = []
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            aps.append({"ssid": ":".join(parts[:-3]).replace("\\:", ":") or "(oculta)",
                        "signal_pct": int(parts[-3]), "channel": int(parts[-2]),
                        "freq_mhz": int(parts[-1].split()[0]) if parts[-1].split() else None})
        except (ValueError, IndexError):
            continue
    aps.sort(key=lambda a: -a["signal_pct"])
    r["total_aps"] = len(aps)
    r["top"] = aps[:20]
    r["raw"] = out
    return r


def ss_top():
    rc, out, _ = run(["ss", "-tnp"], timeout=10)
    if rc != 0:
        return []
    c = Counter()
    for name in re.findall(r'users:\(\("([^"]+)"', out):
        c[name] += 1
    return [[k, v] for k, v in c.most_common(5)]


def throughput(cfg, do_dl=True, do_ul=True):
    r = {}
    if not shutil.which("curl"):
        return {"error": "curl indisponivel"}
    dl_mb, ul_mb = int(cfg.get("download_mb", 10)), int(cfg.get("upload_mb", 5))
    if do_dl:
        url = f"https://speed.cloudflare.com/__down?bytes={dl_mb * 1_000_000}"
        rc, out, err = run(["curl", "-s", "-o", "/dev/null", "-w",
                            "%{time_total}|%{speed_download}|%{http_code}",
                            "--max-time", "45", url], timeout=60)
        p = out.strip().split("|")
        if len(p) == 3:  # parseia mesmo parcial (rc!=0): velocidade parcial tambem e evidencia
            r["dl_mb"] = dl_mb; r["dl_total_s"] = round(float(p[0]), 2)
            r["dl_mbps"] = round(float(p[1]) * 8 / 1e6, 2); r["dl_http"] = p[2]
            if rc != 0:
                r["dl_error"] = f"rc={rc} (parcial/timeout) {(err or '').strip()[:120]}"
        else:
            r["dl_error"] = f"rc={rc} {(err or out).strip()[:160]}"
    if do_ul:
        tmp = Path(tempfile.gettempdir()) / "netmonitor_up.bin"
        try:
            if not tmp.exists() or tmp.stat().st_size != ul_mb * 1_000_000:
                tmp.write_bytes(os.urandom(ul_mb * 1_000_000))
            rc, out, err = run(["curl", "-s", "-o", "/dev/null", "-w",
                                "%{time_total}|%{speed_upload}|%{http_code}",
                                "--max-time", "60", "--data-binary", f"@{tmp}",
                                "https://speed.cloudflare.com/__up"], timeout=75)
            p = out.strip().split("|")
            if len(p) == 3:
                r["ul_mb"] = ul_mb; r["ul_total_s"] = round(float(p[0]), 2)
                r["ul_mbps"] = round(float(p[1]) * 8 / 1e6, 2); r["ul_http"] = p[2]
                if rc != 0:
                    r["ul_error"] = f"rc={rc} (parcial/timeout) {(err or '').strip()[:120]}"
            else:
                r["ul_error"] = f"rc={rc} {(err or out).strip()[:160]}"
        except Exception as e:  # noqa: BLE001
            r["ul_error"] = str(e)
    return r


def public_ip():
    # Nota: provedor com CGNAT -> IP publico compartilhado; serve so de contexto.
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        rc, out, _ = run(["curl", "-s", "--max-time", "8", url], timeout=15)
        if rc == 0 and re.match(r"^[\d.]+$", out.strip()):
            return out.strip()
    return None


# ---------------------------------------------------------------- snapshot
def _notify_snapshot_webhook(cfg, record, sdir):
    """Avisa o provedor (webhook opt-in do assistente) a cada snapshot concluido."""
    try:
        import router as router_mod  # noqa: PLC0415
        eff = router_mod.load_effective_router_cfg(cfg.get("router") or {})
        settings = router_mod._read_json_file(BASE / "data" / "settings.json")
        payload = {
            "event": "netlens.anomaly_snapshot",
            "generated_at": record.get("ts"),
            "provider": settings.get("provider") or "",
            "flags": record.get("flags") or [],
            "snapshot": sdir.name,
            "gateway": {k: (record.get("gateway") or {}).get(k) for k in ("avg_ms", "max_ms", "loss_pct")},
            "external": {k: (record.get("ext_1111") or {}).get(k) for k in ("avg_ms", "loss_pct")},
            "wifi": {k: (record.get("wifi") or {}).get(k) for k in ("ssid", "signal_dbm", "retry_ratio_delta")},
            "router": {k: (record.get("router") or {}).get(k) for k in ("gateway_ip", "mac", "vendor")},
            "residence_id": settings.get("residence_id") or os.uname().nodename,
        }
        if eff.get("webhook_enabled") and eff.get("webhook_url"):
            res = router_mod.send_ticket_webhook(eff["webhook_url"], payload, timeout=8.0)
            log(f"webhook do snapshot: ok={res.get('ok')} status={res.get('status')} erro={res.get('error')}")
        if eff.get("central_url") and eff.get("ingest_token"):
            res2 = router_mod.send_ticket_webhook(
                eff["central_url"].rstrip("/") + "/api/ingest", payload, timeout=8.0,
                headers={"X-NetLens-Token": eff["ingest_token"]})
            log(f"ingestao central: ok={res2.get('ok')} status={res2.get('status')} erro={res2.get('error')}")
    except Exception as e:  # noqa: BLE001
        log(f"webhook do snapshot falhou (segue coletando): {e}")


def take_snapshot(base, cfg, record, reason, full_tests=True):
    ts = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", reason)[:60]
    sdir = SNAPSHOTS / f"{ts}_{safe}"
    sdir.mkdir(parents=True, exist_ok=True)
    gw = record.get("gateway_ip"); ext = cfg["targets"]["primary_external"]
    ext2 = cfg["targets"]["secondary_external"]

    def save(name, text):
        try:
            (sdir / name).write_text(text or "(sem saida)", encoding="utf-8")
        except OSError:
            pass

    rec = dict(record)
    rec.pop("wifi", None)  # raw grande fica no json abaixo de forma limpa
    (sdir / "record.json").write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    save("record_lite.json", json.dumps(rec, indent=2, ensure_ascii=False))
    save("icmp_gateway.txt", json.dumps(ping(gw, 20, 0.2), indent=2))
    save("icmp_external.txt", json.dumps(ping(ext, 20, 0.2), indent=2))
    for tgt, tag in [(gw, "gateway"), (ext, "1.1.1.1"), (ext2, "8.8.8.8")]:
        m = mtr_run(tgt, cycles=int(cfg.get("mtr_cycles", 10)))
        save(f"mtr_{tag}.txt", m.get("raw") or json.dumps(m, indent=2))
        (sdir / f"mtr_{tag}.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    for tgt, tag in [(ext, "1.1.1.1"), (ext2, "8.8.8.8")]:
        t = traceroute_run(tgt)
        save(f"traceroute_{tag}.txt", "\n".join(t.get("lines", [])) or json.dumps(t, indent=2))
    iface = record.get("iface")
    if iface:
        for name, cmd in [("iw_link.txt", ["iw", "dev", iface, "link"]),
                          ("iw_station.txt", ["iw", "dev", iface, "station", "dump"]),
                          ("iw_scan.txt", ["iw", "dev", iface, "scan"]),
                          ("nmcli_wifi.txt", ["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,FREQ,BSSID", "dev", "wifi", "list"]),
                          ("ethtool_stats.txt", ["ethtool", "-S", iface])]:
            _, o, e = run(cmd, timeout=40); save(name, o or e)
    for name, cmd in [("ip_link.txt", ["ip", "-s", "link"]), ("ip_route.txt", ["ip", "route"]),
                      ("ss.txt", ["ss", "-tnp"]), ("ss_udp.txt", ["ss", "-uanp"]),
                      ("top_processos.txt", ["ps", "aux", "--sort=-%cpu"])]:
        _, o, e = run(cmd, timeout=15); save(name, (o or e)[:20000])
    since = (datetime.now().astimezone() - timedelta(minutes=60)).strftime("%Y-%m-%d %H:%M:%S")
    _, o, _ = run(["journalctl", "-u", "NetworkManager", "--since", since, "--no-pager"], timeout=20)
    save("journal_networkmanager_60min.txt", o[-40000:])
    _, o, _ = run(["journalctl", "-k", "--since", since, "--no-pager"], timeout=20)
    wifi_lines = [l for l in o.splitlines()
                  if re.search(r"wlp|ath9k|ath:|ieee80211|firmware|deauth|auth", l, re.I)]
    save("journal_kernel_wifi_60min.txt", "\n".join(wifi_lines[-500:]) or "(nenhuma linha wifi no kernel)")
    dig_txt = ""
    for srv in [x for x in [gw, "1.1.1.1", "8.8.8.8"] if x]:
        for nm in cfg["targets"].get("dns_names", ["google.com"]):
            dig_txt += json.dumps(dig_ms(srv, nm)) + "\n"
    save("dig.txt", dig_txt)
    save("http.txt", json.dumps(http_timing(cfg["targets"]["http_url"]), indent=2))
    try:
        import router as router_mod  # noqa: PLC0415
        rp = router_mod.probe_router(gw, record.get("iface"),
                                     router_mod.load_effective_router_cfg(cfg.get("router") or {}))
        xml = (rp.get("upnp") or {}).pop("describe_xml", None)
        syslog_full = rp.pop("_syslog_txt_full", None)
        save("router.json", json.dumps(rp, indent=2, ensure_ascii=False))
        if xml:
            save("router_upnp_describe.xml", xml)
        if syslog_full:
            save("router_web_syslog.txt", syslog_full)
    except Exception as e:  # noqa: BLE001
        save("router.json", f"erro na sonda do roteador: {e}")
    thr = throughput(cfg) if full_tests else {"skipped": True}
    (sdir / "throughput.json").write_text(json.dumps(thr, indent=2), encoding="utf-8")
    save("README_SNAPSHOT.txt",
         "Snapshot de anomalia gerado pelo netmonitor.\n"
         f"Motivo: {reason}\n"
         "Leia nesta ordem: record.json (resumo numerico), mtr_gateway.txt vs\n"
         "mtr_1.1.1.1.txt (onde a latencia/perda nasce), iw_station.txt (sinal,\n"
         "bitrate, retries), throughput.json, journal_* (reconexoes/auth timeout).\n"
         "Envie esta pasta (ou o relatorio em ../reports) ao provedor.\n")
    _notify_snapshot_webhook(cfg, record, sdir)
    log(f"SNAPSHOT salvo em snapshots/{sdir.name} (motivo: {reason})")
    return sdir


# ---------------------------------------------------------------- storage
CSV_FIELDS = ["ts", "hour", "iface", "ssid", "gateway_ip",
              "gw_avg_ms", "gw_max_ms", "gw_loss_pct", "ext1111_avg_ms", "ext1111_loss_pct",
              "ext8888_avg_ms", "provhop_ip", "provhop_avg_ms",
              "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps", "rx_bitrate_mbps",
              "expected_mbps", "retry_ratio_delta", "tx_retries_delta", "beacon_loss_delta",
              "connected_time_s", "rx_mbps", "tx_mbps", "load1", "mem_avail_mb",
              "dns_gw_ms", "dns_1111_ms", "http_total_s", "dl_mbps", "ul_mbps", "flags"]


def store(record):
    DATA.mkdir(parents=True, exist_ok=True)
    day = record["ts"][:10]
    try:
        with open(DATA / f"metrics-{day}.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"erro ao gravar jsonl: {e}")
    gw = record.get("gateway") or {}; e1 = record.get("ext_1111") or {}
    e8 = record.get("ext_8888") or {}; ph = record.get("prov_hop") or {}
    w = record.get("wifi") or {}; ic = record.get("iface_stats") or {}
    dns = record.get("dns") or {}; http = record.get("http") or {}
    thr = record.get("throughput") or {}; sysd = record.get("system") or {}
    row = {
        "ts": record["ts"], "hour": record["hour"], "iface": record.get("iface"),
        "ssid": w.get("ssid"), "gateway_ip": record.get("gateway_ip"),
        "gw_avg_ms": gw.get("avg_ms"), "gw_max_ms": gw.get("max_ms"), "gw_loss_pct": gw.get("loss_pct"),
        "ext1111_avg_ms": e1.get("avg_ms"), "ext1111_loss_pct": e1.get("loss_pct"),
        "ext8888_avg_ms": e8.get("avg_ms"), "provhop_ip": ph.get("target"), "provhop_avg_ms": ph.get("avg_ms"),
        "signal_dbm": w.get("signal_dbm"), "signal_avg_dbm": w.get("signal_avg_dbm"),
        "tx_bitrate_mbps": w.get("tx_bitrate_mbps"), "rx_bitrate_mbps": w.get("rx_bitrate_mbps"),
        "expected_mbps": w.get("expected_mbps"), "retry_ratio_delta": w.get("retry_ratio_delta"),
        "tx_retries_delta": w.get("tx_retries_delta"), "beacon_loss_delta": w.get("beacon_loss_delta"),
        "connected_time_s": w.get("connected_time_s"),
        "rx_mbps": ic.get("rx_mbps"), "tx_mbps": ic.get("tx_mbps"),
        "load1": sysd.get("load1"), "mem_avail_mb": sysd.get("mem_avail_mb"),
        "dns_gw_ms": (dns.get("via_gateway") or {}).get("query_ms"),
        "dns_1111_ms": (dns.get("via_1111") or {}).get("query_ms"),
        "http_total_s": http.get("total_s"), "dl_mbps": thr.get("dl_mbps"), "ul_mbps": thr.get("ul_mbps"),
        "flags": ";".join(record.get("flags") or []),
    }
    p = DATA / f"metrics-{day}.csv"
    try:
        new = not p.exists()
        with open(p, "a", encoding="utf-8", newline="") as f:
            if new:
                f.write(",".join(CSV_FIELDS) + "\n")  # sem modulo csv: valores sao numeros/texto curto
            f.write(",".join("" if row.get(k) is None else str(row[k]).replace(",", ".")
                             for k in CSV_FIELDS) + "\n")
    except OSError:
        pass


def in_window(cfg, now=None):
    now = now or datetime.now().astimezone()
    def mins(s):
        h, m = s.split(":"); return int(h) * 60 + int(m)
    cur = now.hour * 60 + now.minute
    a, b = mins(cfg["window_start"]), mins(cfg["window_end"])
    return a <= cur < b if a <= b else (cur >= a or cur < b)


# ---------------------------------------------------------------- agent
class Agent:
    def __init__(self, cfg):
        (DATA.mkdir(parents=True, exist_ok=True), SNAPSHOTS.mkdir(parents=True, exist_ok=True),
         LOGS.mkdir(parents=True, exist_ok=True))
        self.cfg = cfg
        self.prev_wifi = None
        self.prev_router = None
        self.prev_router_dt = None
        self.prev_iface = None
        self.prev_ts = None
        self.prov_hop_ip = None
        self.last_snapshot = 0.0
        self.due = {}  # tarefa -> proximo timestamp monotonic
        self.last_gw = None

    def _due_now(self, task, interval_s):
        now = time.monotonic()
        if now >= self.due.get(task, 0):
            self.due[task] = now + max(interval_s, 1)
            return True
        return False

    def tick(self, force_slow=False):
        cfg = self.cfg
        now_local = datetime.now().astimezone()
        intensive = in_window(cfg, now_local)
        gw_ip, iface = default_route()
        if gw_ip:
            self.last_gw = gw_ip
        gw_ip = gw_ip or self.last_gw or "192.168.3.1"
        ext1 = cfg["targets"]["primary_external"]; ext2 = cfg["targets"]["secondary_external"]
        rec = {
            "ts": now_local.isoformat(timespec="seconds"),
            "ts_local": now_local.strftime("%Y-%m-%d %H:%M:%S"),
            "hour": now_local.hour, "weekday": now_local.strftime("%a"),
            "intensive_window": intensive,
            "gateway_ip": gw_ip, "iface": iface,
            "connection_type": ("ethernet" if (iface or "").startswith(("enp", "eth", "eno", "enx"))
                                else "wifi" if (iface or "").startswith(("wl", "wlan")) else "other"),
        }
        rec["gateway"] = ping(gw_ip, 5)
        rec["ext_1111"] = ping(ext1, 5)
        rec["ext_8888"] = ping(ext2, 3)
        if self.prov_hop_ip and self.prov_hop_ip != gw_ip:
            rec["prov_hop"] = ping(self.prov_hop_ip, 3)
        w = wifi_stats(iface)
        self._wifi_deltas(w, now_local)
        rec["wifi"] = w
        ic = iface_counters(iface) if iface else {}
        self._iface_deltas(ic, now_local)
        rec["iface_stats"] = ic
        rec["system"] = system_stats()

        slow_iv = int(cfg["slow_interval_s"])
        if force_slow or self._due_now("slow", slow_iv):
            gw_dns = gw_ip
            rec["dns"] = {
                "via_gateway": dig_ms(gw_dns, cfg["targets"]["dns_names"][0]),
                "via_1111": dig_ms("1.1.1.1", cfg["targets"]["dns_names"][0]),
                "via_8888": dig_ms("8.8.8.8", cfg["targets"]["dns_names"][-1]),
            }
            rec["http"] = http_timing(cfg["targets"]["http_url"])
            rec["ss_top"] = ss_top()
            mtr_iv = int(cfg["mtr_interval_window_s"] if intensive else cfg["mtr_interval_s"])
            if force_slow or self._due_now("mtr", mtr_iv):
                m_gw = mtr_run(gw_ip, int(cfg["mtr_cycles"]))
                m_ext = mtr_run(ext1, int(cfg["mtr_cycles"]))
                rec["mtr"] = {"gateway": {k: m_gw.get(k) for k in ("mode", "error")},
                              "gateway_hops": m_gw.get("hops", []),
                              "external_hops": m_ext.get("hops", []),
                              "external_mode": m_ext.get("mode"), "external_error": m_ext.get("error")}
                self._learn_prov_hop(m_ext.get("hops") or m_gw.get("hops"))
            if force_slow or self._due_now("traceroute", int(cfg["traceroute_interval_s"])):
                tr = traceroute_run(ext1)
                rec["traceroute_1111"] = {"lines": tr.get("lines", []), "hops": tr.get("hops", [])}
                self._learn_prov_hop(tr.get("hops"))
            if force_slow or self._due_now("scan", int(cfg["scan_interval_s"])):
                sc = wifi_scan(iface)
                rec["wifi_scan"] = {k: sc.get(k) for k in ("total_aps", "top", "error")}
            thr_iv = int(cfg["throughput_interval_window_s"] if intensive else cfg["throughput_interval_s"])
            if force_slow or self._due_now("throughput", thr_iv):
                rec["throughput"] = throughput(cfg)
            if force_slow or self._due_now("public_ip", int(cfg["public_ip_interval_s"])):
                rec["public_ip"] = public_ip()
            try:
                import router as router_mod  # noqa: PLC0415
                eff_router = router_mod.load_effective_router_cfg(cfg.get("router") or {})
            except Exception:  # noqa: BLE001
                eff_router = cfg.get("router") or {}
            if force_slow or self._due_now("router", int(eff_router.get("router_interval_s")
                                                        or cfg.get("router_interval_s", 300))):
                try:
                    rp = router_mod.probe_router(gw_ip, iface, eff_router)
                    (rp.get("upnp") or {}).pop("describe_xml", None)  # XML cru so no snapshot
                    rp.pop("_syslog_txt_full", None)  # log completo so no snapshot
                    rp = router_mod.add_router_deltas(self.prev_router, rp,
                                                      self.prev_router_dt, now_local)
                    self.prev_router = rp
                    self.prev_router_dt = now_local
                    rec["router"] = rp
                except Exception as e:  # noqa: BLE001
                    rec["router"] = {"error": f"{type(e).__name__}: {e}"}
        # raw do iw vai so para o snapshot (ele busca fresco); nao infla o jsonl diario
        w.pop("raw_link", None); w.pop("raw_station", None)
        rec["flags"] = self._flags(rec)
        rec["anomaly"] = bool(rec["flags"])
        return rec

    def _learn_prov_hop(self, hops):
        for h in hops or []:
            ip = h.get("host") or h.get("ip")
            if h.get("hop") == 2 and ip and ip != "*" and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                if ip != self.last_gw:
                    self.prov_hop_ip = ip
                break

    def _wifi_deltas(self, w, now_local):
        prev = self.prev_wifi
        w["retry_ratio_delta"] = w["tx_retries_delta"] = None
        w["beacon_loss_delta"] = None
        w["reconnected"] = False
        if prev and w.get("tx_retries_cum") is not None and prev.get("tx_retries_cum") is not None:
            d_ret = w["tx_retries_cum"] - prev["tx_retries_cum"]
            d_pkt = (w.get("station_tx_packets") or 0) - (prev.get("station_tx_packets") or 0)
            if d_ret < 0 or d_pkt < 0:  # contador resetou = reconectou
                w["reconnected"] = True
            else:
                w["tx_retries_delta"] = d_ret
                w["tx_packets_delta"] = d_pkt
                w["retry_ratio_delta"] = round(d_ret / d_pkt, 3) if d_pkt >= 5 else None
            if w.get("beacon_loss_cum") is not None and prev.get("beacon_loss_cum") is not None:
                d_b = w["beacon_loss_cum"] - prev["beacon_loss_cum"]
                w["beacon_loss_delta"] = d_b if d_b >= 0 else None
                if d_b < 0:
                    w["reconnected"] = True
        if w.get("connected_time_s") is not None and prev and prev.get("connected_time_s") is not None:
            if w["connected_time_s"] < prev["connected_time_s"] - 5:
                w["reconnected"] = True
        # guarda copia enxuta (sem raw) como base do proximo delta
        self.prev_wifi = {k: v for k, v in w.items() if not k.startswith("raw")}

    def _iface_deltas(self, ic, now_local):
        prev = self.prev_iface
        ic["rx_mbps"] = ic["tx_mbps"] = None
        if prev and self.prev_ts:
            dt = (now_local - self.prev_ts).total_seconds()
            if dt > 0:
                for a, b in (("rx_bytes", "rx_mbps"), ("tx_bytes", "tx_mbps")):
                    if ic.get(a) is not None and prev.get(a) is not None:
                        d = ic[a] - prev[a]
                        ic[b] = round(d * 8 / dt / 1e6, 3) if d >= 0 else None
        self.prev_iface = dict(ic)
        self.prev_ts = now_local

    def _flags(self, rec):
        a = self.cfg["anomaly"]; flags = []
        gw = rec.get("gateway") or {}
        if gw.get("avg_ms") is not None and gw["avg_ms"] > float(a["gateway_avg_ms"]):
            flags.append(f"gateway_lento:{gw['avg_ms']:.0f}ms")
        if gw.get("loss_pct", 0) > float(a["gateway_loss_pct"]):
            flags.append(f"gateway_perda:{gw.get('loss_pct')}%")
        e1 = rec.get("ext_1111") or {}
        if e1.get("avg_ms") is not None and e1["avg_ms"] > float(a["external_avg_ms"]):
            flags.append(f"externo_lento:{e1['avg_ms']:.0f}ms")
        w = rec.get("wifi") or {}
        if w.get("retry_ratio_delta") is not None and w["retry_ratio_delta"] > float(a["retry_ratio_delta"]):
            flags.append(f"wifi_retries:{w['retry_ratio_delta']:.0%}")
        if w.get("signal_dbm") is not None and w["signal_dbm"] <= int(a["signal_dbm_weak"]) \
                and (gw.get("avg_ms") or 0) > 15:
            flags.append(f"sinal_fraco:{w['signal_dbm']}dBm")
        if w.get("beacon_loss_delta"):
            flags.append(f"beacon_loss:+{w['beacon_loss_delta']}")
        if w.get("reconnected"):
            flags.append("wifi_reconectado")
        return flags

    def maybe_snapshot(self, rec):
        if not rec.get("anomaly"):
            return None
        now = time.monotonic()
        if now - self.last_snapshot < int(self.cfg["snapshot_cooldown_s"]):
            return None
        self.last_snapshot = now
        reason = "_".join(rec["flags"])[:80]
        return take_snapshot(BASE, self.cfg, rec, reason)

    def run_forever(self):
        log(f"netmonitor iniciado (pid={os.getpid()}) gateway_alvo=rota-padrao "
            f"janela_intensiva={self.cfg['window_start']}-{self.cfg['window_end']}")
        self._maybe_report(force=True)
        while not STOP.is_set():
            t0 = time.monotonic()
            try:
                rec = self.tick()
                store(rec)
                if rec.get("anomaly"):
                    log(f"ANOMALIA {rec['ts_local']} flags={','.join(rec['flags'])} "
                        f"gw={ (rec.get('gateway') or {}).get('avg_ms')}ms "
                        f"ext={ (rec.get('ext_1111') or {}).get('avg_ms')}ms "
                        f"sinal={ (rec.get('wifi') or {}).get('signal_dbm')}dBm "
                        f"retry={(rec.get('wifi') or {}).get('retry_ratio_delta')}")
                    self.maybe_snapshot(rec)
                self._maybe_report()
            except Exception as e:  # noqa: BLE001 - agente nunca morre por uma sonda
                log(f"erro no ciclo: {type(e).__name__}: {e}")
            now_local = datetime.now().astimezone()
            iv = int(self.cfg["fast_interval_window_s"] if in_window(self.cfg, now_local)
                     else self.cfg["fast_interval_s"])
            wait = max(0.5, iv - (time.monotonic() - t0))
            STOP.wait(wait)
        try:
            import router as _router_mod  # noqa: PLC0415
            _router_mod.web_logout_current()
        except Exception:  # noqa: BLE001
            pass
        log("netmonitor encerrado (sinal recebido)")
        self._maybe_report(force=True)

    def _maybe_report(self, force=False):
        now = time.monotonic()
        if force or now >= getattr(self, "_next_report", 0):
            self._next_report = now + int(self.cfg["report_interval_s"])
            try:
                import report as report_mod  # noqa: PLC0415
                out = report_mod.generate()
                log(f"relatorio atualizado: {out}")
            except Exception as e:  # noqa: BLE001
                log(f"relatorio falhou (segue coletando): {e}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1] if __doc__ else "")
    ap.add_argument("--once", action="store_true", help="um ciclo completo e sai (imprime JSON)")
    ap.add_argument("--snapshot", action="store_true", help="forca snapshot agora e sai")
    ap.add_argument("--report", action="store_true", help="so gera relatorio e sai")
    args = ap.parse_args()
    cfg = load_config()
    if args.report:
        import report as report_mod
        print(report_mod.generate())
        print(report_mod.verdict_text())
        return 0
    agent = Agent(cfg)
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    if args.once or args.snapshot:
        rec = agent.tick(force_slow=True)
        store(rec)
        print(json.dumps(rec, indent=1, ensure_ascii=False))
        if args.snapshot or rec.get("anomaly"):
            d = take_snapshot(BASE, cfg, rec, "manual_once" if args.once else "manual")
            print(f"\nSNAPSHOT: {d}", file=sys.stderr)
        return 0
    agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
