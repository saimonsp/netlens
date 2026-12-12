#!/usr/bin/env python3
"""
router.py - coleta dados do roteador/gateway (192.168.3.1) sem credenciais.

Fontes tentadas a cada sonda (todas somente-leitura, com timeout curto):
  1. HTTP da pagina de administracao (status, servidor, titulo) - sem login;
  2. UPnP IGD via SSDP: modelo, IP externo (WAN), uptime, status da conexao
     e contadores de bytes enviados/recebidos na WAN;
  3. SNMPv2c (comunidade somente-leitura configuravel, padrao "public"):
     sysDescr/sysName/sysUpTime e a tabela de interfaces (erros/octetos);
  4. MAC do gateway (ARP/neigh) + fabricante pelo OUI (/usr/share/hwdata).

Se o provedor desativar a gerencia (HTTP filtrado, UPnP/SNMP desligados),
cada fonte registra o erro e as tentativas continuam nos proximos ciclos -
basta a gerencia voltar/liberar. Dados atras de login web (log do sistema,
potencia optica de ONT Huawei, clientes DHCP) exigem credencial do
administrador: ver README (secao "Integracao com o roteador").
Somente stdlib (socket/urllib/http.client + BER minimo para SNMP).
"""
import http.client
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
_OUI_CACHE = None


def _oui_map():
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    _OUI_CACHE = {}
    for p in ("/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt", "/usr/share/ieee-data/oui.txt"):
        f = Path(p)
        if not f.exists():
            continue
        try:
            for line in f.read_text(errors="ignore").splitlines():
                m = re.match(r"^\s*([\da-fA-F]{2})-([\da-fA-F]{2})-([\da-fA-F]{2})\s+\(hex\)\s+(.+)$", line)
                if m:
                    _OUI_CACHE["".join(m.groups()[:3]).upper()] = m.group(4).strip()
                    continue
                m = re.match(r"^\s*([\da-fA-F]{6})\s+\(base 16\)\s+(.+)$", line)
                if m:
                    _OUI_CACHE.setdefault(m.group(1).upper(), m.group(2).strip())
        except OSError:
            continue
        if _OUI_CACHE:
            break
    return _OUI_CACHE


def gateway_mac(gw_ip, iface=None):
    mac = None
    try:
        for line in Path("/proc/net/arp").read_text(errors="ignore").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4 and parts[0] == gw_ip and parts[3] != "00:00:00:00:00:00":
                mac = parts[3].lower()
    except OSError:
        pass
    if not mac:
        try:
            import subprocess
            cmd = ["ip", "neigh", "show"]
            if iface:
                cmd += ["dev", iface]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
            m = re.search(rf"^{re.escape(gw_ip)}\s+dev\s+\S+\s+lladdr\s+([\da-f:]+)", out, re.M)
            if m:
                mac = m.group(1).lower()
        except Exception:  # noqa: BLE001
            pass
    vendor = None
    if mac:
        vendor = _oui_map().get(mac.replace(":", "")[:6].upper())
    return mac, vendor


def http_probe(gw_ip, timeout=3.0):
    r = {"url": f"http://{gw_ip}/"}
    last_err = None
    for _attempt in range(2):
        try:
            conn = http.client.HTTPConnection(gw_ip, 80, timeout=timeout)
            conn.request("GET", "/", headers={"User-Agent": "netmonitor-router/1.0 (somente leitura, agente local do usuario)", "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read(65536).decode(errors="replace")
            r["status"] = resp.status
            r["server"] = resp.getheader("Server")
            r["location"] = resp.getheader("Location")
            m = re.search(r"<title[^>]*>([^<]*)</title>", body, re.I)
            r["title"] = m.group(1).strip() if m else None
            r["bytes"] = len(body)
            conn.close()
            return r
        except Exception as e:  # noqa: BLE001 - timeout sob WiFi degradado e dado valido
            last_err = f"{type(e).__name__}: {e}"
    r["error"] = last_err
    return r


# ------------------------------------------------------------------ UPnP
def _ssdp_collect(gw_ip, timeout=3.0):
    found = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.bind(("", 0))
        sts = ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "upnp:rootdevice"]
        for st in sts:
            msg = ("\r\n".join(["M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900",
                                  'MAN: "ssdp:discover"', f"ST: {st}", "MX: 2", "", ""])).encode()
            try:
                s.sendto(msg, ("239.255.255.250", 1900))
            except OSError:
                pass
        try:  # alguns stacks so respondem unicast ao proprio IP
            st = sts[0]
            msg = ("\r\n".join(["M-SEARCH * HTTP/1.1", f"HOST: {gw_ip}:1900",
                                 'MAN: "ssdp:discover"', f"ST: {st}", "MX: 2", "", ""])).encode()
            s.sendto(msg, (gw_ip, 1900))
        except OSError:
            pass
        end = time.time() + timeout
        seen = set()
        while time.time() < end:
            try:
                data, _addr = s.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            txt = data.decode(errors="replace")
            loc = None
            headers = {}
            for line in txt.splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    headers[k.strip().lower()] = v.strip()
            if headers.get("location") and headers["location"] not in seen:
                seen.add(headers["location"])
                found.append(headers)
        s.close()
    except OSError:
        pass
    return found


def _xml_local(tag):
    return tag.rsplit("}", 1)[-1]


def _parse_describe(xml_text):
    info = {"services": []}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        info["error"] = f"XML invalido: {e}"
        return info
    for el in root.iter():
        name = _xml_local(el.tag)
        if name in ("friendlyName", "manufacturer", "modelName", "modelDescription", "serialNumber") \
                and el.text and el.text.strip() and name not in info:
            info[name] = el.text.strip()
        if name == "service":
            svc = {}
            for child in el:
                if child.text and child.text.strip():
                    svc[_xml_local(child.tag)] = child.text.strip()
            if svc.get("serviceType"):
                info["services"].append(svc)
    return info


def _soap(control_url, service_type, action, timeout=5.0):
    """SOAP sem argumentos; retorna (valores, xml_bruto_truncado)."""
    body = (f'<?xml version="1.0" encoding="utf-8"?>'
            f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
            f'<s:Body><u:{action} xmlns:u="{service_type}"></u:{action}>'
            f"</s:Body></s:Envelope>").encode()
    req = urllib.request.Request(control_url, data=body, method="POST", headers={
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPACTION": f'"{service_type}#{action}"',
        "User-Agent": "netmonitor-router/1.0 (UPnP somente-leitura, agente local do usuario)",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_text = resp.read(262144).decode(errors="replace")
    except urllib.error.HTTPError as e:
        xml_text = e.read(4096).decode(errors="replace")
        raise RuntimeError(f"HTTP {e.code}: {xml_text[:300]}")
    root = ET.fromstring(xml_text)
    out = {}
    for el in root.iter():
        if el.text and el.text.strip() and _xml_local(el.tag) not in out:
            out[_xml_local(el.tag)] = el.text.strip()
    return out, xml_text[:2000]


def _to_int(s):
    """Tolera lixo de firmware (ex.: uptime '4660l' de alguns Mercusys/TP-Link)."""
    if s is None:
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", str(s))
    return int(float(m.group())) if m else None


def upnp_probe(gw_ip, timeout=3.0):
    r = {"found": False}
    headers_list = _ssdp_collect(gw_ip, timeout=timeout)
    desc_urls = [h["location"] for h in headers_list if h.get("location")]
    r["ssdp_responses"] = len(desc_urls)
    if not desc_urls:
        # pode nao haver resposta sob WiFi degradado/multicast filtrado
        r["error"] = "nenhuma resposta UPnP/SSDP (serviço desligado ou sem resposta no prazo)"
        return r
    last_exc = None
    for url in desc_urls:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                xml_text = resp.read(262144).decode(errors="replace")
            info = _parse_describe(xml_text)
            if info.get("error"):
                last_exc = info["error"]; continue
            r["found"] = True
            r["describe_url"] = url
            r["describe_xml"] = xml_text
            for k in ("friendlyName", "manufacturer", "modelName", "modelDescription", "serialNumber"):
                if info.get(k):
                    r[k] = info[k]
            # servico de conexao WAN: IP primeiro (modo DHCP/IPoE, o comum);
            # PPP so como alternativa (firmwares respondem lixo no serviço inativo)
            candidates = [s for s in info["services"] if "WANIPConnection" in s.get("serviceType", "")] + \
                         [s for s in info["services"] if "WANPPPConnection" in s.get("serviceType", "")]
            if not candidates:
                r["error"] = "UPnP respondeu, mas sem servico WANIP/PPPConnection"
                return r
            last_soap_exc = None
            for svc in candidates:
                control = urllib.parse.urljoin(url, svc.get("controlURL", ""))
                stype = svc["serviceType"]
                r["wan_service"] = stype
                def call(action, _control=control, _stype=stype):
                    try:
                        vals, _raw = _soap(_control, _stype, action)
                        return vals
                    except Exception as e:  # noqa: BLE001
                        nonlocal last_soap_exc
                        last_soap_exc = f"{action}: {type(e).__name__}: {e}"
                        r.setdefault("soap_errors", []).append(last_soap_exc[:240])
                        return {}
                st = call("GetStatusInfo")
                ip = call("GetExternalIPAddress")
                # servico valido = respondeu GetStatusInfo com algo reconhecivel
                if not (st.get("NewConnectionStatus") or st.get("NewUptime") or ip.get("NewExternalIPAddress")):
                    continue
                if st.get("NewConnectionStatus"):
                    r["connection_status"] = st["NewConnectionStatus"]
                    if re.fullmatch(r"\d+", st["NewConnectionStatus"]):
                        # firmware de alguns Mercusys/TP-Link devolve lixo numerico aqui
                        r["connection_status_nonstandard"] = True
                if st.get("NewUptime"): r["uptime_s"] = _to_int(st["NewUptime"])
                if st.get("NewLastConnectionError") and st["NewLastConnectionError"] != "ERROR_NONE":
                    r["last_connection_error"] = st["NewLastConnectionError"]
                if ip.get("NewExternalIPAddress"): r["external_ip"] = ip["NewExternalIPAddress"]
                # contadores de bytes ficam no WANCommonInterfaceConfig (spec UPnP)
                common = next((s for s in info["services"]
                               if "WANCommonInterfaceConfig" in s.get("serviceType", "")), None)
                if common:
                    curl_ = urllib.parse.urljoin(url, common.get("controlURL", ""))
                    ctype = common["serviceType"]
                    def ccall(action, _c=curl_, _t=ctype):
                        try:
                            vals, _raw = _soap(_c, _t, action)
                            return vals
                        except Exception as e:  # noqa: BLE001
                            r.setdefault("soap_errors", []).append(f"{action}: {type(e).__name__}")
                            return {}
                    sent = ccall("GetTotalBytesSent")
                    if sent.get("NewTotalBytesSent"): r["total_bytes_sent"] = _to_int(sent["NewTotalBytesSent"])
                    recv = ccall("GetTotalBytesReceived")
                    if recv.get("NewTotalBytesReceived"): r["total_bytes_received"] = _to_int(recv["NewTotalBytesReceived"])
                return r
            r["error"] = f"UPnP sem resposta valida nos servicos WAN: {last_soap_exc}"
            return r
        except Exception as e:  # noqa: BLE001
            last_exc = f"{type(e).__name__}: {e}"
            continue
    r["error"] = last_exc or "describe UPnP ilegivel"
    return r


# ------------------------------------------------------------------ SNMP
def _enc_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _enc_tlv(tag, val):
    return bytes([tag]) + _enc_len(len(val)) + val


def _enc_int(v):
    if v == 0:
        b = b"\x00"
    else:
        b = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
    return _enc_tlv(0x02, b)


def _enc_oid(oid):
    p = [int(x) for x in oid.split(".")]
    body = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        if x == 0:
            body += b"\x00"; continue
        enc = []
        while x:
            enc.append(x & 0x7F); x >>= 7
        enc.reverse()
        body += bytes([b | 0x80 for b in enc[:-1]] + enc[-1:])
    return _enc_tlv(0x06, body)


def _parse_tlv(data, pos):
    tag = data[pos]; pos += 1
    first = data[pos]; pos += 1
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = first
    return tag, data[pos:pos + length], pos + length


def _parse_value(tag, content):
    if tag == 0x05:
        return None
    if tag == 0x02:
        return int.from_bytes(content, "big", signed=True) if content else 0
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32/Gauge/TimeTicks/Counter64
        return int.from_bytes(content, "big") if content else 0
    if tag == 0x40:
        return ".".join(str(b) for b in content)
    if tag == 0x06:
        if not content:
            return ""
        first = content[0]
        parts = [first // 40, first % 40]
        val = 0
        for b in content[1:]:
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                parts.append(val); val = 0
        return ".".join(str(x) for x in parts)
    if tag == 0x04:
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.hex()
    return content.hex()


def _parse_varbinds(packet):
    """Retorna lista [(oid_str, valor)] ou levanta ValueError."""
    _tag, body, _end = _parse_tlv(packet, 0)
    pos = 0
    _t, _c, pos = _parse_tlv(body, pos)          # version
    _t, _c, pos = _parse_tlv(body, pos)          # community
    pdu_tag, pdu, _e = _parse_tlv(body, pos)
    if pdu_tag not in (0xA0, 0xA1, 0xA2):
        raise ValueError(f"PDU inesperado {pdu_tag:#x}")
    pos = 0
    for _ in range(3):                            # req-id, error-status, error-index
        _t, _c, pos = _parse_tlv(pdu, pos)
    _t, vblist, _e = _parse_tlv(pdu, pos)
    out = []
    pos = 0
    while pos < len(vblist):
        _t, vb, pos = _parse_tlv(vblist, pos)
        p2 = 0
        _t, oid_raw, p2 = _parse_tlv(vb, p2)
        oid = _parse_value(0x06, oid_raw)
        vtag, vcontent, _e2 = _parse_tlv(vb, p2)
        out.append((oid, _parse_value(vtag, vcontent)))
    return out


class SnmpClient:
    def __init__(self, gw_ip, community="public", timeout=1.5):
        self.addr = (gw_ip, 161)
        self.community = community
        self.timeout = timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self.rid = 1000

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _request(self, pdu_tag, oid):
        self.rid += 1
        vb = _enc_tlv(0x30, _enc_oid(oid) + b"\x05\x00")
        pdu = _enc_tlv(pdu_tag, _enc_int(self.rid) + _enc_int(0) + _enc_int(0) + _enc_tlv(0x30, vb))
        packet = _enc_tlv(0x30, _enc_int(1) + _enc_tlv(0x04, self.community.encode()) + pdu)
        self.sock.sendto(packet, self.addr)
        data, _addr = self.sock.recvfrom(65536)
        return _parse_varbinds(data)

    def get(self, oid):
        vbs = self._request(0xA0, oid)
        return vbs[0][1] if vbs else None

    def walk(self, prefix, max_iter=120, deadline_s=12.0):
        out = []
        oid = prefix
        end = time.time() + deadline_s
        for _ in range(max_iter):
            if time.time() > end:
                break
            try:
                vbs = self._request(0xA1, oid)
            except (socket.timeout, OSError, ValueError):
                break
            if not vbs:
                break
            next_oid, value = vbs[0]
            if not (next_oid == prefix or next_oid.startswith(prefix + ".")):
                break
            out.append((next_oid, value))
            if next_oid == oid:
                break
            oid = next_oid
        return out


def snmp_probe(gw_ip, community="public", timeout=1.5):
    r = {"community": community}
    client = SnmpClient(gw_ip, community, timeout=timeout)
    try:
        descr = client.get("1.3.6.1.2.1.1.1.0")
        if descr is None:
            r["error"] = "sem resposta SNMP (timeout)"
            return r
        r["sysDescr"] = descr
        up = client.get("1.3.6.1.2.1.1.3.0")
        if isinstance(up, int):
            r["uptime_s"] = up // 100
        name = client.get("1.3.6.1.2.1.1.5.0")
        if isinstance(name, str) and name.strip():
            r["sysName"] = name.strip()
        cols = {"descr": "1.3.6.1.2.1.2.2.1.2", "oper": "1.3.6.1.2.1.2.2.1.8",
                "in_octets": "1.3.6.1.2.1.2.2.1.10", "in_errors": "1.3.6.1.2.1.2.2.1.14",
                "out_octets": "1.3.6.1.2.1.2.2.1.16", "out_errors": "1.3.6.1.2.1.2.2.1.20"}
        by_idx = {}
        for key, prefix in cols.items():
            for oid, val in client.walk(prefix, max_iter=40, deadline_s=6.0):
                suffix = oid[len(prefix) + 1:]
                if suffix.isdigit():
                    by_idx.setdefault(int(suffix), {})[key] = val
        r["interfaces"] = [{"idx": i, **by_idx[i]} for i in sorted(by_idx)]
        return r
    except (socket.timeout, OSError) as e:
        r["error"] = f"{type(e).__name__}: {e} (sem resposta SNMP)"
        return r
    except Exception as e:  # noqa: BLE001
        r["error"] = f"{type(e).__name__}: {e}"
        return r
    finally:
        client.close()


# ------------------------------------------------- web Mercusys/TP-Link (SU)
# Cliente somente-leitura da pagina web (login concedido pelo admin):
#  1. getLoginParams (code=2) -> chave+alfabeto do desafio;
#  2. gdpr getParams (code=16) -> RSA nn/ee + seq; gera chave AES/IV locais;
#  3. auth (code=7) com token = su_encrypt(chave, su_encrypt(senha), alfabeto);
#     a sessao subsequente e o proprio token (param id=);
#  4. sync (code=16 "set <RSA(k=...&i=...)>") registra a chave AES na sessao;
#  5. leituras de blocos (code=2) cifradas: corpo "sign=<RSA>&s=...>\r\ndata=<AES>"
#     (AES-128-CBC/PKCS7 base64 sem header OpenSSL, como o CryptoJS da pagina).
# Senha lida de arquivo local do usuario (padrao ~/.config/netmonitor/router-password,
# modo 0600, nunca registrada em log). Falha de login entra em cooldown anti-bloqueio.
import base64 as _b64
import secrets as _secrets
import urllib.parse as _up

_DEF_ALPHA = 'yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW'
_DEF_KEY = 'RDpbLfCPsJZ7fiv'
_WEB_STATE = {"gw": None, "token": None, "key": None, "iv": None, "seq": None,
              "nn": None, "ee": None, "auth_fail_until": 0.0}
_AUTH_STATUS = {0: "sessoes cheias (FULL)", 1: "bloqueado (LOCK)", 2: "timeout de login",
                3: "senha incorreta", 5: "credencial invalida", 6: "senha ilegal"}


def _su_encrypt(t, r=None, e=None):
    e = e or _DEF_ALPHA
    r = r or _DEF_KEY
    out = []
    h, a, p = len(t), len(r), len(e)
    for y in range(max(a, h)):
        i = s = 187
        if y >= h:
            s = ord(r[y])
        elif y >= a:
            i = ord(t[y])
        else:
            i = ord(t[y]); s = ord(r[y])
        out.append(e[(i ^ s) % p])
    return "".join(out)


def _enc_para(s):
    return _up.quote(str(s), safe="-_.!~*'()")


def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


def _gf_inv(a):
    if a == 0:
        return 0
    for x in range(256):
        if _gf_mul(a, x) == 1:
            return x
    return 0


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


_SBOX = []
for _x in range(256):
    _inv = _gf_inv(_x)
    _SBOX.append(_inv ^ _rotl8(_inv, 1) ^ _rotl8(_inv, 2) ^ _rotl8(_inv, 3) ^ _rotl8(_inv, 4) ^ 0x63)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _key_expansion(key16):
    w = [list(key16[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _add_rk(st, w, rnd):
    for c in range(4):
        for r in range(4):
            st[r][c] ^= w[rnd * 4 + c][r]


def _sub(st, box):
    for r in range(4):
        for c in range(4):
            st[r][c] = box[st[r][c]]


def _shift(st, inv=False):
    for r in range(1, 4):
        row = [st[r][c] for c in range(4)]
        row = [row[(c - r) % 4] for c in range(4)] if inv else [row[(c + r) % 4] for c in range(4)]
        for c in range(4):
            st[r][c] = row[c]


def _mix(st, inv=False):
    for c in range(4):
        a = [st[r][c] for r in range(4)]
        if inv:
            st[0][c] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            st[1][c] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            st[2][c] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            st[3][c] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
        else:
            st[0][c] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            st[1][c] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            st[2][c] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            st[3][c] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)


def _aes_enc_block(block16, w):
    st = [[block16[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_rk(st, w, 0)
    for rnd in range(1, 10):
        _sub(st, _SBOX); _shift(st); _mix(st); _add_rk(st, w, rnd)
    _sub(st, _SBOX); _shift(st); _add_rk(st, w, 10)
    return bytes(st[r][c] for c in range(4) for r in range(4))


def _aes_dec_block(block16, w):
    st = [[block16[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_rk(st, w, 10)
    for rnd in range(9, 0, -1):
        _sub(st, _INV_SBOX); _shift(st, inv=True); _add_rk(st, w, rnd); _mix(st, inv=True)
    _sub(st, _INV_SBOX); _shift(st, inv=True); _add_rk(st, w, 0)
    return bytes(st[r][c] for c in range(4) for r in range(4))


def _aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    w = _key_expansion(key)
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    out = b""; prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _aes_enc_block(blk, w)
        out += prev
    return out


def _aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    w = _key_expansion(key)
    out = b""; prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(_aes_dec_block(blk, w), prev))
        prev = blk
    if out:
        pad = out[-1]
        if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
            out = out[:-pad]
    return out


def _openssl_encrypt(text: str, key: bytes, iv: bytes) -> str:
    return _b64.b64encode(_aes_cbc_encrypt(text.encode(), key, iv)).decode()


def _openssl_decrypt(b64text: str, key: bytes, iv: bytes) -> bytes:
    raw = _b64.b64decode(b64text.strip())
    if raw.startswith(b"Salted__"):
        raw = raw[16:]
    return _aes_cbc_decrypt(raw, key, iv)


def _rsa_encrypt(text: str, nn_hex: str, ee_hex: str) -> str:
    n = int(nn_hex, 16); e = int(ee_hex, 16)
    k = (n.bit_length() + 7) // 8
    msg = text.encode()
    ps_len = k - 3 - len(msg)
    if ps_len < 8:
        raise ValueError("mensagem longa demais para o RSA do roteador")
    ps = bytes(_secrets.randbelow(255) + 1 for _ in range(ps_len))
    em = b"\x00\x02" + ps + b"\x00" + msg
    return format(pow(int.from_bytes(em, "big"), e, n), f"0{2 * k}x")


def _web_call(gw_ip, method, path, body=None, timeout=12.0):
    conn = http.client.HTTPConnection(gw_ip, 80, timeout=timeout)
    conn.request(method, path, body=body, headers={
        "Referer": f"http://{gw_ip}/", "Content-Type": "text/plain;charset=UTF-8",
        "User-Agent": "netmonitor-router/1.0 (somente leitura)",
        "X-Requested-With": "XMLHttpRequest"})
    resp = conn.getresponse()
    data = resp.read().decode(errors="replace")
    conn.close()
    return resp.status, data


def _split_code(data):
    lines = data.replace("\r\n", "\n").split("\n")
    return (lines[0].strip() if lines else ""), lines[1:]


def _parse_mer_blocks(text):
    """Parser do formato texto dos blocos SU: cabecalho 'id X|l', campos e listas."""
    _code, lines = _split_code(text)
    blocks = {}
    cur = None
    import urllib.parse as _up2
    for line in lines:
        if line.startswith("id "):
            bid = line[3:].split("|")[0].strip()
            cur = {}
            blocks[bid] = cur
            continue
        if cur is None or not line.strip():
            continue
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1].isdigit():
            cur.setdefault(parts[0], {})[int(parts[1])] = _up2.unquote(parts[2])
        elif len(parts) >= 2:
            cur[parts[0]] = _up2.unquote(parts[1] if len(parts) == 2 else parts[2])
    return blocks


def _list_field(block, field):
    v = (block or {}).get(field)
    if isinstance(v, dict):
        return [v[k] for k in sorted(v)]
    return []


def _web_login(gw_ip, password):
    """Login completo (params -> gdpr params -> auth -> sync). Retorna dict ou erro."""
    st, data = _web_call(gw_ip, "POST", "/?code=2&asyn=1", body="")
    _c, lines = _split_code(data)
    if len(lines) < 4 or len(lines[2]) != 32:
        return {"error": f"getLoginParams inesperado (HTTP {st})"}
    key32, alpha = lines[2], lines[3]
    st, data = _web_call(gw_ip, "POST", "/?code=16&asyn=0", body="get")
    _c, glines = _split_code(data)
    if len(glines) < 3:
        return {"error": f"gdpr getParams inesperado (HTTP {st})"}
    ee, nn, seq = glines[0], glines[1], int(glines[2])
    key = "".join(_secrets.choice("0123456789") for _ in range(16)).encode()
    iv = "".join(_secrets.choice("0123456789") for _ in range(16)).encode()
    aes_key_string = f"k={key.decode()}&i={iv.decode()}"
    token = _su_encrypt(key32, _su_encrypt(password), alpha)
    st, data = _web_call(gw_ip, "POST", f"/?code=7&asyn=0&id={_enc_para(token)}", body="")
    code, alines = _split_code(data)
    if not (st == 200 and code.strip("0") == ""):
        status_line = None
        try:
            status_line = int(alines[0])
        except (ValueError, IndexError):
            pass
        _WEB_STATE["auth_fail_until"] = time.monotonic() + 1800
        return {"error": "login recusado pelo roteador",
                "auth_status": _AUTH_STATUS.get(status_line, f"HTTP {st} code={code!r}"),
                "cooldown_s": 1800}
    enc_key = _rsa_encrypt(aes_key_string, nn, ee)
    st2, data2 = _web_call(gw_ip, "POST", f"/?code=16&asyn=0&id={_enc_para(token)}",
                           body=f"set {enc_key}")
    code2, _ = _split_code(data2)
    _WEB_STATE.update(gw=gw_ip, token=token, key=key, iv=iv, seq=seq, nn=nn, ee=ee,
                      auth_fail_until=0.0)
    out = {"ok": True}
    if not (st2 == 200 and code2.strip("0") == ""):
        out["sync_error"] = f"sync AES HTTP {st2} code={code2!r} (leituras podem falhar)"
    return out


def _web_read_blocks(gw_ip, body_blocks):
    token, key, iv = _WEB_STATE["token"], _WEB_STATE["key"], _WEB_STATE["iv"]
    seq, nn, ee = _WEB_STATE["seq"], _WEB_STATE["nn"], _WEB_STATE["ee"]
    aes_key_string = f"k={key.decode()}&i={iv.decode()}"
    enc = _openssl_encrypt(body_blocks, key, iv)
    sign_msg = f"{aes_key_string}&s={seq + len(enc)}"
    sign = "".join(_rsa_encrypt(sign_msg[i:i + 53], nn, ee) for i in range(0, len(sign_msg), 53))
    st, data = _web_call(gw_ip, "POST", f"/?code=2&asyn=1&id={_enc_para(token)}",
                         body=f"sign={sign}\r\ndata={enc}", timeout=20.0)
    if st != 200:
        raise RuntimeError(f"leitura de blocos HTTP {st}")
    dec = _openssl_decrypt(data, key, iv).decode(errors="replace")
    return _parse_mer_blocks(dec)


def web_logout_current():
    """Encerra a sessao web cacheada (evita acumular sessoes a cada restart)."""
    token = _WEB_STATE.get("token")
    gw = _WEB_STATE.get("gw")
    if token and gw:
        try:
            _web_call(gw, "POST", f"/?code=11&asyn=0&id={_enc_para(token)}", body="", timeout=5.0)
        except Exception:  # noqa: BLE001
            pass
    _WEB_STATE.update(token=None, key=None, iv=None, seq=None)


def web_probe(gw_ip, password_file):
    """Sonda web autenticada (somente leitura). Nunca registra a senha."""
    out = {}
    _t0 = time.monotonic()
    _timings = {}
    remaining = _WEB_STATE["auth_fail_until"] - time.monotonic()
    if remaining > 0:
        return {"error": "aguardando cooldown apos login recusado (anti-bloqueio)",
                "cooldown_s": int(remaining)}
    # valida sessao cacheada via syslog.txt; se cair, faz login uma vez
    syslog_txt = None
    if _WEB_STATE.get("token") and _WEB_STATE.get("gw") == gw_ip:
        try:
            st, txt = _web_call(gw_ip, "GET",
                                f"/syslog.txt?code=0&asyn=0&disposition=1&id={_enc_para(_WEB_STATE['token'])}",
                                timeout=10.0)
            if st == 200 and "System Log" in txt:
                syslog_txt = txt
            else:
                _WEB_STATE.update(token=None, key=None, iv=None)
        except Exception:  # noqa: BLE001
            pass  # timeout transitório: mantém o token p/ não criar sessões novas à toa
    if syslog_txt is None:
        try:
            login = _web_login(gw_ip, password_file)
        except Exception as e:  # noqa: BLE001 - timeout vira cooldown, sem martelar o web do roteador
            _WEB_STATE["auth_fail_until"] = time.monotonic() + 600
            _timings["total_ms"] = int((time.monotonic() - _t0) * 1000)
            return {"error": f"timeout/erro no login web ({type(e).__name__}); nova tentativa em ~10 min",
                    "cooldown_s": 600, "timings": _timings}
        if not login.get("ok"):
            _timings["total_ms"] = int((time.monotonic() - _t0) * 1000)
            login["timings"] = _timings
            return login
        out.update({k: v for k, v in login.items() if k != "ok"})
        try:
            st, syslog_txt = _web_call(
                gw_ip, "GET",
                f"/syslog.txt?code=0&asyn=0&disposition=1&id={_enc_para(_WEB_STATE['token'])}",
                timeout=15.0)
            if st != 200:
                syslog_txt = None
        except Exception:  # noqa: BLE001
            syslog_txt = None
    _timings["login_ou_validacao_ms"] = int((time.monotonic() - _t0) * 1000)
    out["authenticated"] = True
    if syslog_txt:
        out["syslog_txt"] = syslog_txt  # removido antes de gravar no registro; usado no snapshot
        header = {}
        for line in syslog_txt.splitlines():
            line = line.strip()
            if line.startswith("# Time"):
                header["time"] = line.lstrip("#").strip()
            elif line.startswith("# H-Ver"):
                header["hardware_software"] = line.lstrip("#").strip()
            elif line.startswith("# WAN"):
                header["wan"] = line.lstrip("#").strip()
        out["syslog_header"] = header
        out["syslog_bytes"] = len(syslog_txt)
    # Log do sistema: prefere o syslog.txt ja baixado (7 KB, 1 GET) em vez de
    # reler os blocos 2/3 cifrados (~50 KB) a cada sonda — mesma informacao,
    # bem menos trabalho para o roteador. Blocos so se o .txt nao vier.
    if syslog_txt:
        entries = []
        for rawline in syslog_txt.splitlines():
            m_txt = re.match(r"\s*(\d+)days,\s*(\d{1,2}:\d{2}:\d{2}),\s*(.*)$", rawline)
            if m_txt:
                msg = m_txt.group(3).strip()
                low = msg.lower()
                lv_name = "ERROR" if ("error" in low or "fail" in low) else ("WARNING" if "warn" in low else "INFO")
                entries.append({"level": lv_name, "when": f"{m_txt.group(1)}d {m_txt.group(2)}",
                                "msg": msg[:300]})
            elif rawline.strip() and not rawline.strip().startswith("#"):
                entries.append({"level": "EXCEPTION", "when": "", "msg": rawline.strip()[:300]})
        out["sys_log_count"] = len(entries)
        out["sys_log"] = entries[-30:]
        out["sys_log_source"] = "syslog.txt"
    else:
        try:
            blocks = _web_read_blocks(gw_ip, "2|1,0,0#3|1,0,0")
            b2 = blocks.get("2") or {}
            levels = _list_field(b2, "level"); days = _list_field(b2, "days")
            hours = _list_field(b2, "hours"); mins = _list_field(b2, "mins"); secs = _list_field(b2, "secs")
            msgs = _list_field(b2, "msg")
            entries = []
            lvl_map = {0: "EXCEPTION", 1: "ERROR", 2: "WARNING", 3: "INFO", 4: "INFO"}
            for idx, msg in enumerate(msgs):
                if not msg:
                    continue
                lv = levels[idx] if idx < len(levels) else ""
                try:
                    lv_name = lvl_map.get(int(lv), lv)
                except ValueError:
                    lv_name = lv
                when = ""
                if idx < len(days) and days[idx]:
                    when = f"{days[idx]}d {hours[idx] if idx < len(hours) else ''}:{mins[idx] if idx < len(mins) else ''}:{secs[idx] if idx < len(secs) else ''}"
                entries.append({"level": lv_name, "when": when, "msg": msg[:300]})
            out["sys_log_count"] = len(entries)
            out["sys_log"] = entries[-30:]
            out["sys_log_source"] = "blocos"
        except Exception as e:  # noqa: BLE001
            out["sys_log_error"] = f"{type(e).__name__}: {e}"
    try:
        blocks = _web_read_blocks(gw_ip, "9|1,0,0")
        b9 = blocks.get("9") or {}
        names = _list_field(b9, "hostName"); macs = _list_field(b9, "mac")
        ips = _list_field(b9, "ip"); exps = _list_field(b9, "expires"); states = _list_field(b9, "state")
        clients = []
        for idx, mac in enumerate(macs):
            if not mac or mac.replace("-", "").strip("0") == "":
                continue
            clients.append({"hostName": names[idx] if idx < len(names) else "",
                            "mac": mac, "ip": ips[idx] if idx < len(ips) else "",
                            "expires": exps[idx] if idx < len(exps) else "",
                            "state": states[idx] if idx < len(states) else ""})
        out["dhcp_clients"] = clients[:32]
    except Exception as e:  # noqa: BLE001
        out["dhcp_error"] = f"{type(e).__name__}: {e}"
    try:
        blocks = _web_read_blocks(gw_ip, "13|1,0,0")
        b13 = blocks.get("13") or {}
        def lf(f):
            return _list_field(b13, f)
        macs = lf("mac"); ips = lf("ip"); names = lf("name")
        onlines = lf("online"); txr = lf("txRate"); rxr = lf("rxRate"); rssi = lf("aveRssi")
        clients = []
        for idx, mac in enumerate(macs):
            if not mac or mac.replace("-", "").strip("0") == "":
                continue
            clients.append({"mac": mac, "ip": ips[idx] if idx < len(ips) else "",
                            "name": names[idx] if idx < len(names) else "",
                            "online": onlines[idx] if idx < len(onlines) else "",
                            "txRate": txr[idx] if idx < len(txr) else "",
                            "rxRate": rxr[idx] if idx < len(rxr) else "",
                             "aveRssi": rssi[idx] if idx < len(rssi) else ""})
        out["clients"] = clients[:32]
    except Exception as e:  # noqa: BLE001
        out["clients_error"] = f"{type(e).__name__}: {e}"
    _timings["total_ms"] = int((time.monotonic() - _t0) * 1000)
    out["timings"] = _timings
    return out


# ------------------------------------------------- marcas e configuracao persistida
# O wizard do dashboard grava data/settings.json (nao secreto) e
# data/secrets.json (senha web + comunidade SNMP, modo 0600, gitignored).
# Fallback: arquivo legado ~/.config/netmonitor/router-password.
BRANDS = {
    "auto": {"label": "Automatico (tentar UPnP + web SU se houver senha)",
             "web_client": "su",
             "hint": ["Se o roteador for Mercusys/TP-Link com pagina SU, informe a senha da pagina web.",
                      "Para qualquer marca, o UPnP (se ligado) ja entrega modelo, IP da WAN, uptime e trafego."]},
    "mercusys_su": {"label": "Mercusys (MR30G e similares, SU/GDPR)",
                    "web_client": "su",
                    "hint": ["Advanced > System > Administration > Local Management: Specified Devices com o MAC permanente deste PC.",
                             "Advanced > NAT Forwarding > UPnP: ligado (padrao) ja basta para modelo/WAN/uptime.",
                             "Mantenha Remote Management DESLIGADO."]},
    "tplink_su": {"label": "TP-Link (Archer SU/GDPR)",
                  "web_client": "su",
                  "hint": ["Administration > Local Management: restrinja o acesso web a este PC (MAC).",
                           "Mantenha Remote Management desligado."]},
    "huawei": {"label": "Huawei (ONT/roteador de provedor)",
               "web_client": None,
               "hint": ["ONTs de provedor costumam bloquear a gerencia web/SNMP na LAN: o agente tenta so UPnP/HTTP sem credencial.",
                        "Se precisar de log/sinal optico, peca a liberacao ou os dados ao provedor."]},
    "upnp": {"label": "Generico (somente UPnP)",
             "web_client": None,
             "hint": ["Nenhum dado a informar: o agente descobre o gateway via UPnP/SSDP na LAN."]},
    "snmp": {"label": "Generico (UPnP + SNMP somente-leitura)",
             "web_client": None,
             "hint": ["Habilite o SNMP somente-leitura no roteador e informe a comunidade no assistente."]},
    "none": {"label": "Nao sondar o roteador",
             "web_client": None,
             "hint": ["Somente as medicoes PC -> gateway -> internet continuam."]},
}


def _read_json_file(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def settings_paths():
    return BASE / "data" / "settings.json", BASE / "data" / "secrets.json"


def send_ticket_webhook(url, payload, timeout=8.0, headers=None):
    """POST JSON do chamado para o webhook do provedor (somente leitura de rede).
    Nunca ecoa a URL completa (pode conter token) nos erros."""
    if not url:
        return {"ok": False, "error": "webhook nao configurado"}
    body = json.dumps(payload, ensure_ascii=False).encode()
    hdrs = {"Content-Type": "application/json",
            "User-Agent": "netmonitor-router/1.0 (webhook de chamado, somente envio iniciado pelo usuario/agente)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, method="POST", headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            txt = resp.read(2048).decode(errors="replace")
            return {"ok": 200 <= resp.status < 300, "status": resp.status, "response": txt[:200]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code, "error": f"HTTP {e.code}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__} (verifique a URL no assistente)"}


def password_status(base_cfg=None):
    """Status das credenciais salvas SEM expo-las (para a API do wizard)."""
    secrets = decrypt_secrets()
    if secrets.get("web_password"):
        return {"has_password": True, "source": "secrets",
                "has_snmp_community": bool(secrets.get("snmp_community")),
                "has_webhook_url": bool(secrets.get("webhook_url")),
                "has_ingest_token": bool(secrets.get("ingest_token"))}
    legacy = Path(str((base_cfg or {}).get(
        "web_password_file", "~/.config/netmonitor/router-password"))).expanduser()
    try:
        has = legacy.exists() and legacy.stat().st_size > 0
    except OSError:
        has = False
    return {"has_password": bool(has), "source": "legacy" if has else "none",
            "has_snmp_community": bool(secrets.get("snmp_community")),
            "has_webhook_url": bool(secrets.get("webhook_url")),
            "has_ingest_token": bool(secrets.get("ingest_token"))}


def load_effective_router_cfg(base_cfg=None):
    """Config do roteador efetiva: defaults -> settings.json -> secrets.json/legado."""
    cfg = dict(base_cfg or {})
    settings_path, secrets_path = settings_paths()
    settings = _read_json_file(settings_path)
    secrets = decrypt_secrets()
    brand = settings.get("brand") or cfg.get("brand") or "auto"
    cfg["brand"] = brand if brand in BRANDS else "auto"
    for k in ("gateway_ip", "username", "web_enabled", "upnp_enabled", "http_enabled",
              "snmp_enabled", "router_interval_s", "webhook_enabled", "central_url", "residence_id"):
        if k in settings:
            cfg[k] = settings[k]
    cfg.setdefault("username", "admin")
    cfg["snmp_community"] = (secrets.get("snmp_community")
                             or cfg.get("snmp_community") or "")
    cfg["webhook_url"] = secrets.get("webhook_url") or ""
    cfg["ingest_token"] = secrets.get("ingest_token") or ""
    pw = secrets.get("web_password") or ""
    if not pw:
        legacy = Path(str(cfg.get("web_password_file",
                                   "~/.config/netmonitor/router-password"))).expanduser()
        try:
            if legacy.exists():
                pw = legacy.read_text(errors="replace").rstrip("\r\n")
        except OSError:
            pw = ""
    cfg["_web_password"] = pw
    return cfg


# ------------------------------------------------- segredos em repouso (AES-GCM)
def _gf128_mul(x, y):
    z = 0; v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ 0xE1000000000000000000000000000000 if v & 1 else v >> 1
    return z


def _gcm_crypt(key, nonce, data, decrypt=False, tag_in=None):
    w = _key_expansion(key)
    H = int.from_bytes(_aes_enc_block(b"\x00" * 16, w), "big")
    J0 = nonce + b"\x00\x00\x00\x01"

    def inc32(b):
        return b[:-4] + ((int.from_bytes(b[-4:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")

    ctr = inc32(J0)
    out = b""
    for i in range(0, len(data), 16):
        ks = _aes_enc_block(ctr, w)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        ctr = inc32(ctr)
    c = out if not decrypt else data
    padded = c + b"\x00" * ((-len(c)) % 16)
    lenblock = (0).to_bytes(8, "big") + (len(c) * 8).to_bytes(8, "big")
    y = 0
    for i in range(0, len(padded) + 16, 16):
        blk = (padded + lenblock)[i:i + 16]
        y = _gf128_mul(y ^ int.from_bytes(blk, "big"), H)
    tag = (y ^ int.from_bytes(_aes_enc_block(J0, w), "big")).to_bytes(16, "big")
    if decrypt:
        if tag_in is None or not _secrets.compare_digest(tag, tag_in):
            raise ValueError("tag GCM invalida (segredo corrompido ou chave trocada)")
        return out
    return out, tag


def _secrets_key():
    kp = BASE / "data" / ".secrets.key"
    try:
        if kp.exists():
            k = bytes.fromhex(kp.read_text().strip())
            if len(k) == 16:
                return k
    except Exception:  # noqa: BLE001
        pass
    kp.parent.mkdir(parents=True, exist_ok=True)
    key = _secrets.token_bytes(16)
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    os.chmod(kp, 0o600)
    return key


def encrypt_secrets(plain):
    """Cifra os segredos (AES-128-GCM, chave local separada em data/.secrets.key 0600)."""
    key = _secrets_key()
    items = {}
    for name, val in (plain or {}).items():
        if val is None or val == "":
            continue
        nonce = _secrets.token_bytes(12)
        ct, tag = _gcm_crypt(key, nonce, str(val).encode())
        items[name] = {"nonce": _b64.b64encode(nonce).decode(),
                       "ct": _b64.b64encode(ct + tag).decode()}
    return {"_v": 2, "items": items}


def decrypt_secrets():
    """Le data/secrets.json (v2 cifrado ou legado em claro). Nunca levanta."""
    _sp, secrets_path = settings_paths()
    raw = _read_json_file(secrets_path)
    if not isinstance(raw, dict):
        return {}
    if raw.get("_v") != 2:
        return dict(raw)
    try:
        key = _secrets_key()
        out = {}
        for name, item in (raw.get("items") or {}).items():
            nonce = _b64.b64decode(item["nonce"])
            blob = _b64.b64decode(item["ct"])
            out[name] = _gcm_crypt(key, nonce, blob[:-16], decrypt=True,
                                   tag_in=blob[-16:]).decode()
        return out
    except Exception:  # noqa: BLE001
        return {}


# ------------------------------------------------------------------ sonda
def probe_router(gw_ip, iface=None, cfg=None):
    cfg = cfg or {}
    brand = cfg.get("brand") or "auto"
    preset = BRANDS.get(brand, BRANDS["auto"])
    gw_ip = str(cfg.get("gateway_ip") or gw_ip)  # override do wizard, se houver
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    r = {"gateway_ip": gw_ip, "probed_at": now, "brand": brand}
    try:
        mac, vendor = gateway_mac(gw_ip, iface)
        r["mac"] = mac; r["vendor"] = vendor
    except Exception as e:  # noqa: BLE001
        r["mac_error"] = str(e)
    if brand == "none":
        r["skipped"] = "sonda ao roteador desativada na configuracao"
        return r
    if cfg.get("http_enabled", True):
        try:
            r["http"] = http_probe(gw_ip, timeout=float(cfg.get("http_timeout_s", 3)))
        except Exception as e:  # noqa: BLE001
            r["http"] = {"error": f"{type(e).__name__}: {e}"}
    if cfg.get("upnp_enabled", True):
        try:
            r["upnp"] = upnp_probe(gw_ip, timeout=float(cfg.get("upnp_timeout_s", 3)))
        except Exception as e:  # noqa: BLE001
            r["upnp"] = {"found": False, "error": f"{type(e).__name__}: {e}"}
    # SNMP so com acesso concedido: o admin habilita no roteador e configura
    # a comunidade somente-leitura aqui. Sem isso, nem tentamos (nada de
    # sondar com comunidade padrao - isso sim pareceria varredura).
    if cfg.get("snmp_enabled", False) and str(cfg.get("snmp_community", "")).strip():
        try:
            r["snmp"] = snmp_probe(gw_ip, community=str(cfg.get("snmp_community")),
                                   timeout=float(cfg.get("snmp_timeout_s", 1.5)))
        except Exception as e:  # noqa: BLE001
            r["snmp"] = {"error": f"{type(e).__name__}: {e}"}
    elif cfg.get("snmp_enabled", False):
        r["snmp"] = {"skipped": "snmp_community vazia: configure a comunidade somente-leitura concedida pelo admin"}
    if cfg.get("web_enabled", True):
        if preset.get("web_client") != "su":
            r["web"] = {"skipped": f"cliente web nao implementado para '{preset['label']}' (UPnP/SNMP continuam ativos)"}
        else:
            password = str(cfg.get("_web_password") or "")
            if not password:
                pw_path = Path(str(cfg.get("web_password_file",
                                            "~/.config/netmonitor/router-password"))).expanduser()
                try:
                    if pw_path.exists() and pw_path.stat().st_size > 0:
                        password = pw_path.read_text(errors="replace").rstrip("\r\n")
                except OSError:
                    password = ""
            try:
                if password:
                    wp = web_probe(gw_ip, password)
                    full = wp.pop("syslog_txt", None)  # texto completo so no snapshot
                    r["web"] = wp
                    if full:
                        r["_syslog_txt_full"] = full
                else:
                    r["web"] = {"skipped": "sem senha do roteador salva (configure no assistente)"}
            except Exception as e:  # noqa: BLE001
                r["web"] = {"error": f"{type(e).__name__}: {e}"}
    return r


def add_router_deltas(prev, cur, prev_dt, cur_dt):
    """Taxas (Mbps) e deltas de erro entre sondas consecutivas do roteador."""
    if not prev or not cur or not prev_dt or not cur_dt:
        return cur
    dt = (cur_dt - prev_dt).total_seconds()
    if dt <= 0:
        return cur
    up = cur.get("upnp") or {}
    pup = prev.get("upnp") or {}
    if up.get("total_bytes_received") is not None and pup.get("total_bytes_received") is not None:
        d = up["total_bytes_received"] - pup["total_bytes_received"]
        if d >= 0:
            up["rx_mbps_since_prev"] = round(d * 8 / dt / 1e6, 3)
    if up.get("total_bytes_sent") is not None and pup.get("total_bytes_sent") is not None:
        d = up["total_bytes_sent"] - pup["total_bytes_sent"]
        if d >= 0:
            up["tx_mbps_since_prev"] = round(d * 8 / dt / 1e6, 3)
    if isinstance(up.get("uptime_s"), int) and isinstance(pup.get("uptime_s"), int) \
            and up["uptime_s"] < pup["uptime_s"] - dt - 60:
        up["reboot_detected"] = True
    sn = cur.get("snmp") or {}
    psn = prev.get("snmp") or {}
    if isinstance(psn.get("uptime_s"), int) and isinstance(sn.get("uptime_s"), int) \
            and sn["uptime_s"] < psn["uptime_s"] - dt - 60:
        sn["reboot_detected"] = True
    prev_by_idx = {(i.get("idx")): i for i in (psn.get("interfaces") or [])}
    for iface in sn.get("interfaces") or []:
        p = prev_by_idx.get(iface.get("idx"))
        if not p:
            continue
        for a, b in (("in_octets", "in_mbps"), ("out_octets", "out_mbps")):
            if isinstance(iface.get(a), int) and isinstance(p.get(a), int):
                d = iface[a] - p[a]
                if d >= 0:
                    iface[b] = round(d * 8 / dt / 1e6, 3)
        for a in ("in_errors", "out_errors"):
            if isinstance(iface.get(a), int) and isinstance(p.get(a), int):
                iface[a + "_delta"] = iface[a] - p[a] if iface[a] >= p[a] else None
    return cur


if __name__ == "__main__":
    import sys
    gw = sys.argv[1] if len(sys.argv) > 1 else "192.168.3.1"
    out = probe_router(gw)
    print(json.dumps(out, indent=2, ensure_ascii=False)[:6000])
