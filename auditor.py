"""Wi-Fi & Network Auditor — All In One module #67.

REAL testing tool for YOUR OWN network (authorized testing only):
  * Wi-Fi scan (termux-wifi-scaninfo / iwlist / nmcli) with weak-
    encryption flags (open / WEP / WPA1 / WPS).
  * Device discovery on your own private subnet (TCP probe).
  * Port scanner + banner grab for ONE private/loopback target.
  * Security score + plain fixes.

Hard limit in code: public targets are REFUSED. Only private
(10/8, 172.16/12, 192.168/16), link-local and loopback addresses
can be scanned. No deauth, no handshake capture, no cracking.

CLI:
  python auditor.py wifi
  python auditor.py scan
  python auditor.py ports 192.168.1.1
  python auditor.py ports 192.168.1.1 1-1024
  python auditor.py report
"""
import html
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8965
HOST = "127.0.0.1"

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 554: "RTSP", 631: "IPP",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5000: "UPnP/HTTP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-alt", 8080: "HTTP-proxy",
    8443: "HTTPS-alt", 8888: "HTTP-alt", 9100: "Printer",
    27017: "MongoDB", 62078: "iPhone-sync",
}
RISKY_PORTS = {21: "FTP (plain text)", 23: "Telnet (plain text)",
               139: "NetBIOS", 445: "SMB", 3389: "RDP",
               5900: "VNC", 6379: "Redis", 27017: "MongoDB"}

_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_private_ip(text):
    try:
        ip = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS)


def validate_target(target):
    """Return (ip_str, None) or (None, error). Private/loopback only."""
    target = str(target or "").strip()
    if not target:
        return None, "Target dao (nijer device-er IP, jemon 192.168.1.1)."
    try:
        ip = ipaddress.ip_address(target)
        resolved = str(ip)
    except ValueError:
        try:
            resolved = socket.gethostbyname(target)
        except OSError:
            return None, "Host khuje pelam na: %s" % target
    if not is_private_ip(resolved):
        return None, ("REFUSED: %s public IP. Ei tool shudhu nijer "
                      "private network / localhost scan kore "
                      "(192.168.x.x, 10.x.x.x, 172.16-31.x.x, "
                      "127.0.0.1)." % resolved)
    return resolved, None


# ---------------- Wi-Fi scan ----------------

def channel_from_freq(mhz):
    try:
        mhz = int(mhz)
    except (TypeError, ValueError):
        return None
    if 2412 <= mhz <= 2484:
        return 14 if mhz == 2484 else (mhz - 2412) // 5 + 1
    if 5000 <= mhz <= 5900:
        return (mhz - 5000) // 5
    if 5955 <= mhz <= 7115:
        return (mhz - 5955) // 5 + 1
    return None


def flag_encryption(capabilities):
    """Return (level, flags list). level: good/ok/weak/critical/unknown."""
    cap = str(capabilities or "").upper()
    flags = []
    if not cap or cap in ("[ESS]", "ESS", "--", "NONE"):
        return "critical", ["OPEN network — password nai!"]
    if "WEP" in cap:
        flags.append("WEP — purono, minute-e bhanga jay")
        return "critical", flags
    if "WPS" in cap:
        flags.append("WPS on — PIN attack-er risk, off koro")
    if "WPA3" in cap or "SAE" in cap:
        return ("ok" if flags else "good"), flags
    if "WPA2" in cap or "RSN" in cap:
        if "TKIP" in cap and "CCMP" not in cap and "AES" not in cap:
            flags.append("WPA2-TKIP — AES/CCMP te bodlao")
            return "weak", flags
        return ("ok" if flags else "good"), flags
    if "WPA" in cap:
        flags.append("WPA (v1) — purono, WPA2-AES/WPA3 te jao")
        return "weak", flags
    return "unknown", flags


def _run(cmd, timeout=20):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout)
        return out.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def wifi_scan():
    """Return (networks list, source str, error str or None)."""
    nets = []
    if shutil.which("termux-wifi-scaninfo"):
        raw = _run(["termux-wifi-scaninfo"])
        try:
            data = json.loads(raw)
        except ValueError:
            data = []
        for n in data if isinstance(data, list) else []:
            cap = n.get("capabilities") or n.get("security") or ""
            level, flags = flag_encryption(cap) if cap else ("unknown", [])
            freq = n.get("frequency_mhz") or n.get("frequency")
            nets.append({
                "ssid": n.get("ssid") or "(hidden)",
                "bssid": n.get("bssid") or "",
                "signal_dbm": n.get("rssi"),
                "frequency_mhz": freq,
                "channel": channel_from_freq(freq),
                "encryption": cap or "unknown (Termux:API dey na)",
                "level": level, "flags": flags})
        if nets:
            return nets, "termux-wifi-scaninfo", None
    if shutil.which("nmcli"):
        raw = _run(["nmcli", "-t", "-f",
                    "SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY",
                    "dev", "wifi", "list"])
        for line in raw.splitlines():
            parts = re.split(r"(?<!\\):", line)
            if len(parts) < 6:
                continue
            ssid, bssid, signal, chan, freq, sec = [
                p.replace("\\:", ":") for p in parts[:6]]
            level, flags = flag_encryption(sec)
            try:
                dbm = int(signal) // 2 - 100
            except ValueError:
                dbm = None
            nets.append({"ssid": ssid or "(hidden)", "bssid": bssid,
                         "signal_dbm": dbm,
                         "frequency_mhz": freq, "channel": chan,
                         "encryption": sec or "OPEN",
                         "level": level, "flags": flags})
        if nets:
            return nets, "nmcli", None
    if shutil.which("iwlist"):
        raw = _run(["iwlist", "scan"], timeout=30)
        cur = None
        for line in raw.splitlines():
            line = line.strip()
            m = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", line)
            if m:
                if cur:
                    nets.append(cur)
                cur = {"ssid": "(hidden)", "bssid": m.group(1),
                       "signal_dbm": None, "frequency_mhz": None,
                       "channel": None, "encryption": "",
                       "level": "unknown", "flags": []}
            elif cur is not None:
                m = re.search(r'ESSID:"([^"]*)"', line)
                if m and m.group(1):
                    cur["ssid"] = m.group(1)
                m = re.search(r"Signal level=(-?\d+)", line)
                if m:
                    cur["signal_dbm"] = int(m.group(1))
                m = re.search(r"Channel[: ](\d+)", line)
                if m:
                    cur["channel"] = int(m.group(1))
                m = re.search(r"Frequency:([\d.]+) GHz", line)
                if m:
                    cur["frequency_mhz"] = int(float(m.group(1)) * 1000)
                if "Encryption key:off" in line:
                    cur["encryption"] = "OPEN"
                for tag in ("WPA2", "WPA", "WEP", "WPS"):
                    if tag in line and tag not in cur["encryption"]:
                        cur["encryption"] += (" " if cur["encryption"]
                                              else "") + tag
        if cur:
            nets.append(cur)
        for n in nets:
            n["level"], n["flags"] = flag_encryption(n["encryption"])
        if nets:
            return nets, "iwlist", None
    return [], None, ("Wi-Fi scan-er tool nai. Termux-e chalao:\n"
                      "  pkg install termux-api\n"
                      "ar Play Store/F-Droid theke Termux:API app-ta "
                      "install kore location permission dao. "
                      "Tarpor abar wifi scan chalao.")


# ---------------- Network / ports ----------------

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.1.1", 80))
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None
    finally:
        s.close()


def _tcp_open(ip, port, timeout=0.4):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def banner_grab(ip, port, timeout=1.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8000, 8080, 8888, 5000):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n"
                          % ip.encode())
            data = s.recv(200)
            text = data.decode("utf-8", "replace").strip()
            return re.sub(r"\s+", " ", text)[:120]
    except OSError:
        return ""


def port_scan(target, ports=None, banner=True, timeout=0.4):
    ip, err = validate_target(target)
    if err:
        return {"error": err}
    ports = list(ports) if ports else sorted(COMMON_PORTS)
    open_ports = []
    with ThreadPoolExecutor(max_workers=64) as ex:
        results = list(ex.map(lambda p: (p, _tcp_open(ip, p, timeout)),
                              ports))
    for port, is_open in results:
        if is_open:
            open_ports.append({
                "port": port,
                "service": COMMON_PORTS.get(port, "unknown"),
                "risk": RISKY_PORTS.get(port, ""),
                "banner": banner_grab(ip, port) if banner else ""})
    return {"target": target, "ip": ip, "scanned": len(ports),
            "open": open_ports}


def parse_port_range(text):
    text = str(text or "").strip()
    if not text:
        return sorted(COMMON_PORTS), None
    m = re.fullmatch(r"(\d{1,5})-(\d{1,5})", text)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if not (1 <= lo <= hi <= 65535) or hi - lo > 4095:
            return None, "Range 1-65535, sorbochcho 4096 port."
        return list(range(lo, hi + 1)), None
    try:
        ports = sorted({int(p) for p in text.split(",") if p.strip()})
    except ValueError:
        return None, "Port bujhlam na. Example: 22,80,443 ba 1-1024"
    if not ports or ports[0] < 1 or ports[-1] > 65535:
        return None, "Port 1-65535 hote hobe."
    return ports, None


def device_discovery(subnet=None):
    """Probe own /24 (private only). Returns dict."""
    me = local_ip()
    if subnet:
        try:
            net = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            return {"error": "Subnet bujhlam na: %s" % subnet}
        if net.num_addresses > 256 or not is_private_ip(
                str(net.network_address)):
            return {"error": "REFUSED: shudhu nijer private /24 "
                             "(jemon 192.168.1.0/24)."}
        hosts = [str(h) for h in net.hosts()]
    elif me and is_private_ip(me):
        base = me.rsplit(".", 1)[0]
        hosts = ["%s.%d" % (base, i) for i in range(1, 255)]
    else:
        return {"error": "Local private IP pelam na (%s). Wi-Fi-te "
                         "connect kore abar chalao." % me}
    probe = [80, 443, 22, 53, 8080, 445, 139, 3389, 5900, 8000,
             8443, 62078]

    def check(ip):
        found = [p for p in probe if _tcp_open(ip, p, 0.3)]
        return ip, found

    devices = []
    with ThreadPoolExecutor(max_workers=96) as ex:
        for ip, found in ex.map(check, hosts):
            if found or ip == me:
                devices.append({
                    "ip": ip, "me": ip == me,
                    "open_ports": [{"port": p,
                                    "service": COMMON_PORTS.get(p, "?")}
                                   for p in found]})
    devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
    return {"my_ip": me, "scanned": len(hosts), "devices": devices}


# ---------------- Report ----------------

def security_report(wifi=None, devices=None):
    score = 100
    findings, fixes = [], []
    for n in wifi or []:
        if n["level"] == "critical":
            score -= 35
            findings.append("%s: %s" % (n["ssid"],
                                        "; ".join(n["flags"])))
        elif n["level"] == "weak":
            score -= 18
            findings.append("%s: %s" % (n["ssid"],
                                        "; ".join(n["flags"])))
        elif n["flags"]:
            score -= 8
            findings.append("%s: %s" % (n["ssid"],
                                        "; ".join(n["flags"])))
    risky = 0
    for d in devices or []:
        for p in d.get("open_ports", []):
            if p["port"] in RISKY_PORTS:
                risky += 1
                findings.append("%s port %d %s open" % (
                    d["ip"], p["port"], RISKY_PORTS[p["port"]]))
    score -= min(risky * 7, 35)
    score = max(score, 0)
    fixes = [
        "Router-er default admin password bodlao (admin/admin na).",
        "WPS off koro.",
        "Wi-Fi security WPA3, na hole WPA2-AES (TKIP/WEP na).",
        "Wi-Fi password lomba rakho (12+ character, onno jaygay use na).",
        "Router firmware update koro.",
        "Guest-der jonno alada guest network, main network-e na.",
        "Dorkar na hole Telnet/FTP/RDP/VNC/SMB bondho rakho.",
    ]
    grade = ("Bhalo" if score >= 85 else "Motamuti" if score >= 65
             else "Durbol" if score >= 40 else "Bipodjonok")
    return {"score": score, "grade": grade,
            "findings": findings, "fixes": fixes}


# ---------------- Web UI ----------------

_server = None
_thread = None
_lock = threading.Lock()


def _json(handler, obj):
    body = json.dumps(obj, ensure_ascii=False).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/api/wifi":
            nets, source, err = wifi_scan()
            return _json(self, {"networks": nets, "source": source,
                                "error": err})
        if u.path == "/api/devices":
            return _json(self, device_discovery(
                (q.get("subnet") or [None])[0]))
        if u.path == "/api/ports":
            ports, err = parse_port_range((q.get("range") or [""])[0])
            if err:
                return _json(self, {"error": err})
            return _json(self, port_scan(
                (q.get("target") or [""])[0], ports))
        if u.path == "/api/report":
            nets, source, werr = wifi_scan()
            dev = device_discovery()
            rep = security_report(nets, dev.get("devices"))
            rep.update({"wifi_error": werr, "networks": len(nets),
                        "devices": len(dev.get("devices", [])),
                        "device_error": dev.get("error")})
            return _json(self, rep)
        body = _ui_page().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _ui_page():
    return """<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Wi-Fi &amp; Network Auditor</title>
<body style="font-family:sans-serif;background:#101418;color:#eee;
margin:16px;max-width:760px">
<h2>📡 Wi-Fi &amp; Network Auditor</h2>
<p>Nijer network-er real test. Public IP scan hobe na — code-ei block.</p>
<p>
<button onclick="go('/api/wifi')">Wi-Fi Scan</button>
<button onclick="go('/api/devices')">Device Discovery</button>
<button onclick="go('/api/report')">Security Report</button>
</p>
<p><input id=t placeholder="192.168.1.1" style="font-size:17px">
<input id=r placeholder="1-1024 (optional)" style="font-size:17px">
<button onclick="go('/api/ports?target='+encodeURIComponent(
document.getElementById('t').value)+'&range='+encodeURIComponent(
document.getElementById('r').value))">Port Scan</button></p>
<pre id=out style="white-space:pre-wrap;background:#1a2129;
padding:12px;border-radius:8px">Button chap dao…</pre>
<script>
function go(u){var o=document.getElementById('out');
o.textContent='Scanning… (ektu somoy lagbe)';
fetch(u).then(r=>r.json()).then(j=>{
o.textContent=JSON.stringify(j,null,2)})
.catch(e=>o.textContent='Error: '+e)}
</script></body>"""


def start():
    global _server, _thread
    with _lock:
        if _server is not None:
            return True
        _server = ThreadingHTTPServer((HOST, PORT), Handler)
        _thread = threading.Thread(target=_server.serve_forever,
                                   daemon=True)
        _thread.start()
        return True


def stop():
    global _server, _thread
    with _lock:
        if _server is not None:
            _server.shutdown()
            _server.server_close()
            _server = None
            _thread = None
        return True


def is_running():
    return _server is not None


def page():
    return """<h2>📡 Wi-Fi &amp; Network Auditor</h2>
<p>Real testing tool — nijer Wi-Fi scan (open/WEP/WPA/WPS flag),
nijer subnet-e device discovery, private target-e port scan +
banner, security score + fix. Public IP code-ei refused.</p>
<p>Termux-e Wi-Fi scan-er jonno: <code>pkg install termux-api</code>
+ Termux:API app + location permission.</p>
<p>CLI: <code>python auditor.py wifi|scan|report</code>
ba <code>... ports 192.168.1.1</code></p>
<p><a href="http://127.0.0.1:%d/" target="_blank">Open Auditor</a></p>
""" % PORT


MODULE = {
    "id": "netauditor",
    "name": "Wi-Fi & Network Auditor",
    "icon": "📡",
    "description": "Real own-network testing: Wi-Fi scan + weak-"
                   "encryption flags, device discovery, private-only "
                   "port scan, security score.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}


# ---------------- CLI ----------------

def _print_wifi():
    nets, source, err = wifi_scan()
    if err:
        print(err)
        return 1
    print("Source: %s | %d network" % (source, len(nets)))
    for n in sorted(nets, key=lambda x: -(x["signal_dbm"] or -999)):
        print("%-28s %5s dBm ch=%-4s %-22s %s %s" % (
            n["ssid"][:28], n["signal_dbm"], n["channel"],
            str(n["encryption"])[:22], n["bssid"],
            ("⚠ " + "; ".join(n["flags"])) if n["flags"] else ""))
    return 0


def _print_devices():
    dev = device_discovery()
    if dev.get("error"):
        print(dev["error"])
        return 1
    print("My IP: %s | scanned %d | alive %d" % (
        dev["my_ip"], dev["scanned"], len(dev["devices"])))
    for d in dev["devices"]:
        ports = ", ".join("%d/%s" % (p["port"], p["service"])
                          for p in d["open_ports"]) or "-"
        print("%-16s %s ports: %s" % (
            d["ip"], "(ami)" if d["me"] else "     ", ports))
    return 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "help"
    if cmd == "wifi":
        return _print_wifi()
    if cmd == "scan":
        return _print_devices()
    if cmd == "ports":
        if len(argv) < 3:
            print("Use: module.py ports 192.168.1.1 [1-1024]")
            return 2
        ports, err = parse_port_range(argv[3] if len(argv) > 3 else "")
        if err:
            print(err)
            return 2
        res = port_scan(argv[2], ports)
        if res.get("error"):
            print(res["error"])
            return 1
        print("%s (%s): %d port scanned, %d open" % (
            res["target"], res["ip"], res["scanned"], len(res["open"])))
        for p in res["open"]:
            print("  %5d %-12s %s %s" % (
                p["port"], p["service"],
                ("⚠ " + p["risk"]) if p["risk"] else "", p["banner"]))
        return 0
    if cmd == "report":
        nets, source, werr = wifi_scan()
        dev = device_discovery()
        rep = security_report(nets, dev.get("devices"))
        print("Score: %d/100 (%s)" % (rep["score"], rep["grade"]))
        if werr:
            print("Wi-Fi:", werr)
        if dev.get("error"):
            print("Devices:", dev["error"])
        for f in rep["findings"]:
            print("  ⚠", f)
        print("Fix:")
        for f in rep["fixes"]:
            print("  -", f)
        return 0
    if cmd == "serve":
        start()
        print("Auditor: http://127.0.0.1:%d/  (Ctrl+C stop)" % PORT)
        try:
            _thread.join()
        except KeyboardInterrupt:
            stop()
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
