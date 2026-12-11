"""Tests: python test_auditor.py"""
import importlib.util
import pathlib
import socket
import threading

spec = importlib.util.spec_from_file_location(
    "netauditor", pathlib.Path(__file__).with_name("auditor.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

fails = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


# Target validation: private ok, public refused
check("192.168 ok", m.validate_target("192.168.1.1")[0] == "192.168.1.1")
check("10.x ok", m.validate_target("10.0.0.5")[0] == "10.0.0.5")
check("172.16 ok", m.validate_target("172.16.0.1")[0] is not None)
check("172.32 public refused", m.validate_target("172.32.0.1")[0] is None)
check("8.8.8.8 refused", m.validate_target("8.8.8.8")[0] is None)
check("1.1.1.1 refused", m.validate_target("1.1.1.1")[0] is None)
check("localhost ok", m.validate_target("127.0.0.1")[0] == "127.0.0.1")
check("empty refused", m.validate_target("")[0] is None)
check("port_scan public refused",
      "error" in m.port_scan("8.8.8.8", [53]))
check("discovery public subnet refused",
      "error" in m.device_discovery("8.8.8.0/24"))

# Encryption flagging
check("open critical", m.flag_encryption("")[0] == "critical")
check("WEP critical", m.flag_encryption("[WEP][ESS]")[0] == "critical")
check("WPA1 weak", m.flag_encryption("[WPA-PSK-TKIP]")[0] == "weak")
check("WPA2 good", m.flag_encryption("[WPA2-PSK-CCMP]")[0] == "good")
check("WPA3 good", m.flag_encryption("[WPA3-SAE]")[0] == "good")
lvl, flags = m.flag_encryption("[WPA2-PSK-CCMP][WPS]")
check("WPS flagged", lvl == "ok" and any("WPS" in f for f in flags))

# Channel + range parsing
check("ch1", m.channel_from_freq(2412) == 1)
check("ch6", m.channel_from_freq(2437) == 6)
check("ch36", m.channel_from_freq(5180) == 36)
check("range ok", m.parse_port_range("1-10")[0] == list(range(1, 11)))
check("range too big refused", m.parse_port_range("1-9999")[0] is None)
check("list ok", m.parse_port_range("22,80")[0] == [22, 80])

# Report scoring
good = m.security_report(
    [{"ssid": "Home", "level": "good", "flags": []}], [])
check("clean score 100", good["score"] == 100)
bad = m.security_report(
    [{"ssid": "Open", "level": "critical", "flags": ["OPEN"]}],
    [{"ip": "192.168.1.5", "open_ports": [{"port": 23}]}])
check("bad score lower", bad["score"] < 65 and bad["findings"])

# Live localhost port scan against a real listening socket
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(5)
live_port = srv.getsockname()[1]
threading.Thread(target=lambda: [srv.accept() for _ in range(3)],
                 daemon=True).start()
res = m.port_scan("127.0.0.1", [live_port, 1])
check("live port found",
      any(p["port"] == live_port for p in res["open"]))
srv.close()

# Module contract
check("MODULE keys", all(k in m.MODULE for k in
      ("id", "name", "icon", "description", "start", "stop",
       "is_running", "page")))
check("page html", "Auditor" in m.page())

print("\n%d failed" % len(fails))
raise SystemExit(1 if fails else 0)
