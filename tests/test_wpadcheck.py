import argparse

from wpadcheck import _dns as dns
from wpadcheck import _gpo as gpo
from wpadcheck import _http as http
from wpadcheck import cli

PAC = b'function FindProxyForURL(url, host) { if (isPlainHostName(host)) return "DIRECT"; return "PROXY proxy01.corp.local:3128; DIRECT"; }'


def args(**kw):
    a = argparse.Namespace(timeout=0.1, no_fetch=False, web_ports=[80], user=None, password=None, domain="", hashes=None,
                           anonymous_sysvol=False, no_ldap=False, smb_port=445, dns_domain="", dns_server=[])
    a.__dict__.update(kw)
    return a


def test_wpad_names_devolution():
    assert cli.wpad_names("eu.sales.corp.local") == ["wpad.eu.sales.corp.local", "wpad.sales.corp.local", "wpad.corp.local"]
    assert cli.wpad_names("corp.local") == ["wpad.corp.local"]
    assert cli.wpad_names("CORP.LOCAL.") == ["wpad.corp.local"] and cli.wpad_names("") == []


def test_parse_pac():
    p = cli.parse_pac(PAC.decode())
    assert p["is_pac"] and p["direct"] and p["proxies"] == ["proxy01.corp.local:3128"]
    assert not cli.parse_pac("<html>")["is_pac"]
    assert cli.parse_pac('FindProxyForURL(){return "SOCKS5 10.0.0.9:1080; HTTPS px:443"}')["proxies"] == ["10.0.0.9:1080", "px:443"]


def answer(name, addrs=(), rcode=0):
    m = dns.Message(1, 0x8180 | rcode, [(name, 1, 1)])
    m.answers = [dns.RR(name, dns.A, 1, 60, a) for a in addrs]
    return m


def fake_dns(monkeypatch, table, pac=None):
    monkeypatch.setattr(cli.dns, "resolve", lambda server, name, qtype, timeout: table.get(name) if server != "down" else None)

    def req(host, port, path, method="GET", headers=None, body=b"", tls=False, timeout=3, limit=0, vhost=""):
        if pac and host in pac and path == "/wpad.dat":
            return http.Response(200, "OK", [], pac[host])
        return http.Response(404, "", [], b"")
    monkeypatch.setattr(cli.http, "request", req)


def test_no_record(monkeypatch):
    fake_dns(monkeypatch, {"wpad.corp.local": answer("wpad.corp.local", rcode=3)})
    rows, findings = cli.dns_check("10.0.0.10", "corp.local", args())
    assert rows[0]["result"] == "NXDOMAIN" and [(f.check, f.severity) for f in findings] == [("wpad-not-in-dns", "medium")]


def test_record_serving_pac(monkeypatch):
    fake_dns(monkeypatch, {"wpad.corp.local": answer("wpad.corp.local", ["10.0.0.41"])}, {"10.0.0.41": PAC})
    rows, findings = cli.dns_check("10.0.0.10", "corp.local", args())
    assert rows[0]["pac"] == "http://wpad.corp.local/wpad.dat" and rows[0]["proxies"] == "proxy01.corp.local:3128"
    assert [(f.check, f.severity) for f in findings] == [("wpad-dns-pac", "low")]


def test_dangling_record(monkeypatch):
    fake_dns(monkeypatch, {"wpad.corp.local": answer("wpad.corp.local", ["10.0.0.99"])})
    _, findings = cli.dns_check("10.0.0.10", "corp.local", args())
    assert [(f.check, f.severity) for f in findings] == [("wpad-dns-dangling", "medium")]


def test_record_found_at_parent_level(monkeypatch):
    fake_dns(monkeypatch, {"wpad.eu.corp.local": answer("wpad.eu.corp.local", rcode=3),
                           "wpad.corp.local": answer("wpad.corp.local", ["10.0.0.41"])}, {"10.0.0.41": PAC})
    rows, findings = cli.dns_check("10.0.0.10", "eu.corp.local", args())
    assert [r["name"] for r in rows] == ["wpad.eu.corp.local", "wpad.corp.local"] and findings[0].check == "wpad-dns-pac"


def test_no_fetch(monkeypatch):
    fake_dns(monkeypatch, {"wpad.corp.local": answer("wpad.corp.local", ["10.0.0.41"])})
    rows, findings = cli.dns_check("10.0.0.10", "corp.local", args(no_fetch=True))
    assert rows[0]["result"] == "10.0.0.41" and findings == []


def test_dns_server_down(monkeypatch):
    fake_dns(monkeypatch, {})
    assert cli.dns_check("down", "corp.local", args()) is None


def test_web_check(monkeypatch):
    fake_dns(monkeypatch, {}, {"10.0.0.41": PAC})
    rows, findings = cli.web_check("10.0.0.41", args())
    assert rows[0]["pac"] == "http://10.0.0.41/wpad.dat" and findings[0].check == "wpad-pac-server"
    assert cli.web_check("10.0.0.42", args()) is None


def test_discover_domain_from_args():
    assert cli.discover_domain([], args(dns_domain="x.local")) == "x.local"
    assert cli.discover_domain([], args(domain="corp.local")) == "corp.local"


# --- policy ---------------------------------------------------------------------------------------------------------------

WINHTTP = "Software\\Policies\\Microsoft\\Windows\\WinHttp"
XML = (b'<?xml version="1.0" encoding="utf-8"?><RegistrySettings><Collection name="x"><Registry name="DisableWpad" disabled="%s">'
       b'<Properties action="%s" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\\Policies\\Microsoft\\Windows\\WinHttp" name="DisableWpad" '
       b'type="REG_DWORD" value="00000001"/></Registry></Collection></RegistrySettings>')


def run_policy(monkeypatch, pols, info=None):
    monkeypatch.setattr(cli.gpo, "read_policies", lambda h, a: pols)
    monkeypatch.setattr(cli.gpo, "ldap_info", lambda h, a: info or {})
    return cli.policy_check("10.0.0.10", args(user="alice"))


def test_prefs_registry_parser():
    e = gpo.parse_prefs_registry(XML % (b"0", b"U"))
    assert len(e) == 1 and e[0].name == "DisableWpad" and e[0].int_value() == 1 and e[0].key.endswith("WinHttp")
    assert gpo.parse_prefs_registry(b"not xml") == []
    assert gpo.parse_prefs_registry('<RegistrySettings/>'.encode("utf-16")) == []


def test_policy_from_preferences(monkeypatch):
    p = gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(XML % (b"0", b"U")))
    rows, findings = run_policy(monkeypatch, [p], {"{A}": {"name": "Proxy", "flags": 0, "links": ["DC=corp,DC=local"]}})
    assert rows[0]["result"] == "DisableWpad=1" and rows[0]["applies"] is True and findings == []


def test_policy_from_registry_pol(monkeypatch):
    p = gpo.Policy("{A}", machine=gpo.parse_pol(gpo.build_pol([(WINHTTP, "DisableWpad", gpo.REG_DWORD, 1)])))
    _, findings = run_policy(monkeypatch, [p])
    assert findings == []


def test_disabled_or_deleting_items_do_not_count(monkeypatch):
    for xml in (XML % (b"1", b"U"), XML % (b"0", b"D")):
        _, findings = run_policy(monkeypatch, [gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(xml))])
        assert [f.check for f in findings] == ["wpad-not-disabled-by-gpo"]


def test_unlinked_gpo_does_not_count(monkeypatch):
    p = gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(XML % (b"0", b"U")))
    rows, findings = run_policy(monkeypatch, [p], {"{A}": {"name": "Draft", "flags": 0, "links": []}})
    assert rows[0]["applies"] is False and findings[0].check == "wpad-not-disabled-by-gpo"


def test_policy_sysvol_unreadable(monkeypatch):
    assert run_policy(monkeypatch, None) is None
