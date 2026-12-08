"""WPADCheck — Web Proxy Auto-Discovery: does wpad.<domain> resolve in DNS (and to what), which hosts serve wpad.dat and
what the PAC file says, whether the WPAD lookup falls through to LLMNR / NBT-NS, and whether Group Policy disables
WPAD on the clients."""
from __future__ import annotations

import argparse
import asyncio
import functools
import re
import ssl

from . import __version__
from . import _core as core
from . import _dns as dns
from . import _gpo as gpo
from . import _http as http

PAC_PATHS = ("/wpad.dat", "/proxy.pac")


def wpad_names(domain: str) -> list:
    """Devolution as Windows does it: wpad.<each parent> down to two labels."""
    labels = [x for x in domain.lower().strip(".").split(".") if x]
    return ["wpad." + ".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))] if labels else []


def parse_pac(text: str) -> dict:
    proxies = sorted(set(m.group(2).strip() for m in re.finditer(r"\b(PROXY|HTTPS|SOCKS5?|HTTP)\s+([A-Za-z0-9_.\-\[\]:]+)", text)))
    return {"is_pac": "FindProxyForURL" in text, "proxies": proxies, "direct": "DIRECT" in text, "size": len(text)}


def fetch_pac(host: str, port: int, vhost: str, timeout: float):
    for path in PAC_PATHS:
        try:
            r = http.request(host, port, path, "GET", {}, b"", port == 443, timeout, limit=65536, vhost=vhost)
        except (OSError, ssl.SSLError, ValueError) as e:
            core.debug("%s:%d%s: %s" % (host, port, path, e))
            return None
        if r.status == 200:
            p = parse_pac(r.text)
            if p["is_pac"]:
                return dict(p, path=path, url="http%s://%s%s%s" % ("s" if port == 443 else "", vhost or host,
                                                                       "" if port in (80, 443) else ":%d" % port, path))
    return None


def discover_domain(hosts: list, args) -> str:
    if args.dns_domain:
        return args.dns_domain
    if args.domain and "." in args.domain:
        return args.domain
    from . import _ldap as L
    for h in hosts[:8]:
        try:
            c = L.connect(h, L.Creds(), args.timeout)
            try:
                nc = c.rootdse(["defaultNamingContext"]).get("defaultNamingContext")
            finally:
                c.close()
            if nc:
                return L.dn_to_domain(nc)
        except Exception as e:  # noqa: BLE001 - any failure means "try the next host"
            core.debug("%s: rootDSE: %s" % (h, e))
    return ""


def dns_check(server: str, domain: str, args) -> tuple[list, list] | None:
    rows, findings, answered = [], [], False
    for name in wpad_names(domain):
        m = dns.resolve(server, name, dns.A, args.timeout)
        if not m:
            continue
        answered = True
        addrs = [r.data for r in m.answers if r.type == dns.A]
        cnames = [r.data for r in m.answers if r.type == dns.CNAME]
        row = {"kind": "dns", "host": server, "name": name, "result": ", ".join(addrs + cnames) or m.rcode_name, "pac": "", "proxies": ""}
        rows.append(row)
        if not addrs:
            continue
        pac = None if args.no_fetch else fetch_pac(addrs[0], 80, name, args.timeout)
        if pac:
            row["pac"], row["proxies"] = pac["url"], ", ".join(pac["proxies"]) or ("DIRECT" if pac["direct"] else "")
            findings.append(core.Finding(server, 53, "wpad-dns-pac", "%s serves a PAC file over HTTP" % name, "low",
                                         "%s resolves to %s and serves %s (proxies: %s). Clients with 'Automatically detect settings' "
                                         "use it; it is fetched over plain HTTP, so anyone who can intercept that request decides the "
                                         "browser proxy." % (name, addrs[0], pac["url"], row["proxies"] or "none"),
                                         {"name": name, "addresses": addrs, "pac": pac},
                                         "Keep the record if WPAD is intended; otherwise configure the proxy by policy and disable WPAD."))
        elif not args.no_fetch:
            findings.append(core.Finding(server, 53, "wpad-dns-dangling", "%s resolves but serves no PAC file" % name, "medium",
                                         "%s resolves to %s, which does not serve wpad.dat. If that address can be taken over (stale "
                                         "record, DHCP pool, decommissioned host), its new owner becomes the proxy of every client that "
                                         "auto-detects settings." % (name, ", ".join(addrs)), {"name": name, "addresses": addrs},
                                         "Remove the stale record or point it at a host that serves an intended PAC file."))
        return rows, findings
    if not answered:
        return None
    findings.append(core.Finding(server, 53, "wpad-not-in-dns", "No WPAD record in DNS (%s)" % domain, "medium",
                                 "None of %s resolves (Windows DNS also blocks 'wpad' with the global query block list). Clients "
                                 "with 'Automatically detect settings' then ask LLMNR / NBT-NS for WPAD, and any host on the "
                                 "segment can answer and become their proxy (Responder -w, mitm6 + ntlmrelayx)."
                                 % ", ".join(wpad_names(domain)), {"names": wpad_names(domain), "server": server},
                                 "Disable WPAD on clients (DisableWpad=1 / proxy by policy) and LLMNR / NBT-NS; or publish an "
                                 "intended wpad record."))
    return rows, findings


def web_check(host: str, args):
    for port in args.web_ports:
        pac = fetch_pac(host, port, "", args.timeout)
        if pac:
            row = {"kind": "pac", "host": host, "name": "", "result": "PAC on %d" % port, "pac": pac["url"],
                   "proxies": ", ".join(pac["proxies"]) or ("DIRECT" if pac["direct"] else "")}
            f = core.Finding(host, port, "wpad-pac-server", "PAC file served by %s" % host, "info",
                             "%s serves a proxy auto-config file (proxies: %s)." % (pac["url"], row["proxies"] or "none"), {"pac": pac},
                             "Make sure the PAC file is intended and only reachable over a trusted path.")
            return [row], [f]
    return None


def policy_check(host: str, args):
    pols = gpo.read_policies(host, args)
    if pols is None:
        return None
    info = gpo.ldap_info(host, args) if not args.no_ldap else {}
    rows, disabling = [], []
    for p in pols:
        hits = [(e.key, e.value) for e in p.machine if e.name.lower() == "disablewpad"]
        hits += [(x.key, x.int_value()) for x in p.prefs if x.name.lower() == "disablewpad" and x.scope == "machine" and not x.disabled
                 and x.action != "D"]
        if not hits:
            continue
        i = info.get(p.guid)
        applies = None if not i else bool(i["links"]) and not i["flags"] & 2
        name = (i or {}).get("name") or p.name or p.guid
        for key, val in hits:
            rows.append({"kind": "policy", "host": host, "name": name, "result": "DisableWpad=%s" % val, "pac": "", "proxies": "",
                         "gpo": p.guid, "key": key, "applies": applies})
            if val == 1 and applies is not False:
                disabling.append(name)
    f = []
    if not disabling:
        f.append(core.Finding(host, 445, "wpad-not-disabled-by-gpo", "No linked GPO disables WPAD", "low",
                              "No applied GPO (Administrative Template or Preferences registry item) sets DisableWpad=1 under "
                              "WinHttp, so clients keep auto-detecting a proxy unless it is turned off another way.",
                              {"gpos_checked": len(pols)},
                              "Deploy HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinHttp\\DisableWpad=1 (Windows 10 1809 / "
                              "Server 2019 and later) or set the proxy explicitly by policy."))
    return rows, f


async def run(args) -> int:
    targets = core.build_targets(args, services=("domain", "dns", "http", "ldap", "smb", "microsoft-ds"), ports=(53, 80, 389, 445))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("wpadcheck", __version__, targets=len(hosts))
    servers = args.dns_server or hosts
    domain = await asyncio.to_thread(discover_domain, hosts or servers, args)
    tasks, kinds = [], []
    if domain and servers:
        tasks.append(core.run_all(servers, functools.partial(dns_check, domain=domain, args=args), 8, args.rate, False, "dns"))
        kinds.append("dns")
    elif not args.quiet:
        core.warn("no DNS domain: give --dns-domain corp.local (or a DC as target) for the DNS check")
    if hosts and not args.no_web:
        tasks.append(core.run_all(hosts, functools.partial(web_check, args=args), args.concurrency, args.rate, not args.quiet, "web"))
        kinds.append("web")
    if hosts and (args.user is not None or args.anonymous_sysvol):
        tasks.append(core.run_all(hosts, functools.partial(policy_check, args=args), 4, 0, False, "policy"))
        kinds.append("policy")
    out = await asyncio.gather(*tasks)
    for kind, res in zip(kinds, out):
        res = [r for r in res if r]
        if kind in ("dns", "policy"):  # one verdict per domain: the first server / DC that answered
            res = res[:1]
        for rows, findings in res:
            report.results += rows
            report.findings += findings
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("name", "NAME"), ("result", "RESULT"), ("pac", "PAC"), ("proxies", "PROXIES")]


def parser():
    p = core.base_parser("wpadcheck", "WPAD: wpad.<domain> in DNS and what it serves, PAC servers, fall-through to LLMNR / NBT-NS, "
                         "and whether Group Policy disables WPAD.", __version__,
                         epilog="examples:\n  wpadcheck 10.0.0.10\n  wpadcheck --dns-domain corp.local --dns-server 10.0.0.10 10.0.0.0/24"
                                "\n  wpadcheck 10.0.0.10 -u alice -p 'Summer2026!' -d CORP")
    g = p.add_argument_group("options")
    g.add_argument("--dns-domain", default="", help="AD / DNS domain (default: from -d or the targets' rootDSE)")
    g.add_argument("--dns-server", action="append", default=[], help="DNS server to ask (default: the targets)")
    g.add_argument("--web-ports", type=core.parse_ports, default=[80], help="ports to look for wpad.dat on each target (default 80)")
    g.add_argument("--no-web", action="store_true", help="do not look for PAC files on the targets")
    g.add_argument("--no-fetch", action="store_true", help="do not fetch wpad.dat from the address wpad resolves to")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (read the WPAD policy from SYSVOL on targets that are DCs)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-ldap", action="store_true", help="do not look up GPO names and links over LDAP")
    a.add_argument("--ldaps", action="store_true", help=argparse.SUPPRESS)
    a.add_argument("--ldap-port", type=int, default=0, help=argparse.SUPPRESS)
    a.add_argument("--anonymous-sysvol", action="store_true", help="try SYSVOL without credentials")
    p.set_defaults(timeout=3.0, concurrency=32, no_targets_ok=lambda a: bool(a.dns_server and a.dns_domain))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
