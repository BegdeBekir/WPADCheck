"""Group Policy on SYSVOL: the Registry.pol (PReg) format and a reader that walks every GPO of a domain over SMB.

Used by tools that judge a domain-wide setting from policy (WSUS server URL, LLMNR / NetBIOS, WPAD, IPv6, ...)."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from . import _core as core
from . import _smb as smb

ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11


@dataclass
class PolEntry:
    key: str
    name: str
    type: int
    value: object

    @property
    def path(self) -> str:
        return self.key + "\\" + self.name


@dataclass
class Policy:
    guid: str
    name: str = ""
    machine: list = field(default_factory=list)   # [PolEntry]
    user: list = field(default_factory=list)
    path: str = ""
    prefs: list = field(default_factory=list)     # [PrefEntry] from Machine and User Preferences\Registry\Registry.xml
    secedit: dict = field(default_factory=dict)   # Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf: {section: {key: value}}

    def get(self, key: str, name: str, scope: str = "machine"):
        for e in (self.machine if scope == "machine" else self.user):
            if e.key.lower() == key.lower() and e.name.lower() == name.lower():
                return e.value
        return None

    def setting(self, key: str, name: str):
        """A machine registry value however the GPO sets it: security options (GptTmpl.inf [Registry Values]),
        Administrative Templates (Registry.pol) or Preferences (HKLM items that are not deleted / disabled). None if unset."""
        path = ("machine\\" + key + "\\" + name).lower()
        v = self.secedit.get("registry values", {}).get(path)
        if v is not None:
            return secedit_value(v)
        v = self.get(key, name)
        if v is not None:
            return v
        for p in self.prefs:
            if p.scope == "machine" and p.hive.upper() in ("HKEY_LOCAL_MACHINE", "HKLM") and not p.disabled and p.action != "D" \
                    and p.key.lower() == key.lower() and p.name.lower() == name.lower():
                return p.int_value() if p.type in ("REG_DWORD", "REG_QWORD") else p.value
        return None


def parse_gpttmpl(data: bytes) -> dict:
    """GptTmpl.inf (security template, usually UTF-16LE with BOM) -> {section (lower): {key (lower): raw value}}."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16")
    elif len(data) > 1 and data[1:2] == b"\x00":
        text = data.decode("utf-16-le", "replace")
    else:
        text = data.decode("utf-8-sig", "replace")
    out: dict = {}
    sec = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = out.setdefault(line[1:-1].strip().lower(), {})
            continue
        if sec is not None and "=" in line:
            k, v = line.split("=", 1)
            sec[k.strip().lower()] = v.strip()
    return out


def secedit_value(raw: str):
    """'4,5' -> 5; '1,"text"' -> 'text'; '7,a,b' -> ['a', 'b']; anything else as it is."""
    t, _, v = raw.partition(",")
    if t.strip() in ("4", "11"):
        try:
            return int(v.strip().strip('"'), 0)
        except ValueError:
            return v
    if t.strip() == "7":
        return [x.strip().strip('"') for x in v.split(",") if x.strip()]
    if t.strip() in ("1", "2"):
        return v.strip().strip('"')
    return raw


@dataclass
class PrefEntry:
    scope: str      # machine | user
    hive: str
    key: str
    name: str
    type: str
    value: str
    action: str     # C create, R replace, U update, D delete
    disabled: bool = False

    def int_value(self):
        try:
            return int(self.value, 16) if self.type in ("REG_DWORD", "REG_QWORD") else int(self.value)
        except ValueError:
            return None


def parse_prefs_registry(xml: bytes, scope: str = "machine") -> list:
    """Group Policy Preferences Registry.xml: every <Properties hive= key= name= value=> (collections included)."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(xml.decode("utf-16") if xml[:2] in (b"\xff\xfe", b"\xfe\xff") else xml.decode("utf-8-sig", "replace"))
    except (ET.ParseError, UnicodeDecodeError):
        return []
    out = []
    for item in root.iter("Registry"):
        pr = item.find("Properties")
        if pr is None:
            continue
        a = pr.attrib
        out.append(PrefEntry(scope, a.get("hive", ""), a.get("key", ""), a.get("name", ""), a.get("type", ""), a.get("value", ""),
                             a.get("action", "U"), item.attrib.get("disabled", "0") == "1"))
    return out


def _value(t: int, data: bytes):
    if t in (REG_SZ, REG_EXPAND_SZ):
        return data.decode("utf-16-le", "replace").split("\x00")[0]
    if t == REG_MULTI_SZ:
        return [s for s in data.decode("utf-16-le", "replace").split("\x00") if s]
    if t == REG_DWORD and len(data) >= 4:
        return struct.unpack("<I", data[:4])[0]
    if t == 5 and len(data) >= 4:  # REG_DWORD_BIG_ENDIAN
        return struct.unpack(">I", data[:4])[0]
    if t == REG_QWORD and len(data) >= 8:
        return struct.unpack("<Q", data[:8])[0]
    return data


def parse_pol(data: bytes) -> list:
    """Parses a Registry.pol file: 'PReg' + version 1, then [key;value;type;size;data] records (UTF-16LE)."""
    if len(data) < 8 or data[:4] != b"PReg":
        raise ValueError("not a Registry.pol file")
    out, i, n = [], 8, len(data)

    def wstr(j):
        k = j
        while k + 1 < n and data[k:k + 2] != b"\x00\x00":
            k += 2
        return data[j:k].decode("utf-16-le", "replace"), k + 2

    while i + 2 <= n:
        if data[i:i + 2] != b"[\x00":
            i += 2
            continue
        try:
            key, i = wstr(i + 2)
            i += 2  # ';'
            name, i = wstr(i)
            i += 2
            t = struct.unpack_from("<I", data, i)[0]
            i += 4 + 2
            size = struct.unpack_from("<I", data, i)[0]
            i += 4 + 2
            raw = data[i:i + size]
            i += size
            if data[i:i + 2] == b"]\x00":
                i += 2
        except struct.error:
            break
        out.append(PolEntry(key, name, t, _value(t, raw)))
    return out


def build_pol(entries) -> bytes:
    """Builds a Registry.pol (tests and lab seeding). entries: [(key, name, type, value)]."""
    def w(s):
        return s.encode("utf-16-le") + b"\x00\x00"
    out = b"PReg" + struct.pack("<I", 1)
    for key, name, t, v in entries:
        if t in (REG_SZ, REG_EXPAND_SZ):
            d = w(v)
        elif t == REG_MULTI_SZ:
            d = b"".join(w(x) for x in v) + b"\x00\x00"
        elif t == REG_DWORD:
            d = struct.pack("<I", v)
        elif t == REG_QWORD:
            d = struct.pack("<Q", v)
        else:
            d = bytes(v)
        out += ("[".encode("utf-16-le") + w(key) + ";".encode("utf-16-le") + w(name) + ";".encode("utf-16-le") + struct.pack("<I", t)
                + ";".encode("utf-16-le") + struct.pack("<I", len(d)) + ";".encode("utf-16-le") + d + "]".encode("utf-16-le"))
    return out


def connect(host: str, args):
    """SMB session with the -u/-p/-d/-H arguments (anonymous when -u is missing). None on failure."""
    try:
        c = smb.SMB2(host, getattr(args, "smb_port", 445), args.timeout)
    except (OSError, ConnectionError) as e:
        core.debug("%s: SMB: %s" % (host, e))
        return None
    try:
        c.negotiate(ALL_DIALECTS)
        nthash = bytes.fromhex(args.hashes.split(":")[-1]) if getattr(args, "hashes", None) else b""
        c.login(getattr(args, "user", None) or "", getattr(args, "password", None) or "", getattr(args, "domain", None) or "", nthash)
        c.enable_signing()
        return c
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
        core.debug("%s: SMB: %s" % (host, e))
        c.close()
        return None


def _read(c, tid, path, limit=1 << 20):
    try:
        return c.read_file(tid, path, limit)
    except (smb.SMBError, OSError, ConnectionError, struct.error):
        return None


def read_policies(host: str, args, max_gpos: int = 2000) -> list | None:
    """Every GPO under SYSVOL\\<domain>\\Policies: name from GPT.INI, machine / user Registry.pol. None if SYSVOL is unreadable."""
    c = connect(host, args)
    if not c:
        return None
    try:
        try:
            t = c.tree_connect("SYSVOL")
        except (smb.SMBError, OSError, ConnectionError, struct.error) as e:
            core.debug("%s: SYSVOL: %s" % (host, e))
            return None
        out = []
        try:
            domains = [e["name"] for e in c.list_dir(t.tree_id, "") if e["is_dir"] and e["name"] not in (".", "..")]
            for d in domains:
                try:
                    gpos = [e["name"] for e in c.list_dir(t.tree_id, d + "\\Policies") if e["is_dir"] and e["name"].startswith("{")]
                except (smb.SMBError, OSError, ConnectionError, struct.error):
                    continue
                for g in gpos[:max_gpos]:
                    base = d + "\\Policies\\" + g
                    p = Policy(g.upper(), path="\\\\%s\\SYSVOL\\%s" % (host, base))
                    ini = _read(c, t.tree_id, base + "\\GPT.INI", 4096) or _read(c, t.tree_id, base + "\\gpt.ini", 4096)
                    if ini:
                        m = re.search(r"displayName=(.+)", ini.decode("latin-1", "replace"))
                        p.name = m.group(1).strip() if m else ""
                    for scope, folder in (("machine", "Machine"), ("user", "User")):
                        raw = _read(c, t.tree_id, base + "\\" + folder + "\\Registry.pol") or \
                            _read(c, t.tree_id, base + "\\" + folder.upper() + "\\Registry.pol")
                        if raw:
                            try:
                                setattr(p, scope, parse_pol(raw))
                            except ValueError:
                                pass
                    for scope, folder in (("machine", "Machine"), ("user", "User")):
                        x = _read(c, t.tree_id, base + "\\" + folder + "\\Preferences\\Registry\\Registry.xml")
                        if x:
                            p.prefs += parse_prefs_registry(x, scope)
                    inf = _read(c, t.tree_id, base + "\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf") or \
                        _read(c, t.tree_id, base + "\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf")
                    if inf:
                        p.secedit = parse_gpttmpl(inf)
                    out.append(p)
                break  # one domain folder is enough (others are junctions / child domains replicated elsewhere)
        finally:
            c.tree_disconnect(t.tree_id)
        return out
    finally:
        c.close()


GPLINK = re.compile(r"\[LDAP://cn=(\{[0-9a-f-]{36}\}),[^;\]]*;(\d+)\]", re.I)


def parse_gplink(value: str) -> list:
    """'[LDAP://cn={GUID},cn=policies,...;0][...]' -> [(GUID, options)]; options 1 = link disabled, 2 = enforced."""
    return [(m.group(1).upper(), int(m.group(2))) for m in GPLINK.finditer(value or "")]


def ldap_info(host: str, args) -> dict:
    """GUID -> {"name", "flags", "links": [DN of each enabled link]} from LDAP (needs _ldap and _ad). {} on failure."""
    try:
        from . import _ad as ad
        from . import _ldap as L
    except ImportError:
        return {}
    try:
        c, d = ad.open_domain(host, args)
    except Exception as e:  # noqa: BLE001 - any LDAP failure just means no enrichment
        core.debug("%s: LDAP: %s" % (host, e))
        return {}
    out: dict = {}
    try:
        for e in c.search("CN=Policies,CN=System," + d.base, "(objectClass=groupPolicyContainer)", ["cn", "displayName", "flags"], L.ONELEVEL):
            out[e.get("cn").upper()] = {"name": e.get("displayName"), "flags": int(e.get("flags") or 0), "links": []}
        for base in (d.base, "CN=Sites," + d.config):
            for e in c.search(base, "(gPLink=*)", ["gPLink"]):
                for guid, opt in parse_gplink(e.get("gPLink")):
                    if not opt & 1:
                        out.setdefault(guid, {"name": "", "flags": 0, "links": []})["links"].append(e.dn)
    except Exception as e:  # noqa: BLE001
        core.debug("%s: LDAP: %s" % (host, e))
    finally:
        c.close()
    return out
