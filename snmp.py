"""Читання BDCOM EPON по SNMP (потрібен пакет net-snmp: snmpbulkwalk)."""
import re
import subprocess

E = ".1.3.6.1.4.1.3320"
OID = {
    "name": ".1.3.6.1.2.1.2.2.1.2",            # ifDescr: EPON0/1:1
    "mac": E + ".101.10.1.1.3",                # MAC самої ONU
    "status": E + ".101.10.1.1.26",            # 3 = online
    "rx": E + ".101.10.5.1.5",                 # сигнал, 0.1 дБм
    "rx_alt": E + ".9.183.1.1.5",              # запасний (зустрічається на P3310B)

    "bridge": ".1.3.6.1.2.1.17.1.4.1.2",       # порт моста -> ifIndex
    "fdb": ".1.3.6.1.2.1.17.4.3.1.2",          # MAC -> порт моста
    "vlan_fdb": ".1.3.6.1.2.1.17.7.1.4.2.1.3",
    "qfdb": ".1.3.6.1.2.1.17.7.1.2.2.1.2",     # те саме з VLAN
}


class SnmpError(RuntimeError):
    pass

def snmp_error(exc):
    # TimeoutExpired includes the command, which contains the community.
    if isinstance(exc,subprocess.TimeoutExpired): return "SNMP command timed out"
    if isinstance(exc,SnmpError): return str(exc)
    return type(exc).__name__

def walk(olt, key, hexa=False):
    """{хвіст OID: значення}."""
    base = OID[key]
    cmd = ["snmpbulkwalk", "-v2c", "-c", olt["community"], "-t", "5", "-r", "1",
           "-Cr10", "-Onqe" + ("x" if hexa else ""), olt["host"], base]
    run = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=45)
    if run.returncode:
        message=run.stderr.strip()
        if olt.get("community"): message=message.replace(str(olt["community"]), "[hidden]")
        raise SnmpError("SNMP "+key+": "+(" ".join(message.split())[:180] or "exit "+str(run.returncode)))
    result = {}
    for line in run.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        oid, value = parts
        if oid.startswith(base + "."):
            result[oid[len(base) + 1:]] = value.strip().strip('"').strip()
    return result


def dbm(value):
    try:
        v = int(value) / 10
    except (TypeError, ValueError):
        return None
    return v if -50 < v < 10 else None  # -6553.5 означає «недоступна»


def normalize_mac(value):
    raw = re.sub(r"[.:-]|\s", "", str(value)).lower()
    return raw if re.fullmatch(r"[0-9a-f]{12}", raw) else ""


def optional_walk(olt, key):
    try:
        return walk(olt, key)
    except Exception as exc:
        print(olt["name"], key, type(exc).__name__)
        return {}


def read_olt(olt):
    names = {i: n.upper() for i, n in walk(olt, "name").items()
             if re.fullmatch(r"EPON\d+/\d+:\d+", n, re.I)}
    if not names:
        raise ValueError("SNMP не повернув жодної ONU")
    mac, status, rx = walk(olt, "mac", True), walk(olt, "status"), optional_walk(olt, "rx")
    if not any(i in status for i in names):
        raise ValueError("Немає зіставлених статусів ONU")
    alt = optional_walk(olt, "rx_alt") if not any(dbm(rx.get(i)) is not None for i in names) else {}
    distance = {}
    onus = []
    for i, name in names.items():
        if i not in status:
            continue  # невідомий статус не означає offline
        raw = normalize_mac(mac.get(i, ""))
        online = status[i] == "3"
        d = distance.get(i, "")
        onus.append({"onu": name, "online": online, "rx": dbm(rx.get(i, alt.get(i))) if online else None,
                     "mac": raw, "distance": int(d) if d.isdecimal() and 0 < int(d) <= 100000 else None})
    bridge = optional_walk(olt, "bridge")
    behind = {}
    vlan_map = {}
    for tail, fdb_id in optional_walk(olt, "vlan_fdb").items():
        vlan = tail.split(".")[-1]
        if vlan.isdecimal() and 1 <= int(vlan) <= 4094:
            vlan_map.setdefault(fdb_id, set()).add(vlan)
    by_name = {o["onu"]: o for o in onus}
    for key in ("fdb", "qfdb"):
        for tail, port in optional_walk(olt, key).items():
            name = names.get(bridge.get(port, ""))
            parts = tail.split(".")
            if not name or len(parts) != (7 if key == "qfdb" else 6):
                continue
            if not all(x.isdecimal() and 0 <= int(x) <= 255 for x in parts[-6:]):
                continue
            device = "".join(f"{int(x):02x}" for x in parts[-6:])
            # Q-BRIDGE index is FDB ID, not necessarily VLAN ID.
            behind.setdefault(name, []).append(device)
            if key == "qfdb" and name in by_name:
                vlans = vlan_map.get(parts[0], set())
                if len(vlans) == 1:
                    by_name[name].setdefault("vlans", set()).update(vlans)
    return onus, behind


def read_fast(olt, inventory=None, signal=False):
    """Only status plus optional optical table; inventory is reused."""
    if inventory is None:
        names={i:n.upper() for i,n in walk(olt,'name').items() if re.fullmatch(r'EPON\d+/\d+:\d+',n,re.I)}
        mac=optional_walk_hex(olt)
        inventory={i:(n,normalize_mac(mac.get(i,''))) for i,n in names.items()}
    status=walk(olt,'status')
    if not inventory or not any(i in status for i in inventory): raise ValueError('no matching ONU status')
    rx=walk(olt,'rx') if signal else {}
    if signal and not any(dbm(rx.get(i)) is not None for i in inventory): rx=walk(olt,'rx_alt')
    rows=[dict(onu=n,mac=m,online=status[i]=='3',rx=dbm(rx.get(i))) for i,(n,m) in inventory.items() if i in status and str(status[i]).isdigit()]
    return inventory, rows

def optional_walk_hex(olt):
    try: return walk(olt,'mac',True)
    except Exception: return {}
