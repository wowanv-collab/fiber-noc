import re, ipaddress
from snmp import normalize_mac

def vlan(value):
    m=re.fullmatch(r'vlan[-_ ]?(\d+)',str(value or ''),re.I)
    return int(m[1]) if m and 1<=int(m[1])<=4094 else None

def truth(v): return str(v).lower() in ('true','yes','1')

def record(x,kind,nas):
    if kind=='dhcp' and x.get('status')!='bound': return None
    mac=normalize_mac(x.get('active-mac-address') or x.get('mac-address') or x.get('caller-id') or '')
    ip=x.get('active-address') or x.get('address')
    try: ip=str(ipaddress.ip_address(ip))
    except (ValueError,TypeError): return None
    if not mac: return None
    interface=x.get('active-server') or x.get('server') or x.get('interface') or ''
    invalid=truth(x.get('invalid')) or truth(x.get('disabled')) or x.get('status') in ('failed','incomplete') or str(x.get('complete','')).lower() in ('false','no')
    return dict(mac=mac,ip=ip,vlan=vlan(interface),interface=interface,nas=nas,source=kind,valid=not invalid,hostname=x.get('host-name') or x.get('name') or '',comment=x.get('comment',''),rate=x.get('rate-limit',''),last_seen=x.get('last-seen',''),age=x.get('age',''),expires=x.get('expires-after',''))

def match_clients(fdb,records):
    out={}
    for row in fdb:
        for r in records.get(row['mac'],[]):
            if row.get('vlan') is not None and r['vlan'] is not None and row['vlan']!=r['vlan']: continue
            key=(r['mac'],r['ip'],r['nas'],r['vlan'] or row.get('vlan'))
            candidate=dict(r,observed_vlan=row.get('vlan'),match='MAC+VLAN' if row.get('vlan') is not None and r['vlan']==row['vlan'] else 'MAC only')
            score=lambda a:(a['valid'],a['match']=='MAC+VLAN',a['source']=='dhcp')
            if key not in out or score(candidate)>score(out[key]): out[key]=candidate
    return list(out.values())


# RouterOS v6 and v7 both support API print with .proplist. Keep the request
# limited to ARP fields used by the matcher instead of retrieving every field.
ARP_FIELDS = "address,mac-address,interface,invalid,disabled,complete,status"

def is_trap(exc):
    return type(exc).__name__ in ("TrapError", "MultiTrapError")

def api_error(exc, router=None):
    kind=type(exc).__name__
    if not is_trap(exc): return kind
    message=str(exc)
    for field in ("password", "secret"):
        secret=str((router or {}).get(field) or "")
        if secret: message=message.replace(secret,"[hidden]")
    message=" ".join(message.split())
    # Avoid returning unbounded or control-character-rich error text.
    message=re.sub(r"[^\x20-\x7e]", "",message)[:200]
    return kind+(": "+message if message else "")

def read_arp(api):
    path=api.path("ip","arp")
    try:
        # Consume whole result before publishing it. A late trap must not
        # silently turn a partial table into a successful refresh.
        return list(path("print", **{".proplist":ARP_FIELDS}))
    except Exception as exc:
        if not is_trap(exc): raise
        # Missing permissions cannot be solved by changing the command.
        if re.search(r"permission|not allowed|unauthori[sz]ed|access denied|forbidden",str(exc),re.I):
            raise
        # A single compatibility fallback, never multiple retries per row.
        return list(path)

TRAFFIC_FIELDS = '.id,name,type,dynamic,running,rx-byte,tx-byte'
MAX_TRAFFIC_PORTS = 20

def traffic_ports(value):
    if not isinstance(value,list): return []
    out=[]
    for name in value:
        if isinstance(name,str) and 0<len(name)<=128 and not any(ord(c)<32 for c in name) and name not in out:
            out.append(name)
    return out[:MAX_TRAFFIC_PORTS]

def read_interfaces(api,stats):
    """One narrow API table request; no continuous monitor or counter reset."""
    path=api.path('interface')
    kwargs={'.proplist':TRAFFIC_FIELDS if stats else '.id,name,type,dynamic,running'}
    if stats: kwargs['stats']=''
    rows=list(path('print',**kwargs))
    result={}
    for row in rows:
        name=row.get('name')
        if not isinstance(name,str) or not name or len(name)>128: continue
        result[name]=dict(name=name,id=str(row.get('.id','')),type=str(row.get('type','')),dynamic=truth(row.get('dynamic')),running=truth(row.get('running')),rx=row.get('rx-byte'),tx=row.get('tx-byte'))
    return result

def traffic_sample(previous,row,monotonic,interval):
    """Return new baseline and optional average bit/s for observed elapsed time."""
    try:
        rx=int(row['rx']);tx=int(row['tx'])
        if min(rx,tx)<0 or max(rx,tx)>=2**64: raise ValueError()
    except (ValueError,TypeError,KeyError): return None,None
    if not row['running']: return None,None
    baseline=(row['id'],monotonic,rx,tx)
    if not previous or previous[0]!=baseline[0]: return baseline,None
    dt=monotonic-previous[1]
    if not 1<=dt<=max(180,interval*3) or rx<previous[2] or tx<previous[3]:
        return baseline,None
    return baseline,(8*(rx-previous[2])/dt,8*(tx-previous[3])/dt)
