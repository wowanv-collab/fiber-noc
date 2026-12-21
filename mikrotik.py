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
    invalid=truth(x.get('invalid')) or x.get('status') in ('failed','incomplete') or str(x.get('complete','')).lower() in ('false','no')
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
