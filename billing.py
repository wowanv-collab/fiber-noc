"""Read-only billing CSV and background ABillS synchronization."""
import csv
import ipaddress
import os
import threading
import time
from collections import defaultdict
from snmp import normalize_mac

_lock = threading.Lock()
_key = None
_cached = None

def load(path='subscribers.csv',cfg=None):
    b=config(cfg)
    if b.get('mode')=='abills': return abills_snapshot(b)
    global _key, _cached
    try:
        stat = os.stat(path)
        if stat.st_size > 20 * 1024 * 1024:
            return {}, 'Експорт завеликий'
        key = (os.path.abspath(path), stat.st_mtime_ns, stat.st_size)
        with _lock:
            if key == _key:
                return _cached
            index = defaultdict(list)
            with open(path, encoding='utf-8-sig', newline='') as f:
                reader = csv.DictReader(f)
                if not {'id','name','nas','ip','mac'}.issubset(reader.fieldnames or ()):
                    return {}, 'Некоректні колонки CSV'
                for row in reader:
                    row = {k: (row.get(k) or '').strip() for k in ('id','name','nas','ip','mac','contract','address','tariff','balance','status')}
                    if not row['id'] or not row['nas']:
                        continue
                    row['mac'] = normalize_mac(row['mac'])
                    try: row['ip'] = str(ipaddress.ip_address(row['ip']))
                    except ValueError: row['ip'] = ''
                    for kind in ('ip','mac'):
                        if row[kind]: index[(row['nas'],kind,row[kind])].append(row)
            _key = key
            _cached = (index, 'CSV · '+str(len({r['id'] for rows in index.values() for r in rows}))+' абонентів · файл '+time.strftime('%d.%m.%Y %H:%M UTC',time.gmtime(stat.st_mtime)))
            return _cached
    except FileNotFoundError:
        return {}, 'Білінг не підключено: subscribers.csv'
    except (OSError, UnicodeError, csv.Error):
        return {}, 'Помилка читання експорту білінгу'

def match(clients, index, current_after):
    if isinstance(index,ABillsIndex): return index.match(clients,current_after)
    found = {}
    for c in clients:
        if not c.get('valid') or min(c.get('source_seen',0),c.get('fdb_seen',0)) < current_after:
            continue
        if c.get('match') != 'MAC+VLAN':
            continue
        for kind in ('ip','mac'):
            for row in index.get((c.get('nas'),kind,c.get(kind)),[]):
                # If both sides have identifiers, they must not contradict one another.
                if row['mac'] and c.get('mac') and row['mac'] != c['mac']: continue
                if row['ip'] and c.get('ip') and row['ip'] != c['ip']: continue
                found[row['id']] = row
    return (next(iter(found.values())), 'Збіг NAS + IP/MAC') if len(found)==1 else (None,'Неоднозначний збіг' if found else 'Немає підтвердженого збігу')

# ABillS integration: only the columns visible in the operator's two schemas.
# No phone/passport/email/password fields, no arbitrary SQL, no write statements.
ABILLS_SQL = """
SELECT h.uid AS id, INET_NTOA(h.ip) AS ip, h.mac, h.nas AS nas_id,
       h.disable AS dhcp_disabled, p.fio AS name, p.city,
       p.address_street, p.address_build, p.address_flat, p.contract_id AS contract
FROM dhcphosts_hosts AS h
JOIN users_pi AS p ON p.uid = h.uid
WHERE h.uid > 0
LIMIT 50001
"""
MAX_ABILLS_ROWS=50000
_db_lock=threading.Lock()
_db_key=None
_db_index=None
_db_seen=0
_db_error=''
WAKE=threading.Event()

class ABillsIndex:
    def __init__(self, rows, nas_map=None, available=True):
        self.available=available
        self.pairs=defaultdict(list)
        self.ips=defaultdict(list)
        self.macs=defaultdict(list)
        self.ids=set()
        self.cities=defaultdict(set)
        self.street_names=defaultdict(set)
        self.nas_map=nas_map or {}
        for raw in rows:
            uid=str(raw.get('id') or '')
            if not uid.isdecimal() or int(uid)<=0: continue
            mac=normalize_mac(raw.get('mac'))
            if mac=='000000000000': mac=''
            try:
                ip=str(ipaddress.IPv4Address(raw.get('ip')))
                if ip=='0.0.0.0': ip=''
            except (ValueError,TypeError): ip=''
            if not ip and not mac: continue
            def val(k): return str(raw.get(k) or '').strip()
            city=val('city')
            address=', '.join(x for x in (city,' '.join(x for x in (val('address_street'),val('address_build')) if x),('кв. '+val('address_flat')) if val('address_flat') else '') if x)
            nas_id=val('nas_id') or '0'
            row=dict(id=uid,name=val('name') or 'UID '+uid,nas=self.nas_map.get(nas_id,''),nas_id=nas_id,
                     ip=ip,mac=mac,contract=val('contract'),address=address,city=city,street=val('address_street'),
                     tariff='',balance='',status='DHCP disabled' if val('dhcp_disabled') in ('1','True') else 'DHCP запис')
            self.ids.add(uid)
            self.cities[uid].add(' '.join(city.split()).casefold()[:120])
            if val('address_street'): self.street_names[uid,' '.join(city.split()).casefold()[:120]].add(val('address_street'))
            if ip and mac: self.pairs[ip,mac].append(row)
            if ip: self.ips[ip].append(row)
            if mac: self.macs[mac].append(row)

    def match(self,clients,current_after):
        found={}; ambiguous=False; partial=False
        mapped_names=set(self.nas_map.values())
        for c in clients:
            if not c.get('valid') or min(c.get('source_seen',0),c.get('fdb_seen',0))<current_after: continue
            # Both records originate from FDB/NAS matching. A missing VLAN
            # does not invalidate an exact pair, but never claim VLAN verification.
            if c.get('match') not in ('MAC+VLAN','MAC only'): continue
            ip=c.get('ip');mac=normalize_mac(c.get('mac'));nas=c.get('nas')
            def scope(row):
                # A NAS mapping is optional. Once configured, respect it.
                if nas in mapped_names: return row['nas']==nas
                return not row['nas']
            exact=[r for r in self.pairs.get((ip,mac),()) if scope(r)]
            if len({r['id'] for r in exact})>1: ambiguous=True;continue
            if exact:
                found[exact[0]['id']]=dict(exact[0],vlan_verified=c.get('match')=='MAC+VLAN' or found.get(exact[0]['id'],{}).get('vlan_verified',False));continue
            by_ip={r['id'] for r in self.ips.get(ip,()) if scope(r)}
            by_mac={r['id'] for r in self.macs.get(mac,()) if scope(r)}
            if by_ip and by_mac and not by_ip.intersection(by_mac): ambiguous=True
            elif by_ip or by_mac: partial=True
        if ambiguous or len(found)>1: return None,'Конфлікт IP/MAC або неоднозначний збіг ABillS'
        if len(found)==1:
            row=next(iter(found.values()))
            return row,'ABillS · IP+MAC'+(' + NAS' if row['nas'] else ' · унікальна пара')+('' if row['vlan_verified'] else ' · VLAN не підтверджено')
        return None,'Частковий збіг IP/MAC; не підтверджено' if partial else 'Немає підтвердженого збігу ABillS'

def config(cfg):
    value=cfg.get('billing',{}) if isinstance(cfg,dict) else {}
    return value if isinstance(value,dict) else {}

def db_signature(b):
    return (b.get('host'),b.get('port',3306),b.get('database'),b.get('user'),b.get('password'),
            bool(b.get('tls')), tuple(sorted((b.get('nas_map') or {}).items())))

def interval(b):
    try: return max(300,min(3600,int(b.get('interval',300))))
    except (ValueError,TypeError): return 300

def query_abills(b):
    import pymysql
    host=ipaddress.ip_address(b['host'])
    if not host.is_private or host.is_loopback or host.is_unspecified or host.is_multicast or host.is_link_local:
        raise ValueError('Management IP required')
    opts=dict(host=str(host),port=int(b.get('port',3306)),user=b['user'],password=b['password'],
              database=b['database'],charset='utf8mb4',connect_timeout=5,read_timeout=15,write_timeout=5,
              autocommit=True,cursorclass=pymysql.cursors.DictCursor)
    if b.get('tls'):
        import ssl
        opts['ssl']=ssl.create_default_context()
    else:
        # PyMySQL can prefer TLS even when no SSL arguments were supplied.
        # Respect the explicit administrator setting; never silently downgrade TLS.
        opts['ssl_disabled']=True
    conn=pymysql.connect(**opts)
    try:
        with conn.cursor() as cur:
            cur.execute(ABILLS_SQL)
            rows=cur.fetchall()
        if len(rows)>MAX_ABILLS_ROWS: raise ValueError('ABillS row limit')
        return ABillsIndex(rows,b.get('nas_map'))
    finally: conn.close()

def refresh_abills(b,fetch=query_abills):
    global _db_key,_db_index,_db_seen,_db_error
    key=db_signature(b)
    try:
        index=fetch(b)
    except Exception as exc:
        # Never show driver exception strings: they may contain database credentials.
        with _db_lock:
            if _db_key!=key:
                _db_key=key;_db_index=None;_db_seen=0
            _db_error=type(exc).__name__ + (f' ({exc.args[0]})' if exc.args and type(exc.args[0]) is int else '')
        return False
    with _db_lock:
        _db_key=key;_db_index=index;_db_seen=time.time();_db_error=''
    return True

def abills_snapshot(b):
    key=db_signature(b)
    with _db_lock:
        if key!=_db_key: return ABillsIndex([],available=False),'ABillS · очікування першої синхронізації'
        age=time.time()-_db_seen
        if _db_index is None or age>interval(b)*2:
            return ABillsIndex([],available=False),'ABillS · немає актуальних даних'+(' · '+_db_error if _db_error else '')
        status='ABillS · '+str(len(_db_index.ids))+' абонентів · '+time.strftime('%d.%m.%Y %H:%M UTC',time.gmtime(_db_seen))
        if _db_error: status+=' · остання синхронізація не вдалася ('+_db_error+'); останній кеш'
        return _db_index,status
