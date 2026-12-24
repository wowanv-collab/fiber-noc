"""Панель моніторингу ONU (BDCOM EPON). З OLT тільки читає. Запуск: python3 app.py"""
import base64, html, json, os, re, secrets, sqlite3, sys, threading, time, urllib.parse, urllib.request

import uvicorn
import security
import billing
import network_map
import migration
import ssl
from fastapi import FastAPI, Request, Query
from typing import Annotated
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response, FileResponse
from librouteros import connect

from bdcom_onu import level
from cli import add_macs, collect, detail, diagnose, profile_summary, EXPECTED, reboot_onu, read_reboot_state, reboot_confirmed, set_vlan3000, running_backup, vlan_command, inspect_trunks, add_trunk_vlan3000, TRUNK_ADD, VLAN_CREATE
from mikrotik import record, match_clients, read_arp, api_error, read_interfaces, traffic_sample, traffic_ports, MAX_TRAFFIC_PORTS
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
LOCKS = {}
CLI_LOCKS = {}
SNMP_LOCKS = {}
LOCK_GUARD = threading.Lock()
def olt_lock(olt):
    with LOCK_GUARD:
        return LOCKS.setdefault(olt["name"], threading.Lock())
def device_lock(olt, locks):
    with LOCK_GUARD: return locks.setdefault(olt["name"], threading.Lock())

from snmp import read_olt, normalize_mac, read_fast, snmp_error
from scheduler import Scheduler, settings, DEFAULTS
from collections import defaultdict
from queue import Queue, Full
from contextlib import contextmanager

with open("config.json", encoding="utf-8") as f:
    CFG = json.load(f)
ERRORS = {}


DB_INIT = threading.Lock()
DB_READY = False
CACHE_LOCK = threading.Lock()
NAS_CACHE = {}
PORT_CATALOG = {}
TRAFFIC_BASE = {}
TRAFFIC_LATEST = {}
INVENTORY = {}
FAST_CONFIG = {}
CLI_CONFIG = {}
NAS_CONFIG = {}
CLI_DUE = {}
FAST_DUE = {}
POLL_STATE = {}
TELNET_LIMIT = threading.BoundedSemaphore(2)
SNMP_LIMIT = threading.BoundedSemaphore(3)
NAS_LIMIT = threading.BoundedSemaphore(2)
MANUAL_DUE = {}
REBOOT_LOCK = threading.Lock()
REBOOT_JOBS = {}
REBOOT_POOL = ThreadPoolExecutor(max_workers=2)
REBOOT_PENDING = {'queued','connecting','firmware','identity','sending','waiting','checking'}

ALERTS = Queue(maxsize=200)


def db():
    global DB_READY
    c = sqlite3.connect("onu.db", timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=30000")
    if not DB_READY:
        with DB_INIT:
            if not DB_READY:
                c.execute("PRAGMA journal_mode=WAL")
                c.executescript("""
                CREATE TABLE IF NOT EXISTS onu(olt TEXT, name TEXT, mac TEXT, online INT, rx REAL,
                  ips TEXT, seen INT, PRIMARY KEY(olt, name));
                CREATE TABLE IF NOT EXISTS history(olt TEXT, name TEXT, ts INT, rx REAL);
                CREATE INDEX IF NOT EXISTS hi ON history(olt, name, ts);
                CREATE INDEX IF NOT EXISTS history_ts ON history(ts);
                CREATE TABLE IF NOT EXISTS olt_rx_history(olt TEXT,name TEXT,ts INT,rx REAL,PRIMARY KEY(olt,name,ts));
                CREATE INDEX IF NOT EXISTS olt_rx_history_ts ON olt_rx_history(ts);
                CREATE TABLE IF NOT EXISTS traffic_samples(nas TEXT,host TEXT,iface TEXT,ts INT,rx REAL,tx REAL,PRIMARY KEY(nas,host,iface,ts));
                CREATE INDEX IF NOT EXISTS traffic_samples_ts ON traffic_samples(ts);
                CREATE TABLE IF NOT EXISTS traffic_rollup(nas TEXT,host TEXT,iface TEXT,period INT,bucket INT,n INT,rx_sum REAL,tx_sum REAL,rx_peak REAL,tx_peak REAL,PRIMARY KEY(nas,host,iface,period,bucket));
                CREATE INDEX IF NOT EXISTS traffic_rollup_expiry ON traffic_rollup(period,bucket);
                CREATE TABLE IF NOT EXISTS migration_jobs(id TEXT PRIMARY KEY,owner TEXT NOT NULL,state TEXT NOT NULL,created INT NOT NULL,data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS fdb_cache(olt TEXT,name TEXT,mac TEXT,vlan INT,seen INT,PRIMARY KEY(olt,name,mac,vlan));
                """)
                c.executescript(network_map.SCHEMA)
                with c:
                    cols = {r[1] for r in c.execute("PRAGMA table_info(onu)")}
                    for name, kind in (("client_macs", "TEXT"), ("vlans", "TEXT"), ("distance", "INTEGER"), ("last_active", "INTEGER"), ("details", "TEXT"), ("clients", "TEXT"), ("rx_olt", "REAL"), ("client_seen", "INTEGER"),("rx_seen","INTEGER"),("history_seen","INTEGER")):
                        if name not in cols: c.execute(f"ALTER TABLE onu ADD COLUMN {name} {kind}")
                DB_READY=True
    return c


def routers():
    return CFG["mikrotiks"] if "mikrotiks" in CFG else ([CFG["mikrotik"]] if CFG.get("mikrotik") else [])

NAS_PATHS={"dhcp":("ip","dhcp-server","lease"),"arp":("ip","arp"),"ppp":("ppp","active")}
NAS_DUE={}

def nas_current(m):
    return any(r is m for r in routers())

def clear_traffic(label):
    PORT_CATALOG.pop(label,None)
    NAS_DUE.pop((label,'traffic'),None)
    for cache in (TRAFFIC_BASE,TRAFFIC_LATEST):
        for k in list(cache):
            if k[0]==label: cache.pop(k,None)

def store_traffic(label,host,rows):
    if not rows: return
    with closing(db()) as c,c:
        for iface,ts,rx,tx in rows:
            result=c.execute('INSERT OR IGNORE INTO traffic_samples VALUES(?,?,?,?,?,?)',(label,host,iface,ts,rx,tx))
            if not result.rowcount: continue
            for period in (300,3600):
                c.execute("""INSERT INTO traffic_rollup VALUES(?,?,?,?,?,1,?,?,?,?)
                ON CONFLICT(nas,host,iface,period,bucket) DO UPDATE SET n=n+1,rx_sum=rx_sum+excluded.rx_sum,tx_sum=tx_sum+excluded.tx_sum,rx_peak=max(rx_peak,excluded.rx_peak),tx_peak=max(tx_peak,excluded.tx_peak)""",
                          (label,host,iface,period,ts//period*period,rx,tx,rx,tx))

def collect_traffic(api,m,p):
    label=m.get('name',m['host']); selected=traffic_ports(m.get('traffic_ports'))
    data=read_interfaces(api,bool(selected))
    clock=time.monotonic(); ts=int(time.time()); points=[]; missing=[]
    with CACHE_LOCK:
        if not nas_current(m): return
        PORT_CATALOG[label]={'seen':ts,'rows':{k:v for k,v in data.items() if not v['dynamic'] or k in selected}}
        for iface in selected:
            key=(label,m['host'],iface)
            row=data.get(iface)
            if not row:
                TRAFFIC_BASE.pop(key,None);TRAFFIC_LATEST[key]={'seen':ts,'running':None,'rx':None,'tx':None}
                missing.append(iface);continue
            baseline,rate=traffic_sample(TRAFFIC_BASE.get(key),row,clock,p['traffic'])
            if baseline is None: TRAFFIC_BASE.pop(key,None)
            else: TRAFFIC_BASE[key]=baseline
            TRAFFIC_LATEST[key]={'seen':ts,'running':row['running'],'rx':rate[0] if rate else None,'tx':rate[1] if rate else None}
            if rate: points.append((iface,ts,*rate))
            elif row['running'] and baseline is None: missing.append(iface)
        if missing: ERRORS[label+' traffic']='Missing interface/counters: '+', '.join(missing)[:160]
        else: ERRORS.pop(label+' traffic',None)
    store_traffic(label,m['host'],points)

def nas_job(m):
    label=m.get("name",m["host"]); p=settings(CFG); now=time.monotonic()
    signature=tuple(m.get(k) for k in ('host','port','user','password','ppp','tls','ca_file'))
    with CACHE_LOCK:
        if not nas_current(m): return True
        if NAS_CONFIG.get(label)!=signature:
            NAS_CONFIG[label]=signature
            for k in NAS_PATHS: NAS_CACHE.pop((label,k),None); NAS_DUE.pop((label,k),None)
            clear_traffic(label)
        kinds=[k for k in NAS_PATHS if now>=NAS_DUE.get((label,k),0) and (k!='ppp' or m.get('ppp',False))]
        if now>=NAS_DUE.get((label,'traffic'),0): kinds.insert(0,'traffic')
    if not kinds: return True
    ok=True; traffic_ok=False
    try:
        with NAS_LIMIT:
            kwargs={}
            if m.get('tls'):
                ctx=ssl.create_default_context(cafile=m.get('ca_file') or None)
                kwargs['ssl_wrapper']=lambda sock: ctx.wrap_socket(sock,server_hostname=m['host'])
            api=connect(host=m['host'],username=m['user'],password=m['password'],port=int(m.get('port') or (8729 if m.get('tls') else 8728)),timeout=10,**kwargs)
            try:
                for kind in kinds:
                    with CACHE_LOCK:
                        if not nas_current(m): return True
                    try:
                        if kind=='traffic':
                            collect_traffic(api,m,p)
                            traffic_ok=True
                            with CACHE_LOCK:
                                if nas_current(m): NAS_DUE[label,kind]=time.monotonic()+(p['traffic'] if traffic_ports(m.get('traffic_ports')) else 900)
                            continue
                        rows=[]
                        for x in (read_arp(api) if kind=='arp' else api.path(*NAS_PATHS[kind])):
                            r=record(x,kind,label)
                            if r: rows.append(dict(r,source_seen=int(time.time())))
                        with CACHE_LOCK:
                            if not nas_current(m): return True
                            NAS_CACHE[label,kind]=rows
                            ERRORS.pop(label+' '+kind,None)
                            NAS_DUE[label,kind]=time.monotonic()+p[kind]
                    except Exception as exc:
                        with CACHE_LOCK:
                            if not nas_current(m): return True
                            ERRORS[label+' '+kind]=api_error(exc,m); ok=False
                            NAS_DUE[label,kind]=time.monotonic()+max(60,p[kind] if kind!='traffic' or traffic_ports(m.get('traffic_ports')) else 900)
            finally: api.close()
        with CACHE_LOCK:
            if nas_current(m): ERRORS.pop(label,None)
    except Exception as exc:
        with CACHE_LOCK:
            if not nas_current(m): return True
            ERRORS[label]=type(exc).__name__
        return False
    return ok or traffic_ok


def leases():
    # Never query routers from an OLT worker or the dashboard.
    result=defaultdict(list); names={m.get('name',m['host']) for m in routers()}; now=time.time(); p=settings(CFG)
    with CACHE_LOCK:
        for (label,kind),rows in NAS_CACHE.items():
            if label not in names: continue
            for r in rows:
                if now-r['source_seen']<=max(600,p[kind]*3): result[r['mac']].append(r)
    return result


def notify(text):
    t = CFG.get("telegram", {})
    if not t.get("token"):
        return
    data = urllib.parse.urlencode({"chat_id": t["chat_id"], "text": text[:4000]}).encode()
    try:
        urllib.request.urlopen(f'https://api.telegram.org/bot{t["token"]}/sendMessage', data, 15)
    except Exception as e:
        print("Telegram:", type(e).__name__)


def queue_alert(text):
    try: ALERTS.put_nowait(text)
    except Full: print('Alert queue full',flush=True)


def alert_worker():
    while True: notify(ALERTS.get())


def update_olt(olt, onus=(), cli=None, signal=False):
    cli=cli or {}; now=int(time.time()); p=settings(CFG); lost=defaultdict(list); weak=[]
    label=olt['name']; by_name={o['onu']:dict(o) for o in onus}; ports,rx_olt=cli.get('optics',({},{}))
    dhcp=leases()
    allowed=set(olt.get("nas_names", []))
    if allowed: dhcp={mac:[r for r in rows if r["nas"] in allowed] for mac,rows in dhcp.items()}
    with closing(db()) as c, c:
        c.execute('BEGIN IMMEDIATE')
        old={r['name']:r for r in c.execute('SELECT * FROM onu WHERE olt=?',(label,))}
        for n,info in cli.get('info',{}).items():
            o=by_name.setdefault(n,dict(onu=n,mac=info['mac'],online=None,rx=None))
            if o['online'] is None and (n not in old or now-old[n]['seen']>p['status']*3): o['online']=info['online']
        for n,active in cli.get('active',{}).items():
            o=by_name.setdefault(n,dict(onu=n,mac=active['mac'],online=None,rx=None))
            if o['online'] is None and (n not in old or now-old[n]['seen']>p['status']*3): o['online']=True
        for n in set(cli.get('fdb',{}))|set(rx_olt):
            if n in old: by_name.setdefault(n,dict(onu=n,mac='',online=None,rx=None))
        # Replace FDB only for ONUs with returned rows. Preserve last-known data on absence.
        for n,rows in cli.get('fdb',{}).items():
            c.execute('DELETE FROM fdb_cache WHERE olt=? AND name=?',(label,n))
            c.executemany('INSERT OR REPLACE INTO fdb_cache VALUES(?,?,?,?,?)',[(label,n,r['mac'],r['vlan'],now) for r in rows])
        fdb=defaultdict(list)
        for r in c.execute('SELECT * FROM fdb_cache WHERE olt=?',(label,)):
            if now-r['seen']<=max(600,p['fdb']*3): fdb[r['name']].append(dict(mac=r['mac'],vlan=r['vlan'],seen=r['seen']))
        histories=[]; updates=[]
        for name,o in by_name.items():
            prev=old.get(name); same=bool(prev and (not o.get('mac') or not prev['mac'] or normalize_mac(prev['mac'])==normalize_mac(o['mac'])))
            if o['online'] is None and not same: continue
            if not same and prev and not onus and now-prev['seen']<=p['status']*3: continue
            if prev and not same and name not in cli.get('fdb',{}):
                c.execute('DELETE FROM fdb_cache WHERE olt=? AND name=?',(label,name)); fdb.pop(name,None)
            known=o['online'] is not None; online=o['online'] if known else prev['online']
            meta=json.loads(prev['details'] or '{}') if same else {}
            for src in (cli.get('info',{}).get(name,{}),cli.get('active',{}).get(name,{})):
                meta.update({k:v for k,v in src.items() if v is not None and k not in ('mac','online') and v!='N/A'})
            if name.split(':')[0] in ports: meta['pon_optics']=ports[name.split(':')[0]]; meta['pon_seen']=now
            if name in cli.get('active',{}): meta['active_seen']=now
            if name in rx_olt:
                meta['rx_olt_seen']=now
                prev_sample=meta.get('rx_olt_history_seen')
                if online and rx_olt[name] is not None and (not prev_sample or now-prev_sample>=p['history']):
                    c.execute('INSERT OR IGNORE INTO olt_rx_history VALUES(?,?,?,?)',(label,name,now,rx_olt[name]))
                    meta['rx_olt_history_seen']=now
            value=(prev['rx'] if same else None) if online else None
            rx_seen=prev['rx_seen'] if same else None; hist_seen=prev['history_seen'] if same else None
            if signal and o.get('rx') is not None and online:
                value=o['rx']; rx_seen=now
                before=prev['rx'] if same else None
                if before is not None and (before-value>=3 or (level(value)=='критично' and level(before)!='критично')): weak.append(f'{name}: {before} → {value} дБм')
                if not hist_seen or now-hist_seen>=p['history']:
                    histories.append((label,name,now,value)); hist_seen=now
            rows=fdb.get(name,[]); clients=match_clients(rows,dhcp) if online else []
            for r in clients: r['fdb_seen']=max((x['seen'] for x in rows if x['mac']==r['mac'] and x.get('vlan')==r.get('observed_vlan')),default=0)
            client_seen=max((r['source_seen'] for r in clients),default=prev['client_seen'] if same else None)
            ips=', '.join(sorted({f"{r['ip']} [{r['nas']}/{r['source']}{' invalid' if not r['valid'] else ''}]" for r in clients}))
            macs=', '.join(sorted({r['mac'] for r in rows})); vlans=', '.join(map(str,sorted({r['vlan'] for r in rows if r['vlan'] is not None})))
            if same:
                if not clients: clients=json.loads(prev['clients'] or '[]'); ips=prev['ips'] or ''
                macs=macs or prev['client_macs'] or ''; vlans=vlans or prev['vlans'] or ''
            last_active=now if known and online else (prev['last_active'] if same else None)
            if same and known and prev['online'] and not online: lost[name.split(':')[0]].append(name)
            updates.append((label,name,o.get('mac') or (prev['mac'] if same else ''),online,value,ips,now if known else prev['seen'],macs,vlans,meta.get('distance',prev['distance'] if same else None),last_active,json.dumps(meta),json.dumps(clients),rx_olt.get(name,prev['rx_olt'] if same else None) if online else None,client_seen,rx_seen,hist_seen))
        c.executemany('INSERT OR REPLACE INTO onu(olt,name,mac,online,rx,ips,seen,client_macs,vlans,distance,last_active,details,clients,rx_olt,client_seen,rx_seen,history_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',updates)
        c.executemany('INSERT INTO history VALUES(?,?,?,?)',histories)
    for port,names in lost.items(): queue_alert(f'{label} {port}: offline {len(names)} ONU '+', '.join(names[:20]))
    if weak: queue_alert(f'{label}: погіршився сигнал\n'+'\n'.join(weak[:50]))


def fast_job(o):
    label=o['name']; p=settings(CFG); now=time.monotonic(); cache=INVENTORY.get(label)
    signature=tuple(o.get(k) for k in ('host','community'))
    if FAST_CONFIG.get(label)!=signature:
        FAST_CONFIG[label]=signature; cache=None; INVENTORY.pop(label,None); FAST_DUE.pop((label,'signal'),None)
    fresh=not cache or now>=FAST_DUE.get((label,'inventory'),0)
    signal=now>=FAST_DUE.get((label,'signal'),0)
    try:
        with SNMP_LIMIT, device_lock(o,SNMP_LOCKS):
            inventory,rows=read_fast(o,None if fresh else cache,False)
            INVENTORY[label]=inventory
            if fresh: FAST_DUE[label,'inventory']=time.monotonic()+p['inventory']
            # Preserve successful status even if optical polling fails.
            if signal:
                try:
                    from snmp import walk,dbm
                    rx=walk(o,'rx')
                    if not any(dbm(rx.get(i)) is not None for i in inventory): rx=walk(o,'rx_alt')
                    by_name={n:dbm(rx.get(i)) for i,(n,m) in inventory.items()}
                    for row in rows: row['rx']=by_name.get(row['onu'])
                    if any(v is not None for v in by_name.values()):
                        ERRORS.pop(label+' signal',None)
                    elif any(row.get('online') for row in rows):
                        ERRORS[label+' signal']='SNMP rx/rx_alt: no valid optical readings'
                    else:
                        ERRORS.pop(label+' signal',None)
                except Exception as exc: ERRORS[label+' signal']=snmp_error(exc)
                FAST_DUE[label,'signal']=time.monotonic()+p['signal']
        with olt_lock(o): update_olt(o,rows,signal=signal)
        ERRORS.pop(label+' SNMP',None); return True
    except Exception as exc:
        ERRORS[label+' SNMP']=snmp_error(exc); return False


def cli_job(o):
    # Give already queued manual operations a chance to acquire the same CLI lock.
    with REBOOT_LOCK:
        if any(j['olt']==o['name'] and j['stage'] in {'queued','connecting','firmware','identity','sending','checking'} for j in REBOOT_JOBS.values()): return True
    label=o['name']; p=settings(CFG); now=time.monotonic()
    signature=tuple(o.get(k) for k in ('host','port','user','password','enable'))
    if CLI_CONFIG.get(label)!=signature:
        CLI_CONFIG[label]=signature
        for k in ('fdb','active','info','optics'): CLI_DUE.pop((label,k),None)
    keys=[k for k in ('fdb','active','info','optics') if now>=CLI_DUE.get((label,k),0)]
    if not keys: return True
    try:
        with TELNET_LIMIT, device_lock(o,CLI_LOCKS):
            ports={n.split(':')[0] for n,m in INVENTORY.get(label,{}).values()}
            data,errors=collect(o,keys,ports)
            with olt_lock(o):
                if data: update_olt(o,cli=data)
        for k in keys:
            if k in errors: ERRORS[label+' CLI '+k]=errors[k]
            else: ERRORS.pop(label+' CLI '+k,None)
            CLI_DUE[label,k]=time.monotonic()+p[k]
        return not errors
    except Exception as exc:
        ERRORS[label+' CLI']=type(exc).__name__; return False


def poller():
    global TELNET_LIMIT,SNMP_LIMIT,NAS_LIMIT
    p=settings(CFG)
    TELNET_LIMIT=threading.BoundedSemaphore(p['telnet_workers']); SNMP_LIMIT=threading.BoundedSemaphore(p['snmp_workers']); NAS_LIMIT=threading.BoundedSemaphore(p['nas_workers'])
    fast=Scheduler(p['snmp_workers']); slow=Scheduler(p['telnet_workers']); nas=Scheduler(p['nas_workers']); last_cleanup=0
    while True:
        p=settings(CFG); olts=list(CFG['olts'])
        fast.tick([(o['name'],p['status'],lambda o=o:fast_job(o)) for o in olts])
        slow.tick([(o['name'],30,lambda o=o:cli_job(o)) for o in olts if o.get('user')])
        nas.tick([(m.get('name',m['host']),30,lambda m=m:nas_job(m)) for m in routers()])
        POLL_STATE.update(snmp=dict(fast.state),cli=dict(slow.state),nas=dict(nas.state))
        if time.monotonic()-last_cleanup>=600:
            try:
                with closing(db()) as c,c:
                    # Bounded chunks; avoid a huge delete transaction on the first run.
                    c.execute('DELETE FROM history WHERE rowid IN (SELECT rowid FROM history WHERE ts<? LIMIT 100000)',(int(time.time())-90*86400,))
                    c.execute('DELETE FROM olt_rx_history WHERE rowid IN (SELECT rowid FROM olt_rx_history WHERE ts<? LIMIT 100000)',(int(time.time())-90*86400,))
                    c.execute('DELETE FROM traffic_samples WHERE rowid IN (SELECT rowid FROM traffic_samples WHERE ts<? LIMIT 10000)',(int(time.time())-7*86400,))
                    for period,days in ((300,90),(3600,365)):
                        c.execute('DELETE FROM traffic_rollup WHERE rowid IN (SELECT rowid FROM traffic_rollup WHERE period=? AND bucket<? LIMIT 10000)',(period,int(time.time())-days*86400))
                last_cleanup=time.monotonic()
            except Exception as exc: ERRORS['history cleanup']=type(exc).__name__
        time.sleep(2)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def auth(request: Request, call_next):
    return await security.protect(request, call_next, CFG)


CSS = """
:root{color-scheme:dark;--bg:#0b111b;--card:#131e2c;--fg:#e5eaf2;--mut:#8fa1b8;--line:#283545;--accent:#79d4ff;--blue:#246b9a}
*{box-sizing:border-box}body{font:14px/1.5 system-ui,-apple-system,BlinkMacSystemFont,sans-serif;margin:0;background:var(--bg);color:var(--fg)}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}h1{font-size:28px;letter-spacing:-.8px;margin:0;font-weight:720}h2{font-size:22px;letter-spacing:-.4px;margin:0 0 8px}h3{font-size:15px;margin:0 0 12px}p{margin:8px 0 14px}.muted{color:var(--mut);font-size:12px}
.shell{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}.sidebar{position:sticky;top:0;height:100vh;overflow:auto;background:#0e1723;border-right:1px solid var(--line);display:flex;flex-direction:column;padding:18px 12px}.brand{display:flex;align-items:center;gap:10px;color:var(--fg);font-size:22px;font-weight:800;letter-spacing:-1px;padding:5px 8px 26px;white-space:nowrap}.brand:hover{text-decoration:none}.brand b{color:#6ed4ff}.logo{background:#173b53;border:1px solid #285879;color:#81d9ff;display:grid;place-items:center;width:36px;height:36px;border-radius:9px;font-size:15px;letter-spacing:0}.sub{display:block;color:var(--mut);font-size:10px;letter-spacing:1px;font-weight:600}.sidebar nav{display:grid;gap:5px}.nav-label{font-size:10px;text-transform:uppercase;letter-spacing:1.3px;color:#72859b;margin:18px 10px 6px}.nav-link{color:#a0b1c5;display:flex;align-items:center;gap:10px;border-radius:7px;padding:11px 10px;font-weight:570;font-size:13px}.nav-link:hover,.nav-link.active{background:#183347;color:#8bdcff;text-decoration:none}.nav-link.active{box-shadow:inset 3px 0 #50b9ef}.nav-icon{width:20px;text-align:center;font-size:17px;line-height:1}.sidebar-bottom{margin-top:auto;padding:18px 10px 5px;color:var(--mut);font-size:11px}
.workspace{min-width:0}.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 24px;background:#101925;border-bottom:1px solid var(--line)}.topbar strong{font-size:13px}.topbar-status{display:flex;gap:10px;align-items:center}.readonly{font-size:11px;color:#8ce5b1;background:#133327;border:1px solid #286347;border-radius:6px;padding:5px 8px;white-space:nowrap}.version{font-size:11px;color:#86a7bf}
main{max-width:1800px;margin:auto;padding:24px}.intro{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:20px}.box,.chart{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:17px;margin-bottom:14px;min-width:0}.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}.cards .box{margin:0;color:var(--mut);position:relative;overflow:hidden}.cards .box:after{content:"";width:7px;height:7px;border-radius:50%;position:absolute;top:20px;right:17px;background:var(--tone)}.cards .box:hover{background:#1b2b3c;text-decoration:none}.cards b{display:block;font-size:32px;line-height:1.25;font-weight:730;color:var(--tone);margin:10px 0;font-variant-numeric:tabular-nums;letter-spacing:-1px}.cards .selected{outline:1px solid var(--tone)}.meter{height:9px;display:flex;overflow:hidden;border-radius:6px;background:#243345;margin:14px 0}.meter span{display:block}.summary,.legend{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}.legend{justify-content:start;color:var(--mut);font-size:12px}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:currentColor}.green{color:#4ade80}.red{color:#fb7185}.amber{color:#fbbf24}
.split{display:grid;grid-template-columns:1fr 1fr;gap:14px}.device-row{display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid var(--line);padding:10px 0}.device-row:last-child{border:0}.device-row strong{font-weight:600}.device-row small{display:block;color:var(--mut)}
form{display:flex;gap:9px;flex-wrap:wrap;align-items:center}input,select,button{font:inherit;padding:9px 12px;border:1px solid #35455a;border-radius:6px;background:#0c1521;color:var(--fg);min-width:0}input::placeholder{color:var(--mut)}input:focus,select:focus,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}input[name=q]{flex:1;min-width:150px}button{background:#246b9a;border-color:#3b83b7;color:#eaf7ff;font-weight:650;cursor:pointer}button:hover{background:#2c80b6}form[action='/olts/delete'] button{background:#492637;border-color:#754253;font-size:12px}
table{border-collapse:collapse;width:100%;white-space:nowrap;font-variant-numeric:tabular-nums}td,th{padding:11px 12px;border-bottom:1px solid var(--line);text-align:left}th{color:#a7b7cb;font-size:10px;letter-spacing:.55px;text-transform:uppercase;background:#162333;font-weight:650}tr:last-child td{border-bottom:0}tr:hover td{background:#182b3b}td{font-size:12px}td:first-child a{font-weight:700;color:#c5eaff}td:last-child{font-size:12px;color:var(--mut)}.scroll{overflow-x:auto;padding:0}.scroll>h3,.scroll>p{margin:14px}.tablehead{padding:15px 17px;display:flex;justify-content:space-between;align-items:center;gap:10px}.t{display:inline-flex;align-items:center;gap:5px;padding:4px 8px;border-radius:5px;font-weight:650;font-size:11px;white-space:nowrap}.ok{background:#133d30;color:#86efac}.w{background:#47361c;color:#fcd34d}.c,.off{background:#44252e;color:#fda4af}.empty{padding:28px;text-align:center;color:var(--mut)}.error{border-left:3px solid #fb7185;color:#fecdd3}.foot{color:var(--mut);font-size:11px;text-align:center;padding:14px}.chart svg{display:block;margin-top:16px;max-height:350px}
.onu-detail{max-width:1350px;margin:auto}.onu-tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}.onu-tile{margin:0;display:flex;flex-direction:column;gap:7px}.onu-tile strong{font-size:23px;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}.onu-tile:nth-child(4) strong{font-size:16px}.onu-info{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:14px}.info-row{display:grid;grid-template-columns:minmax(95px,1fr) minmax(0,2fr);gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}.info-row:last-child{border:0}.info-row span{color:var(--mut)}.info-row strong{overflow-wrap:anywhere;font-size:13px;text-align:right}.ranges{display:flex;gap:5px;flex-wrap:wrap}.range{display:inline-block;padding:5px 10px;border:1px solid var(--line);border-radius:6px;color:var(--mut)}.range.active{color:var(--accent);border-color:#396b8b;background:#19364b}.customer-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:14px;margin-top:14px}.customer-card h1{font-size:25px}.customer-card{border-left:3px solid #38bdf8}.poll-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:13px;align-items:end}.poll-grid label{display:grid;gap:4px;color:var(--mut)}.poll-grid input{width:100%}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#a9bdd0}.diagnostic-actions{display:flex;flex-wrap:wrap;gap:8px}.diagnostic-actions form{display:inline-flex}
.traffic-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,500px),1fr));gap:14px}.traffic-grid .chart{margin:0}.traffic-picker{max-height:230px;overflow:auto;display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:7px;padding:10px 0}.traffic-picker label{display:flex;align-items:center;gap:6px;overflow-wrap:anywhere}.pagination{padding:12px 16px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}.pagination a{white-space:nowrap}.pagination .ranges{align-items:center}
@media(max-width:1000px){.shell{grid-template-columns:180px minmax(0,1fr)}main{padding:16px}.sidebar{padding:14px 8px}.brand{font-size:19px}.cards b{font-size:27px}.onu-tile strong{font-size:19px}}
@media(max-width:760px){.shell{grid-template-columns:1fr}.sidebar{position:relative;height:auto;border-right:0;border-bottom:1px solid var(--line);padding:8px 12px}.brand{padding:4px 0 10px}.sidebar nav{display:flex;overflow:auto;gap:5px}.nav-link{white-space:nowrap;padding:8px}.nav-label,.sidebar-bottom{display:none}.topbar{padding:10px 12px}.topbar .version{display:none}.cards,.onu-tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.split,.onu-info{grid-template-columns:1fr}.intro{align-items:start;flex-direction:column}main{padding:13px}h1{font-size:24px}.cards b{font-size:28px}td,th{padding:10px}}

"""


def page(body, refresh=True, section="dashboard"):
    body = security.add_csrf(body)
    meta = '<meta http-equiv="refresh" content="'+str(60 if refresh is True else int(refresh))+'">' if refresh else ""
    identity=security.IDENTITY.get()
    role=identity[1] if identity else "admin"
    routes=[("dashboard","/","▦","Огляд"),("traffic","/traffic","↗","Трафік"),("subscribers","/subscribers","◉","Абоненти / ONU"),("map","/network-map","⌖","Карта мережі"),("billing","/billing","▣","Білінг")]
    if role=="admin":
        routes += [("olts","/olts","▤","OLT"),("migration","/migration","⇄","Public IP Migration"),("mikrotik","/mikrotiks","⌘","MikroTik")]
    if role in ("admin","technician"):
        routes += [("diagnostics","/diagnostics","⌁","Діагностика")]
    if role=="admin": routes += [("polling","/polling","⚙","Опитування"),("users","/users","♟","Користувачі")]
    nav="".join(f'<a class="nav-link {"active" if section==key else ""}" href="{url}" {"aria-current=page" if section==key else ""}><span class="nav-icon" aria-hidden="true">{icon}</span>{label}</a>' for key,url,icon,label in routes)
    title=next((label for key,url,icon,label in routes if key==section),"Fiber NOC")
    logout=security.add_csrf('<form method="post" action="/logout"><button>Вийти</button></form>') if identity else '' 
    return HTMLResponse(f"""<!doctype html><html lang="uk"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}<title>{title} · Fiber NOC</title>
<style>{CSS}</style></head><body><div class="shell"><aside class="sidebar"><a class="brand" href="/"><span class="logo">FN</span><span>Fiber<b>NOC</b><span class="sub">T-NET · 6.14</span></span></a><nav aria-label="Меню">{nav}</nav><div class="sidebar-bottom">Fiber NOC 6.14<br>Management network</div></aside><div class="workspace"><header class="topbar"><strong>{title}</strong><div class="topbar-status"><span class="version">{html.escape(identity[0] if identity else role)} · {html.escape(role)}</span>{logout}</div></header><main>{body}<footer class="foot">Fiber NOC 6.14 · BDCOM EPON / MikroTik</footer></main></div></div></body></html>""")


def login_page(message="",status=200):
    return HTMLResponse(f"""<!doctype html><html lang="uk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Вхід · Fiber NOC</title><style>{CSS}
    .login-wrap{{min-height:100vh;display:grid;place-items:center;padding:20px}}.login-box{{width:min(420px,100%);padding:32px}}.login-box form{{display:grid;gap:12px}}.login-box label{{display:grid;gap:6px;color:var(--mut)}}.login-box input{{width:100%}}.login-box button{{margin-top:6px}}
    </style></head><body><div class="login-wrap"><div class="box login-box"><div class="brand"><span class="logo">FN</span><span>Fiber<b>NOC</b><span class="sub">T-NET</span></span></div><h2>Вхід до системи</h2><p class="error">{html.escape(message)}</p><form method="post" action="/login"><label>Користувач<input name="user" autocomplete="username" required maxlength="64"></label><label>Пароль<input type="password" name="password" autocomplete="current-password" required maxlength="256"></label><button>Увійти</button></form></div></div></body></html>""",status_code=status)

@app.get('/login')
def login_get(): return login_page()

@app.post('/login')
async def login_post(request:Request):
    if request.headers.get('content-type','').split(';')[0]!='application/x-www-form-urlencoded': return login_page('Некоректний запит',400)
    try:
        fields=urllib.parse.parse_qs((await request.body()).decode(),max_num_fields=4)
        user=fields.get('user',[''])[0]; password=fields.get('password',[''])[0]
    except (ValueError,UnicodeError): return login_page('Некоректний запит',400)
    ip=request.client.host if request.client else 'unknown'
    if security.login_blocked(ip): return login_page('Забагато спроб. Спробуйте пізніше.',429)
    if len(user)>64 or len(password)>256: return login_page('Некоректні дані',400)
    sid=await security.login_session(request,CFG,user,password)
    if not sid: return login_page('Неправильний логін або пароль',401)
    response=Response(status_code=303,headers={'Location':'/'})
    response.set_cookie(security.COOKIE,sid,max_age=security.SESSION_TTL,httponly=True,samesite='strict',secure=request.url.scheme=='https')
    return response

@app.post('/logout')
async def logout(request:Request):
    if await form_data(request) is None: return Response(status_code=403)
    security.revoke_session(request)
    response=Response(status_code=303,headers={'Location':'/login'})
    response.delete_cookie(security.COOKIE,httponly=True,samesite='strict',secure=request.url.scheme=='https')
    return response

def traffic_rate(value):
    if value is None: return '—'
    if value>=1e9: return f'{value/1e9:.2f} Gbps'
    if value>=1e6: return f'{value/1e6:.1f} Mbps'
    if value>=1e3: return f'{value/1e3:.1f} Kbps'
    return f'{value:.0f} bps'

TRAFFIC_RANGE={'1h':3600,'24h':86400,'7d':7*86400,'30d':30*86400,'90d':90*86400,'365d':365*86400}

def traffic_history(label,host,iface,span,now):
    seconds=TRAFFIC_RANGE[span]
    # Bound graph complexity while retaining peaks; never draw fabricated zeros.
    if span in ('1h','24h'):
        step=60 if span=='1h' else 180
        sql="""SELECT ts - ts % ? AS t,AVG(rx) rx,AVG(tx) tx,MAX(rx) rx_peak,MAX(tx) tx_peak FROM traffic_samples
               WHERE nas=? AND host=? AND iface=? AND ts>=? GROUP BY t ORDER BY t"""
        args=(step,label,host,iface,now-seconds)
    else:
        period=300 if span=='7d' else 3600
        step={'7d':900,'30d':7200,'90d':21600,'365d':86400}[span]
        sql="""SELECT bucket - bucket % ? AS t,SUM(rx_sum)/SUM(n) rx,SUM(tx_sum)/SUM(n) tx,MAX(rx_peak) rx_peak,MAX(tx_peak) tx_peak
               FROM traffic_rollup WHERE nas=? AND host=? AND iface=? AND period=? AND bucket>=? GROUP BY t ORDER BY t"""
        args=(step,label,host,iface,period,now-seconds)
    with closing(db()) as c: rows=c.execute(sql,args).fetchall()
    return rows,step

@app.get('/traffic')
def traffic_page(nas:str='',iface:str='',span:str='24h',charts:Annotated[list[str] | None, Query()]=None):
    e=html.escape; now=int(time.time())
    span=span if span in TRAFFIC_RANGE else '24h'
    configured=[(m.get('name',m['host']),m['host'],port) for m in routers() for port in traffic_ports(m.get('traffic_ports'))]
    fallback=next((item for item in configured if item[0]==nas and item[2]==iface),next((item for item in configured if item[0]==nas),configured[0] if configured else None))
    body='<div class="intro"><div><h1>Трафік MikroTik</h1><p class="muted">RX / TX · вибрані інтерфейси · інтервал '+str(settings(CFG)['traffic'])+' с</p></div></div>'
    if not configured:
        return page(body+'<div class="box"><h3>Порти ще не вибрано</h3><p>Адміністратор може відкрити MikroTik → Редагувати → Моніторинг трафіку та вибрати порти.</p></div>',False,'traffic')
    def chart_key(item): return json.dumps([item[0],item[2]],ensure_ascii=False,separators=(',',':'))
    requested=set((charts or [])[:100]); chosen=[item for item in configured if chart_key(item) in requested]
    too_many=len(chosen)>8
    selected=chosen[:8] or [fallback]
    keys=[chart_key(item) for item in selected]
    body+='<div class="box"><div class="summary"><h3>Графіки · '+str(len(selected))+'</h3><span class="muted">До 8 графіків одночасно</span></div>'
    if too_many: body+='<p class="amber">Вибрано понад 8 портів. Показано перші 8.</p>'
    body+='<form method="get" action="/traffic" style="display:block"><input type="hidden" name="span" value="'+e(span)+'"><div class="traffic-picker">'
    for item in configured:
        key=chart_key(item)
        body+='<label><input type="checkbox" name="charts" value="'+e(key)+'" '+('checked' if key in keys else '')+'>'+e(item[0]+' / '+item[2])+'</label>'
    body+='</div><button>Показати вибрані графіки</button></form><div class="ranges" style="margin-top:12px">'
    for key in TRAFFIC_RANGE:
        url='/traffic?'+urllib.parse.urlencode(dict(charts=keys,span=key),doseq=True)
        body+='<a class="range '+('active' if key==span else '')+'" href="'+e(url)+'">'+key+'</a>'
    body+='</div></div><div class="traffic-grid">'
    for item in selected: body+=traffic_chart(*item,span,now)
    body+='</div>'
    body+='<div class="box scroll"><table><tr><th>MikroTik<th>Інтерфейс<th>Стан<th>RX<th>TX<th>Оновлено (UTC)</tr>'
    with CACHE_LOCK: latest=dict(TRAFFIC_LATEST)
    for label,host,port in configured:
        point=latest.get((label,host,port),{})
        seen=point.get('seen',0); fresh=bool(seen and now-seen<=max(180,settings(CFG)['traffic']*3))
        status=badge('STALE','w') if not fresh else badge('UP','ok') if point.get('running') else badge('DOWN','off') if point.get('running') is False else badge('Невідомо','w')
        url='/traffic?'+urllib.parse.urlencode(dict(nas=label,iface=port,span=span))
        body+='<tr><td>'+e(label)+'<td><a href="'+e(url)+'">'+e(port)+'</a><td>'+status+'<td>'+traffic_rate(point.get('rx') if fresh else None)+'<td>'+traffic_rate(point.get('tx') if fresh else None)+'<td>'+ (time.strftime('%d.%m %H:%M:%S',time.gmtime(seen)) if seen else '—')+'</tr>'
    body+='</table></div>'
    return page(body,True,'traffic')

def traffic_chart(label,host,port,span,now):
    e=html.escape
    rows,step=traffic_history(label,host,port,span,now)
    body='<div class="chart"><h3>'+e(label+' / '+port)+'</h3>'
    if rows:
        top=max(1,max(max(r['rx_peak'],r['tx_peak']) for r in rows))*1.10
        start=now-TRAFFIC_RANGE[span]
        def xy(ts,v):return 82+max(0,min(1,(ts-start)/TRAFFIC_RANGE[span]))*790,20+(1-v/top)*205
        body+='<div class="legend"><span>RX peak '+traffic_rate(max(r['rx_peak'] for r in rows))+'</span><span>TX peak '+traffic_rate(max(r['tx_peak'] for r in rows))+'</span></div><svg viewBox="0 0 900 270" aria-label="RX TX traffic" role="img">'
        for i in range(5):
            y=20+i*205/4; v=top*(1-i/4)
            body+=f'<line x1="82" y1="{y:.1f}" x2="872" y2="{y:.1f}" stroke="#34465f" stroke-dasharray="4 4"/><text x="4" y="{y+4:.1f}" fill="#91a3bc" font-size="11">{traffic_rate(v)}</text>'
        for i in range(5):
            x=82+i*790/4; stamp=time.strftime('%d.%m %H:%M' if span in ('1h','24h') else '%d.%m',time.gmtime(start+TRAFFIC_RANGE[span]*i/4))
            body+=f'<text x="{x:.1f}" y="251" text-anchor="{"start" if i==0 else "end" if i==4 else "middle"}" fill="#91a3bc" font-size="11">{stamp}</text>'
        for k,color in (('rx','#4ade80'),('tx','#38bdf8')):
            groups=[]; group=[]
            for r in rows:
                if group and r['t']-group[-1]['t']>max(step*2,settings(CFG)['traffic']*3):
                    groups.append(group);group=[]
                group.append(r)
            if group:groups.append(group)
            for group in groups:
                coords=[xy(r['t'],r[k]) for r in group]
                if len(coords)==1:
                    x,y=coords[0];body+=f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{color}"/>'
                else:body+='<polyline fill="none" stroke="'+color+'" stroke-width="2" points="'+' '.join(f'{x:.1f},{y:.1f}' for x,y in coords)+'"/>'
        body+='</svg><div class="legend"><span><i class="dot green"></i>RX · отримано роутером</span><span><i class="dot" style="color:#38bdf8"></i>TX · передано роутером</span></div><p class="muted">UTC · усереднення '+str(step)+' с · розриви означають відсутність даних</p>'
    else:body+='<p class="muted">Ще немає парних вимірювань. Перший запит формує базовий лічильник, наступний — швидкість.</p>'
    body+='</div>'
    return body

def badge(text, css):
    return f'<span class="t {css}">{text}</span>'


@app.get("/", response_class=HTMLResponse)
def index(q: str = "", olt: str = "", port: str = "", show: str = "", pn: int = 1, view: str = "dashboard", page_size: int = 100, city: str = "", street: str = ""):
    section = "subscribers" if view=="subscribers" else "dashboard"
    base = "/subscribers" if section=="subscribers" else "/"
    pn=max(1,pn); page_size=page_size if page_size in (100,200,300,400,500) else 100
    with closing(db()) as c:
        rows = c.execute("SELECT olt,name,mac,online,rx,ips,seen,client_macs,vlans,distance,last_active,rx_seen,client_seen,clients,rx_olt FROM onu ORDER BY online, rx IS NULL, rx,olt,name").fetchall()
    rows = [r for r in rows if r["olt"] in {o["name"] for o in CFG["olts"]}]
    city_associations={}
    if city:
        city_associations,_,_=map_snapshot(rows)
        rows=[r for r in rows if (city_associations[(r['olt'],r['name'])]['city'] or '__unmapped__')==city and (not street or (city_associations[(r['olt'],r['name'])].get('street') or '__no_street__')==street)]
    e = html.escape
    grade = lambda r: level(r["rx"]) if r["rx"] is not None else ""
    total = len(rows)
    current=[r for r in rows if time.time()-r["seen"]<=max(180,settings(CFG)["status"]*3)]
    online = sum(bool(r["online"]) for r in current)
    offline = len(current) - online
    unknown=total-len(current)
    weak = sum(grade(r) in ("увага", "критично") for r in current if r["online"] and r["rx_seen"] and time.time()-r["rx_seen"]<=settings(CFG)["signal"]*3)
    percent = 100 * online / len(current) if current else 0
    counts = [("Усього ONU", total, "", "#62c7ff", "Зареєстровані пристрої"),
              ("Online", online, "online", "#4ade80", "Активні підключення"),
              ("Offline", offline, "offline", "#fb7185", "Потребують уваги"),
              ("Слабкий сигнал", weak, "weak", "#fbbf24", "Rx ≤ −24 дБм")]
    body = '<div class="intro"><div><h1>'+("Абоненти та ONU" if section=="subscribers" else "Огляд мережі")+'</h1><div class="muted">Стан абонентських пристроїв та оптичної мережі</div></div><span class="muted">Вебсторінка оновлюється кожні 60 с</span></div>'
    if city: body += f'<div class="box"><a href="/network-map">← Карта мережі</a> · {e(city if city!="__unmapped__" else "Без прив’язки")}{(" · "+e(street if street!="__no_street__" else "Без вулиці")) if street else ""}</div>'
    body += "".join(f'<div class="box error">{e(k)}: {e(v)}</div>' for k, v in list(ERRORS.items()))
    body += '<div class="cards">' + "".join(
        f'<a class="box {"selected" if show == key else ""}" style="--tone:{tone}" href="{base}?show={key}&amp;page_size={page_size}&amp;city={e(urllib.parse.quote(city))}&amp;street={e(urllib.parse.quote(street))}">{title}<b>{n}</b><span class="muted">{hint}</span></a>'
        for title, n, key, tone, hint in counts) + "</div>"
    body += (f'<div class="box"><div class="summary"><h3>Доступність ONU</h3><strong>{percent:.1f}% online</strong></div>'
             f'<div class="meter" role="img" aria-label="Online {percent:.1f}%"><span style="width:{percent:.2f}%;background:#4ade80"></span><span style="width:{100-percent if current else 0:.2f}%;background:#fb7185"></span></div>'
             f'<div class="legend"><span><i class="dot green"></i>Online: {online}</span><span><i class="dot red"></i>Offline: {offline}</span><span>Застарілі: {unknown} · OLT: {len(CFG["olts"])}</span></div></div>')

    if section=="dashboard":
        body += '<div class="split"><div class="box"><h3>OLT · останнє опитування</h3>'
        for device in CFG["olts"]:
            label=device["name"]; st=POLL_STATE.get("snmp",{}).get(label)
            ready=st and st.get("ok") and time.time()-st.get("finished",0)<=max(180,settings(CFG)["status"]*3)
            status=badge("Немає даних","w") if not st else badge("OK","ok") if ready else badge("Перевірити","w")
            body += '<div class="device-row"><strong>'+e(label)+'</strong>'+status+'</div>'
        if not CFG["olts"]: body += '<p class="muted">OLT не налаштовано</p>'
        body += '</div><div class="box"><h3>MikroTik · кеш DHCP / ARP</h3>'
        for device in routers():
            label=device.get("name",device["host"]); st=POLL_STATE.get("nas",{}).get(label)
            with CACHE_LOCK: count=sum(len(v) for (n,k),v in NAS_CACHE.items() if n==label and k in ("dhcp","arp"))
            status=badge("Немає даних","w") if not st else badge("OK","ok") if st.get("ok") and time.time()-st.get("finished",0)<=180 else badge("Перевірити","w")
            body += '<div class="device-row"><strong>'+e(label)+'<small>'+str(count)+' записів кешу</small></strong>'+status+'</div>'
        if not routers(): body += '<p class="muted">MikroTik не налаштовано</p>'
        body += '</div></div>'

    def select(name, label, values, current):
        opts = "".join(f'<option {"selected" if v == current else ""}>{e(v)}</option>' for v in values)
        return f'<select name={name}><option value="">{label}</option>{opts}</select>'

    size_options=''.join(f'<option value="{n}" {"selected" if page_size==n else ""}>{n}</option>' for n in (100,200,300,400,500))
    body += (f'<div class=box><form action="{base}">{select("olt", "Усі OLT", sorted({r["olt"] for r in rows}), olt)}'
             f'{select("port", "Усі порти", sorted({r["name"].split(":")[0] for r in rows}), port)}'
             f'<input type=hidden name=street value="{e(street)}"><input type=hidden name=city value="{e(city)}"><input type=hidden name=show value="{e(show)}"><input name=q value="{e(q)}" placeholder="IP, MAC, абонент"><label>ONU на сторінці <select name="page_size">{size_options}</select></label><button>Знайти</button>'
             f'<a href="{base}" style="align-self:center">Скинути</a></form></div>'
             '<div class="box scroll"><div class="tablehead"><strong>Абонентські пристрої</strong><span class="muted">ONU / EPON</span></div><table><tr><th>Абонент / ONU<th>OLT<th>Стан<th>Rx ONU / OLT, дБм<th>IP / NAS (останній відомий)<th>ONU MAC<th>Client MAC (останній відомий)<th>VLAN (останній відомий)<th>Distance, m<th>Last Active (UTC)</tr>')
    matches=[]
    bi, _ = billing.load(cfg=CFG)
    cutoff=int(time.time())-max(600,settings(CFG)['fdb']*3,settings(CFG)['dhcp']*3,settings(CFG)['arp']*3)
    for r in rows:
        customer, _ = billing.match(json.loads(r['clients'] or '[]'),bi,cutoff)
        if not r['online'] or time.time()-r['seen']>max(180,settings(CFG)['status']*3): customer=None
        if ((olt and r["olt"] != olt) or (port and r["name"].split(":")[0] != port)
                or (show == "online" and (not r["online"] or time.time()-r["seen"]>max(180,settings(CFG)["status"]*3)))
                or (show == "offline" and (r["online"] or time.time()-r["seen"]>max(180,settings(CFG)["status"]*3)))
                or (show == "weak" and (grade(r) not in ("увага", "критично") or not r["online"] or not r["rx_seen"] or time.time()-r["rx_seen"]>settings(CFG)["signal"]*3 or time.time()-r["seen"]>max(180,settings(CFG)["status"]*3)))
                or (show == "unknown" and time.time()-r["seen"]<=max(180,settings(CFG)["status"]*3))
                or (show == "matched" and not customer) or (show == "unmatched" and customer)
                or q.lower() not in f'{r["name"]} {r["mac"]} {r["ips"]} {r["client_macs"]} {r["vlans"]} {json.dumps(customer or {},ensure_ascii=False)}'.lower()):
            continue
        matches.append((r,customer))
    displayed=len(matches); pages=max(1,(displayed+page_size-1)//page_size); pn=min(pn,pages)
    for r,customer in matches[(pn-1)*page_size:pn*page_size]:
        state = badge("online", "ok") if r["online"] else badge("offline", "off")
        if time.time() - r["seen"] > max(180, settings(CFG)["status"]*3):
            state += " " + badge("stale", "w")
        signal = "—" if r["rx"] is None else badge(
            r["rx"], {"увага": "w", "критично": "c", "норма": "ok"}.get(grade(r), "w"))
        if r['rx'] is not None and (not r['rx_seen'] or time.time()-r['rx_seen']>settings(CFG)['signal']*3): signal+=' '+badge('stale','w')
        link = "/onu?" + urllib.parse.urlencode({"olt": r["olt"], "name": r["name"]})
        body += (f'<tr><td><a href="{e(link)}">{e(customer["name"] if customer else r["name"])}</a><br><span class="muted">{e(r["name"] if customer else "Не зіставлено")}</span><td>{e(r["olt"])}<td>{state}'
                 f'<td>{signal} / {r["rx_olt"] if r["rx_olt"] is not None else "—"}<td>{e(r["ips"] or "—")}' + (f'<br><span class="muted">{time.strftime("%Y-%m-%d %H:%M UTC",time.gmtime(r["client_seen"]))}</span>' if r['client_seen'] else '') + f'<td>{e(r["mac"])}<td>{e(r["client_macs"] or "—")}<td>{e(r["vlans"] or "—")}<td>{r["distance"] if r["distance"] is not None else "—"}<td>{time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["last_active"])) if r["last_active"] else "—"}')
    if not displayed or (pn-1)*page_size>=displayed:
        body += '<tr><td colspan="10" class="empty">Немає ONU за вибраними фільтрами</td></tr>'
    def page_link(n,label):
        return f'<a class="range" href="?{e(urllib.parse.urlencode(dict(q=q,olt=olt,port=port,show=show,pn=n,page_size=page_size,city=city,street=street)))}">{label}</a>'
    numbers=sorted({1,pages,*range(max(1,pn-2),min(pages,pn+2)+1)})
    links=(page_link(pn-1,'← Назад') if pn>1 else '')+' '.join(page_link(n,n) if n!=pn else f'<span class="range active">{n}</span>' for n in numbers)+(page_link(pn+1,'Далі →') if pn<pages else '')
    summary=f'<div class="pagination"><span>Сторінка {pn} / {pages} · знайдено {displayed} із {total} ONU · показано {min(displayed,(pn-1)*page_size+1) if displayed else 0}–{min(displayed,pn*page_size)}</span><div class="ranges">{links}</div></div>'
    # Same navigation above and below the table; no need to scroll 500 rows.
    body=body.replace('<table><tr><th>Абонент / ONU',summary+'<table><tr><th>Абонент / ONU',1)
    return page(body+'</table>'+summary+'</div>', section=section)



@app.get("/subscribers", response_class=HTMLResponse)
def subscribers(q: str = "", olt: str = "", port: str = "", show: str = "", pn: int = 1, page_size: int = 100, city: str = "", street: str = ""):
    return index(q,olt,port,show,pn,"subscribers",page_size,city,street)

@app.get("/billing", response_class=HTMLResponse)
def billing_page(msg:str=""):
    bi, billing_status=billing.load(cfg=CFG)
    now=time.time(); p=settings(CFG)
    cutoff=now-max(600,p['fdb']*3,p['dhcp']*3,p['arp']*3)
    with closing(db()) as c:
        rows=c.execute("SELECT olt,online,seen,clients FROM onu").fetchall()
    active={o["name"] for o in CFG["olts"]}
    rows=[r for r in rows if r["olt"] in active]
    matched=sum(bool(billing.match(json.loads(r['clients'] or '[]'),bi,cutoff)[0]) for r in rows if r['online'] and now-r['seen']<=max(180,p['status']*3))
    body='<div class="intro"><div><h1>Білінг</h1><p class="muted">'+html.escape(billing_status)+'</p></div>'+badge("READ ONLY","ok")+'</div>'
    body+='<div class="cards"><div class="box">Усього ONU<b>'+str(len(rows))+'</b></div><a class="box" style="--tone:#4ade80" href="/subscribers?show=matched">Зіставлено<b>'+str(matched)+'</b></a><a class="box" style="--tone:#fbbf24" href="/subscribers?show=unmatched">Без підтвердження<b>'+str(len(rows)-matched)+'</b></a></div>'
    body+='<div class="box"><h3>Джерело даних</h3><p>ABillS MariaDB або CSV: <code>data/subscribers.csv</code>.</p><p class="muted">IP, DHCP та тарифи змінюються виключно в білінгу. Система не прив’язує абонента, якщо збіг неоднозначний або застарілий.</p><a href="/subscribers">Відкрити абонентів →</a></div>'
    if msg: body+='<div class="box">'+html.escape(msg)+'</div>'
    if security.IDENTITY.get() and security.IDENTITY.get()[1]=='admin':
        b=billing.config(CFG);e=html.escape
        mode=b.get('mode','csv')
        body+='<div class="box"><h3>Налаштування підключення ABillS</h3><form method="post" action="/billing/config" class="poll-grid">'
        body+='<label>Джерело<select name="mode"><option value="csv" '+('selected' if mode=='csv' else '')+'>CSV</option><option value="abills" '+('selected' if mode=='abills' else '')+'>ABillS MariaDB</option></select></label>'
        for k,label,default,kind in [('host','Локальна IP-адреса MariaDB','','text'),('port','Порт',3306,'number'),('database','База даних','abills','text'),('user','Користувач','fiber_noc','text'),('interval','Інтервал, секунд (300–3600)',300,'number')]:
            body+='<label>'+e(label)+field(k,label,b.get(k,default),kind)+'</label>'
        body+='<label>Пароль (порожній — без змін)'+field('password','Новий пароль','','password')+'</label>'
        body+='<label><span>TLS із перевіркою сертифіката</span><input type="checkbox" name="tls" value="yes" '+('checked' if b.get('tls') else '')+'></label>'
        mapping='\n'.join(str(k)+'='+v for k,v in (b.get('nas_map') or {}).items())
        body+='<label style="grid-column:1/-1">Необов’язкова прив’язка NAS ABillS: ID=назва MikroTik (один запис на рядок)<textarea name="nas_map" rows="4" style="background:#0c1521;color:var(--fg);border:1px solid var(--line);border-radius:6px">'+e(mapping)+'</textarea></label>'
        body+='<p class="muted" style="grid-column:1/-1">Назви NAS: '+e(', '.join(m.get('name',m['host']) for m in routers()))+'. Без прив’язки — тільки унікальний збіг IP та MAC. Для TLS потрібен довірений сертифікат, чинний для вказаної IP.</p><button>Зберегти й синхронізувати</button></form></div>'
        if mode=='abills': body+='<div class="box"><form method="post" action="/billing/sync"><button>Синхронізувати зараз</button><span class="muted">Один фоновий запит, не раніше ніж за 60 с після останньої спроби.</span></form></div>'
    return page(body,False,"billing")

def billing_back(msg):
    return Response(status_code=303,headers={'Location':'/billing?'+urllib.parse.urlencode({'msg':msg})})

@app.post('/billing/config')
async def billing_config_save(request:Request):
    global CFG
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    mode=f.get('mode')
    if mode not in ('csv','abills'): return billing_back('Некоректний режим')
    old=billing.config(CFG); b=dict(old,mode=mode)
    if mode=='abills':
        try:
            import ipaddress
            host=ipaddress.ip_address(f.get('host',''))
            if not host.is_private or host.is_loopback or host.is_unspecified or host.is_multicast or host.is_link_local or not security.allowed_device(str(host),CFG): raise ValueError()
            port=int(f.get('port','3306')); seconds=int(f.get('interval','300'))
            database=f.get('database',''); user=f.get('user','')
            password=f.get('password') or old.get('password','')
            if not 1<=port<=65535 or not 300<=seconds<=3600 or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',database) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',user) or not password or len(password)>1024: raise ValueError()
            nas_map={}; names={m.get('name',m['host']) for m in routers()}
            for line in f.get('nas_map','').splitlines():
                if not line.strip(): continue
                key,sep,name=line.partition('='); key=key.strip();name=name.strip()
                if not sep or not key.isdecimal() or not 1<=int(key)<=65535 or name not in names or str(int(key)) in nas_map: raise ValueError()
                nas_map[str(int(key))]=name
            b=dict(mode=mode,host=str(host),port=port,database=database,user=user,password=password,interval=seconds,tls=f.get('tls')=='yes',nas_map=nas_map)
        except (ValueError,TypeError): return billing_back('Перевірте локальну IP, порт, базу, користувача, пароль, інтервал і прив’язку NAS.')
    updated=dict(CFG,billing=b)
    save_config(updated);CFG=updated
    billing.WAKE.set()
    return billing_back('Збережено. Синхронізація виконується фоново.')

@app.post('/billing/sync')
async def billing_sync(request:Request):
    if await form_data(request) is None: return Response(status_code=403)
    if billing.config(CFG).get('mode')!='abills': return billing_back('ABillS не ввімкнено')
    billing.WAKE.set()
    return billing_back('Запит на фонову синхронізацію прийнято.')

def billing_worker():
    signature=None; last_attempt=0; next_due=0; next_map=0
    while True:
        b=dict(billing.config(CFG)); now=time.monotonic()
        if b.get('mode')!='abills':
            signature=None; next_due=0
        else:
            try:
                key=billing.db_signature(b)
                if key!=signature:
                    signature=key;next_due=0
                manual=billing.WAKE.is_set()
                if (now>=next_due or manual) and (not last_attempt or now-last_attempt>=60):
                    billing.WAKE.clear()
                    if security.allowed_device(b.get('host'),CFG): billing.refresh_abills(b)
                    last_attempt=time.monotonic()
                    next_due=last_attempt+billing.interval(b)
            except Exception as exc: security.LOG.warning('Billing worker: %s',type(exc).__name__)
        if now>=next_map:
            next_map=now+60
            try: refresh_map_links()
            except Exception as exc: security.LOG.warning('Map links: %s',type(exc).__name__)
        time.sleep(2)


def map_snapshot(rows=None):
    with closing(db()) as c:
        if rows is None:
            rows=c.execute('SELECT olt,name,mac,online,seen,clients FROM onu').fetchall()
        rows=[r for r in rows if r['olt'] in {o['name'] for o in CFG['olts']}]
        links={(r['olt'],r['name']):r for r in c.execute('SELECT * FROM onu_billing_link')}
        coords={r['city']:(r['lat'],r['lon']) for r in c.execute('SELECT * FROM map_location')}
    index,status=billing.load(cfg=CFG)
    associations,updates=network_map.associations(rows,links,index,CFG,settings(CFG))
    return associations,coords,status

def refresh_map_links():
    # Read from the local cache only. No additional MariaDB, SNMP or Telnet traffic.
    with closing(db()) as c:
        rows=c.execute('SELECT olt,name,mac,online,seen,clients FROM onu').fetchall()
    rows=[r for r in rows if r['olt'] in {o['name'] for o in CFG['olts']}]
    bi,_=billing.load(cfg=CFG)
    _,updates=network_map.associations(rows,{},bi,CFG,settings(CFG))
    with closing(db()) as c,c:
        c.executemany('INSERT OR REPLACE INTO onu_billing_link VALUES(?,?,?,?,?,?,?)',updates)
        c.execute('DELETE FROM onu_billing_link WHERE seen<?',(int(time.time())-network_map.LIFETIME,))


def map_layer_controls(mode,url,lat,lon,z):
    e=html.escape
    return ''.join(f'<a class="range {"active" if mode==n else ""}" href="{e(url(n))}">{label}</a>' for n,label in ((0,"Схема"),(1,"OpenStreetMap"),(2,"Супутник EOX"))) + f'<a class="range" href="{e(network_map.google_satellite(lat,lon,z))}" target="_blank" rel="noopener noreferrer">Google супутник ↗</a>'

def map_tile_html(mode,z,left,top):
    return ''.join(f'<img alt="" src="{html.escape(src)}" style="position:absolute;left:{x:.5f}%;top:{y:.5f}%;width:{w+.002:.5f}%;height:{h+.002:.5f}%;max-width:none">' for src,x,y,w,h in network_map.basemap_tiles(mode,z,left,top))

def map_attribution(mode):
    if mode==1:
        text='© <a style="color:#155e75" href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap contributors</a> · <a style="color:#155e75" href="https://www.openstreetmap.org/fixthemap" target="_blank" rel="noopener noreferrer">Виправити карту</a>'
    elif mode==2:
        text='Sentinel-2 cloudless · <a style="color:#155e75" href="https://s2maps.eu/" target="_blank" rel="noopener noreferrer">EOX IT Services GmbH</a> (Contains modified Copernicus Sentinel data 2016 &amp; 2017) · <a style="color:#155e75" href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>'
    else:return ''
    return '<div style="position:absolute;bottom:0;right:0;background:white;color:#222;padding:2px 5px;z-index:4;font-size:11px;max-width:100%">'+text+'</div>'

def map_layer_notice(mode):
    if mode==2:return '<p class="muted">Архівні супутникові знімки 2016–2017, приблизно 10 м/піксель. Збільшення не додає нових деталей. Для детального перегляду відкрийте Google супутник.</p>'
    return ''

@app.get('/network-map')
def network_map_page(city:str='',lat:float|None=None,lon:float|None=None,z:int|None=None,tiles:int=0,msg:str=''):
    e=html.escape
    associations,coords,status=map_snapshot()
    groups=network_map.aggregate(associations)
    placed={k:coords[k] for k in groups if k and k in coords}
    if city and city in placed and (lat is None or lon is None):
        lat,lon=placed[city]; z=12 if z is None else z
    try: lat,lon,z,left,top,images=network_map.viewport(list(placed.values()),lat,lon,z)
    except (ValueError,OverflowError): lat,lon,z,left,top,images=network_map.viewport(list(placed.values()))
    tiles=network_map.basemap_mode(tiles)
    role=security.IDENTITY.get()
    admin=bool(role and role[1]=='admin')
    def url(**extra):
        return '/network-map?'+urllib.parse.urlencode(dict(city=city,lat=round(lat,6),lon=round(lon,6),z=z,tiles=tiles)|extra)
    def link(k='',state=''):
        return '/subscribers?'+urllib.parse.urlencode(dict(city=k or '__unmapped__',show=state))
    total=len(associations); mapped=sum(g['total'] for k,g in groups.items() if k)
    onmap=sum(groups[k]['total'] for k in placed)
    offline=sum(g['offline'] for g in groups.values())
    body=f'<div class="intro"><div><h1>Карта мережі</h1><div class="muted">{e(status)} · групування за населеним пунктом ABillS</div></div><a href="{e(url())}">↻ Оновити</a></div>'
    if msg: body+=f'<div class="box">{e(msg[:180])}</div>'
    body+='<div class="cards">'+''.join(f'<div class="box" style="--tone:{tone}">{title}<b>{n}</b><span class="muted">{hint}</span></div>' for title,n,tone,hint in [('ONU',total,'#62c7ff','Усі зареєстровані'),('Прив’язано',mapped,'#4ade80',f'{len([k for k in groups if k])} населених пунктів'),('На карті',onmap,'#38bdf8',f'{len(placed)} з координатами'),('Offline',offline,'#fb7185','Лише актуальні дані')])+'</div>'
    body+='<div class="box"><div class="summary"><h3>Географія підключень</h3><div class="ranges"><a class="range" href="/network-map/streets">Вулиці</a>'
    body+=f'<a class="range" href="{e(url(z=max(3,z-1)))}">−</a><a class="range" href="{e(url(z=min(18,z+1)))}">+</a><a class="range" href="/network-map?tiles={tiles}">Усі точки</a>'+map_layer_controls(tiles,lambda n:url(tiles=n),lat,lon,z)+'</div></div>'
    cx,cy=network_map.project(lat,lon,z)
    body+='<div class="ranges" style="margin-bottom:8px">'
    for label,dx,dy in [('←',-220,0),('↑',0,-160),('↓',0,160),('→',220,0)]:
        pl,po=network_map.unproject(cx+dx,cy+dy,z); pl=max(-85,min(85,pl))
        body+=f'<a class="range" href="{e(url(lat=round(pl,6),lon=round(po,6)))}">{label}</a>'
    body+='<span class="muted">Масштаб '+str(z)+'</span></div>'
    body+='<div style="position:relative;aspect-ratio:3/2;overflow:hidden;background-color:#162938;background-image:linear-gradient(#293f50 1px,transparent 1px),linear-gradient(90deg,#293f50 1px,transparent 1px);background-size:8% 12%;border-radius:8px">'
    body+=map_tile_html(tiles,z,left,top)
    for k,(plat,plon) in placed.items():
        x,y=network_map.project(plat,plon,z); px=(x-left)/network_map.W*100;py=(y-top)/network_map.H*100
        if not (0<=px<=100 and 0<=py<=100): continue
        g=groups[k]; tone='#be123c' if g['offline'] else '#92620c' if g['unknown'] else '#166534'
        body+=f'<a href="{e(url(city=k,lat=plat,lon=plon,z=max(z,10)))}" title="{e(g["label"])} · Online {g["online"]} / Offline {g["offline"]} / Невідомо {g["unknown"]}" style="position:absolute;z-index:{3 if city==k else 2};left:{px:.3f}%;top:{py:.3f}%;transform:translate(-50%,-50%);text-align:center;background:{tone};color:white;border:2px solid white;border-radius:16px;padding:4px 8px;white-space:nowrap;font-weight:bold;box-shadow:0 2px 8px #0008">{g["total"]}<small style="display:block;font-size:10px">{e(g["label"])}</small></a>'
    if not placed:
        body+='<div style="position:absolute;inset:0;display:grid;place-items:center;pointer-events:none"><span style="background:#101925ee;padding:18px;border-radius:8px;text-align:center">Щоб показати ONU на карті, додайте координати населених пунктів у таблиці нижче.</span></div>'
    body+=map_attribution(tiles)
    body+='</div><div class="legend" style="margin-top:10px"><span style="color:#4ade80">● Online</span><span style="color:#fb7185">● Є Offline</span><span style="color:#fbbf24">● Є невідомий стан</span></div><p class="muted">Зовнішні підкладки необов’язкові: браузер запитує лише фрагменти карти. ПІБ, адреси будинків і MAC не передаються.</p>'+map_layer_notice(tiles)+'</div>'
    if city in groups and city:
        g=groups[city]
        body+=f'<div class="box"><h2>{e(g["label"])}</h2><div class="ranges"><a class="range" href="{e(link(city))}">Усі ONU: {g["total"]}</a><a class="range" href="{e(link(city,"online"))}">Online: {g["online"]}</a><a class="range" href="{e(link(city,"offline"))}">Offline: {g["offline"]}</a><a class="range" href="{e(link(city,"unknown"))}">Невідомо: {g["unknown"]}</a></div></div>'
    body+='<div class="box scroll"><div class="tablehead"><strong>Населені пункти</strong><span class="muted">Остання підтверджена прив’язка офлайн ONU · до 30 днів</span></div><table><tr><th>Населений пункт<th>ONU<th>Online<th>Offline<th>Невідомо<th>На карті<th>Координати</tr>'
    for k,g in sorted(groups.items(),key=lambda x:(not bool(x[0]),-x[1]['offline'],x[1]['label'].casefold())):
        geo=coords.get(k); focus=url(city=k,lat=geo[0],lon=geo[1],z=12) if geo else url(city=k)
        body+=f'<tr><td><a href="{e(focus if k else link())}">{e(g["label"])}</a>{f'<br><a href="/network-map/streets?{e(urllib.parse.urlencode(dict(city=k,tiles=tiles)))}">Вулиці →</a>' if k else ''}<td><a href="{e(link(k))}">{g["total"]}</a><td><a style="color:#86efac" href="{e(link(k,"online"))}">{g["online"]}</a><td><a style="color:#fda4af" href="{e(link(k,"offline"))}">{g["offline"]}</a><td><a href="{e(link(k,"unknown"))}">{g["unknown"]}</a><td>'+('✓' if geo else '—')+'<td>'
        if k and admin:
            search='https://www.openstreetmap.org/search?'+urllib.parse.urlencode(dict(query=g['label']+', Україна'))
            body+=f'<form method="post" action="/network-map/location"><input type="hidden" name="city" value="{e(k)}"><input aria-label="Широта" name="lat" type="number" min="-85" max="85" step="any" required placeholder="Широта" value="{geo[0] if geo else ""}" style="width:105px"><input aria-label="Довгота" name="lon" type="number" min="-180" max="180" step="any" required placeholder="Довгота" value="{geo[1] if geo else ""}" style="width:105px"><button>Зберегти</button><a href="{e(search)}" target="_blank" rel="noopener noreferrer">Знайти</a></form>'
        elif geo: body+=f'{geo[0]:.5f}, {geo[1]:.5f}'
        else: body+='—'
        body+='</tr>'
    if not groups: body+='<tr><td colspan="7" class="empty">Немає даних ONU</td></tr>'
    body+='</table></div><p class="muted">Без прив’язки: немає підтвердженого IP+MAC або в ABillS не вказано місто/село. Невідомо: останнє опитування OLT застаріле. Карта не опитує мережу додатково.</p>'
    return page(body,refresh=False,section='map')


@app.post('/network-map/location')
async def network_map_location(request:Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    def back(msg):
        return Response(status_code=303,headers={'Location':'/network-map?'+urllib.parse.urlencode(dict(msg=msg))})
    k=network_map.city_key(f.get('city'))
    try: lat,lon=network_map.coordinates(f.get('lat'),f.get('lon'))
    except (ValueError,TypeError): return back('Некоректні координати')
    def save():
        a,_,_=map_snapshot()
        if not k or k not in network_map.aggregate(a): return False
        with closing(db()) as c,c: c.execute('INSERT OR REPLACE INTO map_location VALUES(?,?,?)',(k,lat,lon))
        return True
    if not await run_in_threadpool(save): return back('Населений пункт не знайдено')
    return back('Координати збережено')


STREET_LOCK=threading.Lock()
STREET_JOB={'running':False,'msg':'','last':0}

def street_back(city='',msg=''):
    return Response(status_code=303,headers={'Location':'/network-map/streets?'+urllib.parse.urlencode(dict(city=city,msg=msg))})

def street_cache():
    with closing(db()) as c:
        return {(r['city'],r['street']):dict(r) for r in c.execute('SELECT * FROM map_street')}

def street_job(city):
    try:
        a,coords,_=map_snapshot()
        cities={k:v for k,v in coords.items() if k in network_map.aggregate(a)}
        selected=[city] if city else sorted(cities)
        cache=street_cache()
        pending=[(k,s) for k in selected if k in cities for s in network_map.street_groups(a,k) if s and (k,s) not in cache]
        if not pending:
            message='Немає нових вулиць для пошуку'
        else:
            points=[cities[k] for k in sorted({k for k,_ in pending})]
            roads=network_map.road_index(network_map.fetch_roads(points))
            records=[]
            for k,s in pending:
                pt,status=network_map.suggest_street(k,s,cities,roads)
                records.append((k,s,*(pt or (None,None)),status,int(time.time())))
            with closing(db()) as c,c:
                c.executemany('INSERT OR IGNORE INTO map_street VALUES(?,?,?,?,?,?)',records)
            message=f'Знайдено кандидатів: {sum(r[4]=="candidate" for r in records)} / {len(records)}. Перевірте і підтвердьте.'
    except Exception as exc:
        security.LOG.warning('Street import: %s',type(exc).__name__)
        message='Не вдалося отримати дороги OSM. Перевірте інтернет або виберіть одне місто. Повторіть пізніше.'
    finally:
        with STREET_LOCK: STREET_JOB.update(running=False,msg=message,last=time.monotonic())

@app.get('/network-map/streets')
def streets_page(city:str='',tiles:int=0,msg:str='',zoom:int|None=None):
    e=html.escape; a,coords,bs=map_snapshot(); cities=network_map.aggregate(a)
    city=city if city in cities and city else ''
    cache=street_cache(); tiles=network_map.basemap_mode(tiles)
    identity=security.IDENTITY.get(); admin=bool(identity and identity[1]=='admin')
    with STREET_LOCK: job=dict(STREET_JOB)
    def url(k='',**kw):return '/network-map/streets?'+urllib.parse.urlencode(dict(city=k,tiles=tiles)|kw)
    def sub(s,state=''):return '/subscribers?'+urllib.parse.urlencode(dict(city=city,street=s or '__no_street__',show=state))
    body=f'<div class="intro"><div><a href="/network-map">← Карта мережі</a><h1>Карта вулиць</h1><div class="muted">{e(bs)}</div></div><a class="range" href="{e(url(city))}">↻ Оновити</a></div>'
    if msg or job['msg']:body+=f'<div class="box">{e(msg[:200] or job["msg"])}</div>'
    if job['running']:body+='<div class="box"><strong>Триває фоновий пошук доріг OSM…</strong><p>Оновіть сторінку для результату.</p></div>'
    body+='<div class="box"><form method="get" action="/network-map/streets"><label>Населений пункт <select name="city"><option value="">Усі населені пункти</option>'
    for k,g in sorted(cities.items(),key=lambda x:x[1]['label']):
        if k:body+=f'<option value="{e(k)}" {"selected" if k==city else ""}>{e(g["label"])}</option>'
    body+=f'</select></label><input type=hidden name=tiles value="{tiles}"><button>Відкрити</button></form>'
    if admin:
        body+=f'<form method="post" action="/network-map/streets/search" style="margin-top:12px"><input type=hidden name=city value="{e(city)}"><label><input type=checkbox name=confirm value=yes required> Дозволити одноразовий запит публічних доріг OSM за межами карти (без адрес абонентів)</label><button {"disabled" if job["running"] else ""}>Знайти координати вулиць</button></form>'
    body+='<p class="muted">Зовнішній запит містить лише географічні межі району. Назви вулиць зіставляються локально. Кандидати потребують перевірки адміністратором. © <a href="https://www.openstreetmap.org/copyright" rel="noopener noreferrer" target="_blank">OpenStreetMap contributors</a></p></div>'
    if not city:
        body+='<div class="box scroll"><table><tr><th>Населений пункт<th>Вулиць<th>На карті<th>Кандидатів<th>Без координат</tr>'
        for k,g in sorted(cities.items(),key=lambda t:t[1]['label']):
            if not k:continue
            ss=network_map.street_groups(a,k); keys=[s for s in ss if s]
            confirmed=sum(cache.get((k,s),{}).get('status')=='confirmed' for s in keys)
            candidate=sum(cache.get((k,s),{}).get('status')=='candidate' for s in keys)
            body+=f'<tr><td><a href="{e(url(k))}">{e(g["label"])}</a><td>{len(keys)}<td>{confirmed}<td>{candidate}<td>{len(keys)-confirmed-candidate}</tr>'
        return page(body+'</table></div>',False,'map')
    groups=network_map.street_groups(a,city)
    placed={s:(r['lat'],r['lon']) for (k,s),r in cache.items() if k==city and s in groups and r['status']=='confirmed'}
    candidates={s:(r['lat'],r['lon']) for (k,s),r in cache.items() if k==city and s in groups and r['status']=='candidate'}
    visible=placed|candidates
    origin=coords.get(city)
    points=list(visible.values())
    lat,lon,z,left,top,images=network_map.viewport(points,*(origin or (None,None)),z=13 if origin else None)
    # Fit to all candidate/confirmed points around the selected locality.
    if points:lat,lon,z,left,top,images=network_map.viewport(points)
    if zoom is not None:lat,lon,z,left,top,images=network_map.viewport(points,lat,lon,zoom)
    body+=f'<div class="box"><div class="summary"><h2>{e(cities[city]["label"])}</h2><div class="ranges"><a class="range" href="{e(url(city,zoom=max(3,z-1)))}">−</a><a class="range" href="{e(url(city,zoom=min(18,z+1)))}">+</a>'+map_layer_controls(tiles,lambda n:url(city,tiles=n,zoom=z),lat,lon,z)+'</div></div><p>Вулиць: '+str(len([s for s in groups if s]))+' · Підтверджено: '+str(len(placed))+' · Кандидатів: '+str(len(candidates))+'</p>'
    body+='<div style="position:relative;aspect-ratio:3/2;overflow:hidden;background:#162938;border-radius:8px">'
    body+=map_tile_html(tiles,z,left,top)
    for s,(plat,plon) in visible.items():
        x,y=network_map.project(plat,plon,z);px=(x-left)/network_map.W*100;py=(y-top)/network_map.H*100
        if not(0<=px<=100 and 0<=py<=100):continue
        g=groups[s];tone='#475569' if s in candidates else '#be123c' if g['offline'] else '#92620c' if g['unknown'] else '#166534'
        body+=f'<a href="{e(sub(s))}" title="{e(g["label"])} · Online {g["online"]} / Offline {g["offline"]}" style="position:absolute;left:{px:.3f}%;top:{py:.3f}%;transform:translate(-50%,-50%);background:{tone};color:white;border:2px solid white;border-radius:15px;padding:4px 8px;font-size:12px;white-space:nowrap;text-align:center">{g["total"]}{"?" if s in candidates else ""}<small style="display:block">{e(g["label"])}</small></a>'
    if not visible:body+='<div style="position:absolute;inset:0;display:grid;place-items:center">Знайдіть або додайте координати вулиць.</div>'
    body+=map_attribution(tiles)
    body+='</div><p class="muted">Зелений — Online; червоний — є Offline; жовтий — невідомий стан; сірий із ? — непідтверджена точка.</p>'+map_layer_notice(tiles)+'</div>'
    if admin and candidates:body+=f'<div class="box"><form method="post" action="/network-map/streets/confirm"><input type=hidden name=city value="{e(city)}"><label><input type=checkbox name=confirm value=yes required> Перевірив усі сірі точки цього населеного пункту</label><button>Підтвердити знайдені ({len(candidates)})</button></form></div>'
    body+='<div class="box scroll"><table><tr><th>Вулиця<th>ONU<th>Online<th>Offline<th>Невідомо<th>Геокодування<th>Координати</tr>'
    labels={'confirmed':'Підтверджено','candidate':'Кандидат','not_found':'Не знайдено','ambiguous':'Неоднозначно','missing_city':'Немає міста'}
    for s,g in sorted(groups.items(),key=lambda t:(not bool(t[0]),-t[1]['offline'],t[1]['label'])):
        r=cache.get((city,s),{}); status=labels.get(r.get('status'),'Не шукали')
        body+=f'<tr><td><a href="{e(sub(s))}">{e(g["label"])}</a><td>{g["total"]}<td><a href="{e(sub(s,"online"))}">{g["online"]}</a><td><a href="{e(sub(s,"offline"))}">{g["offline"]}</a><td><a href="{e(sub(s,"unknown"))}">{g["unknown"]}</a><td>{status}<td>'
        if s and admin:
            body+=f'<form method="post" action="/network-map/streets/save"><input type=hidden name=city value="{e(city)}"><input type=hidden name=street value="{e(s)}"><input aria-label="Широта" name=lat type=number step=any min=-85 max=85 required placeholder="Широта" value="{r["lat"] if r.get("lat") is not None else ""}" style="width:105px"><input aria-label="Довгота" name=lon type=number step=any min=-180 max=180 required placeholder="Довгота" value="{r["lon"] if r.get("lon") is not None else ""}" style="width:105px"><button>Зберегти</button></form>'
        elif r.get('lat') is not None:body+=f'{r["lat"]:.5f}, {r["lon"]:.5f}'
        else:body+='—'
        if r.get('lat') is not None and r.get('lon') is not None:
            body+=f'<a href="{e(network_map.google_satellite(r["lat"],r["lon"],17))}" target="_blank" rel="noopener noreferrer">Google супутник ↗</a>'
        body+='</tr>'
    return page(body+'</table></div>',False,'map')

@app.post('/network-map/streets/search')
async def street_search(request:Request):
    f=await form_data(request)
    if f is None:return Response(status_code=403)
    city=network_map.city_key(f.get('city'))
    if f.get('confirm')!='yes':return street_back(city,'Потрібне підтвердження')
    with STREET_LOCK:
        if STREET_JOB['running'] or STREET_JOB['last'] and time.monotonic()-STREET_JOB['last']<120:
            return street_back(city,'Пошук виконується або був щойно запущений')
        STREET_JOB.update(running=True,msg='')
    threading.Thread(target=street_job,args=(city,),daemon=True).start()
    return street_back(city,'Запит прийнято')

@app.post('/network-map/streets/save')
async def street_save(request:Request):
    f=await form_data(request)
    if f is None:return Response(status_code=403)
    city=network_map.city_key(f.get('city')); street=network_map.street_key(f.get('street'))
    try:lat,lon=network_map.coordinates(f.get('lat'),f.get('lon'))
    except (ValueError,TypeError):return street_back(city,'Некоректні координати')
    def save():
        a,_,_=map_snapshot()
        if not city or not street or street not in network_map.street_groups(a,city):return False
        with closing(db()) as c,c:c.execute('INSERT OR REPLACE INTO map_street VALUES(?,?,?,?,?,?)',(city,street,lat,lon,'confirmed',int(time.time())))
        return True
    return street_back(city,'Координати збережено' if await run_in_threadpool(save) else 'Вулицю не знайдено')

@app.post('/network-map/streets/confirm')
async def street_confirm(request:Request):
    f=await form_data(request)
    if f is None:return Response(status_code=403)
    city=network_map.city_key(f.get('city'))
    if not city or f.get('confirm')!='yes':return street_back(city,'Потрібне підтвердження')
    def confirm():
        with closing(db()) as c,c:c.execute("UPDATE map_street SET status='confirmed' WHERE city=? AND status='candidate'",(city,))
    await run_in_threadpool(confirm)
    return street_back(city,'Вулиці підтверджено')

@app.get("/onu", response_class=HTMLResponse)
def onu(olt: str, name: str, days: int = 7):
    target = next((o for o in CFG["olts"] if o["name"] == olt), None)
    if not target or not re.fullmatch(r"EPON\d+/\d+:\d+", name):
        return Response(status_code=404)
    days = days if days in (1, 7, 30, 90) else 7
    now = int(time.time())
    with closing(db()) as c:
        r = c.execute("SELECT * FROM onu WHERE olt=? AND name=?", (olt, name)).fetchone()
        data = c.execute("SELECT ts, rx FROM history WHERE olt=? AND name=? AND ts>=? AND rx IS NOT NULL ORDER BY ts", (olt, name, now-days*86400)).fetchall()
        olt_data=c.execute("SELECT ts,rx FROM olt_rx_history WHERE olt=? AND name=? AND ts>=? ORDER BY ts",(olt,name,now-days*86400)).fetchall()
    if r is None:
        return Response(status_code=404)
    e = html.escape
    def val(v):
        return e(str(v)) if v is not None and v != "" else "—"
    def stamp(v):
        return time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(v)) if v else "—"
    stale = now-r["seen"] > max(180, settings(CFG)["status"]*3) or olt in ERRORS
    state = badge("STALE", "w") if stale else badge("● ONLINE", "ok") if r["online"] else badge("● OFFLINE", "off")
    meta = json.loads(r["details"] or "{}")
    optical = meta.get("optical", {})
    signal = (r["rx"] if r["rx"] is not None else optical.get("rx_dbm")) if r["online"] else None
    tone = {"норма":"#4ade80","увага":"#fbbf24","критично":"#fb7185","зависокий":"#fbbf24"}.get(level(signal), "#91a3bc") if signal is not None else "#91a3bc"
    def tile(label, value, hint, color="#e7eef9"):
        return f'<div class="box onu-tile"><span class="muted">{e(label)}</span><strong style="color:{color}">{val(value)}</strong><span class="muted">{e(hint)}</span></div>'
    body = f'<div class="onu-detail"><p><a href="/subscribers">← Усі ONU</a></p><div class="intro"><div><span class="muted">{e(olt)} / {e(name.split(":")[0])}</span><h1>{e(name)}</h1><span class="muted">Останнє опитування: {stamp(r["seen"])}</span></div><div>{state} <a class="range" href="?{e(urllib.parse.urlencode({"olt":olt,"name":name,"days":days}))}">Оновити</a></div></div>'
    bi, billing_status = billing.load(cfg=CFG)
    cutoff=now-max(600,settings(CFG)['fdb']*3,settings(CFG)['dhcp']*3,settings(CFG)['arp']*3)
    customer, matching = billing.match(json.loads(r['clients'] or '[]'),bi,cutoff)
    if stale or not r['online']: customer=None; matching='Немає свіжого підтвердження'
    body += '<div class="box customer-card"><h3>Абонент · білінг</h3><p class="muted">'+e(billing_status+' · '+matching)+'</p>'
    if customer:
        body += '<h1>'+e(customer['name'])+'</h1><div class="customer-grid">'+''.join('<div><span class="muted">'+e(k)+'</span><br><strong>'+val(customer.get(v))+'</strong></div>' for k,v in ([('UID','id'),('Договір','contract'),('Населений пункт','city'),('Адреса','address'),('DHCP запис','status')] if billing.config(CFG).get('mode')=='abills' else [('Договір','contract'),('Адреса','address'),('Тариф','tariff'),('Баланс','balance'),('Статус','status')]))+'</div>'
    body += '</div>'
    if stale:
        body += '<div class="box error">Дані застарілі або OLT недоступна. Показано останні відомі значення.</div>'
    body += '<div class="onu-tiles">' + ''.join([tile("Rx ONU", f"{signal:.1f} dBm" if signal is not None else None, (level(signal)+" · "+stamp(r["rx_seen"])) if signal is not None else "Немає вимірювання", tone),tile("Distance", f'{r["distance"]:,} m'.replace(","," ") if r["distance"] is not None else None,"За даними колектора"),tile("VLAN",r["vlans"],"Останні відомі VLAN"),tile("Last Active",stamp(r["last_active"]),"Останній підтверджений Online"),tile("Rx OLT",r["rx_olt"],"dBm · CLI · "+stamp(meta.get("rx_olt_seen"))),tile("Tx Power",optical.get("tx_dbm"),"dBm · детальна діагностика"),tile("Температура",optical.get("temperature_c"),"°C · детальна діагностика"),tile("Uptime",meta.get("uptime"),"На момент опитування: "+stamp(meta.get("active_seen")))]) + '</div>'
    identity=security.IDENTITY.get()
    if not identity or identity[1]=='admin':
        body += '<div class="box"><h3>Керування ONU</h3><p class="muted">Операції лише для адміністратора. IP/DHCP налаштовуються у білінгу.</p>'
        with REBOOT_LOCK:
            active_job=next((key for key,j in reversed(list(REBOOT_JOBS.items())) if j['olt']==olt and j['name']==name and (j['stage'] in REBOOT_PENDING or time.monotonic()-j.get('finished',0)<60)),None)
        if active_job: body+='<p><a class="range" href="/onu/reboot-status?job='+active_job+'">Переглянути стан останнього reboot →</a></p>'
        if not stale and r['online']:
            fields=field('olt','',olt,'hidden')+field('name','',name,'hidden')+field('mac','',r['mac'],'hidden')
            if active_job:
                body+='<p class="muted">Повторне перезавантаження тимчасово заблоковано.</p>'
            elif target.get('allow_reboot'):
                body += '<form method="post" action="/onu/reboot">'+fields+'<label><input type="checkbox" name="confirm" value="yes" required> Клієнт тимчасово втратить зв’язок</label><button>Перезавантажити ONU</button></form>'
            else: body+='<p class="muted">Перезавантаження: увімкніть дозвіл у налаштуваннях цієї OLT.</p>'
            body += '<form method="post" action="/onu/vlan-preview">'+fields+field('vlan','Цільовий VLAN',3000,'number','readonly')+field('port','UNI порт',1,'number','readonly')+'<button>Підготувати VLAN 3000</button></form>'
        else: body += '<p>ONU недоступна або дані застарілі.</p>'
        body += '</div>'
    body += '<div class="chart"><div class="summary"><h3>Історія оптичного сигналу · ONU RX / OLT RX</h3><div class="ranges">'
    for d in (1,7,30,90):
        url = e(urllib.parse.urlencode({"olt":olt,"name":name,"days":d}))
        body += f'<a class="range {"active" if d==days else ""}" href="?{url}">{d} д</a>'
    body += '</div></div>'
    if data or olt_data:
        values = [x["rx"] for x in [*data,*olt_data]]
        lo, hi = min(min(values)-1,-28), max(max(values)+1,-16)
        start = now-days*86400
        def xy(t,v): return (54+ (t-start)/(days*86400)*820, 18+(hi-v)/(hi-lo)*200)
        body += f'<p class="muted">Min {min(values):.1f} · Avg {sum(values)/len(values):.1f} · Max {max(values):.1f} dBm · {len(values)} вимірювань (обидві серії)</p><svg viewBox="0 0 900 250" role="img" aria-label="Графік ONU RX та OLT RX">'
        for i in range(6):
            v=hi-(hi-lo)*i/5; y=18+i*40
            body += f'<line x1="54" x2="874" y1="{y}" y2="{y}" stroke="#34465f" stroke-dasharray="4 4"/><text x="4" y="{y+4}" fill="#91a3bc" font-size="12">{v:.1f}</text>'
        for i in range(5):
            t=start+days*86400*i/4; x=54+820*i/4
            body += f'<text x="{x}" y="242" text-anchor="{"start" if i==0 else "end" if i==4 else "middle"}" fill="#91a3bc" font-size="12">{time.strftime("%d.%m %H:%M",time.gmtime(t))}</text>'
        # Do not draw a continuous line across polling gaps.
        for series,color in ((data,"#4ade80"),(olt_data,"#38bdf8")):
            segments=[]; segment=[]
            for a in series:
                if segment and a["ts"]-segment[-1]["ts"]>max(600,settings(CFG)["history"]*3,settings(CFG)["optics"]*3):
                    segments.append(segment); segment=[]
                segment.append(a)
            if segment: segments.append(segment)
            for seg in segments:
                coords=[xy(a["ts"],a["rx"]) for a in seg]
                if len(coords)==1:
                    x,y=coords[0]; body+=f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{color}"/>'
                else:
                    points=' '.join(f'{x:.1f},{y:.1f}' for x,y in coords)
                    body+=f'<polyline points="{points}" stroke="{color}" stroke-width="2" fill="none" stroke-linejoin="round"/>'
        body += '</svg><div class="legend"><span><i class="dot green"></i>ONU RX</span><span><i class="dot" style="color:#38bdf8"></i>OLT RX</span></div><p class="muted">Час UTC · розриви означають відсутність вимірювань'+(' · Історія OLT RX ще не накопичена' if not olt_data else '')+'</p>'
    else:
        body += '<p class="muted">Немає вимірювань за цей період.</p>'
    body += '</div><div class="onu-info"><div class="box"><h3>Мережеві параметри · останні відомі</h3>'
    def info(label,value): return f'<div class="info-row"><span>{e(label)}</span><strong>{val(value)}</strong></div>'
    body += ''.join(info(k,v) for k,v in [("ONU MAC",r["mac"]),("Client MAC",r["client_macs"]),("IP / NAS",r["ips"]),("VLAN",r["vlans"])])
    body += '</div><div class="box"><h3>Інформація про підключення</h3>'
    body += ''.join(info(k,v) for k,v in [("OLT",olt),("PON",name.split(":")[0]),("ONU ID",name.split(":")[1]),("Last Active",stamp(r["last_active"])),("Vendor",meta.get("vendor")),("Model",meta.get("model")),("RTT",meta.get("rtt")),("Last Registration (OLT clock)",meta.get("registration")),("Last Deregistration (OLT clock)",meta.get("deregistration")),("Last Offline Reason",meta.get("reason"))])
    body += '</div></div><div class="box"><h3>Детальна діагностика ONU</h3><p class="muted">Час вимірювання: '+stamp(meta.get('optical_seen'))+' · час реєстрації OLT може бути некоректним (1970).</p>'
    body += ''.join(info(k,v) for k,v in [('Voltage (V)',optical.get('voltage_v')),('Bias (mA)',optical.get('bias_ma')),('Rx ONU (dBm)',optical.get('rx_dbm')),('Tx ONU (dBm)',optical.get('tx_dbm')),('PON Tx (dBm)',meta.get('pon_optics',{}).get('tx'))])
    if not identity or identity[1]=='admin': body += '<form method="post" action="/onu/diagnostics">'+field('olt','',olt,'hidden')+field('name','',name,'hidden')+'<button>Оновити оптичну діагностику</button></form>'
    body += '</div>'
    body += '<div class="box scroll"><h3>IP / MikroTik · останні відомі дані</h3><p class="muted">Збіг отримано: '+stamp(r['client_seen'])+'</p><table><tr><th>IP<th>MAC<th>VLAN<th>NAS<th>Джерело<th>Hostname<th>Rate limit<th>DHCP Last Seen<th>Lease age<th>Expires<th>Збіг<th>NAS observed (UTC)<th>FDB observed (UTC)</tr>'
    for client in json.loads(r['clients'] or '[]'):
        body += '<tr>'+''.join('<td>'+val(v) for v in [client['ip'],client['mac'],client.get('vlan') or client.get('observed_vlan'),client['nas'],client['source']+(' / invalid' if not client['valid'] else ''),client['hostname'],client['rate'],client['last_seen'],client['age'],client['expires'],client['match'],stamp(client.get('source_seen')),stamp(client.get('fdb_seen'))])+'</tr>'
    body += '</table></div>'
    return page(body+'</div>', refresh=False, section='subscribers')

@app.post('/onu/diagnostics')
async def refresh_diagnostics(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    name=f.get('name',''); olt=next((o for o in CFG['olts'] if o['name']==f.get('olt')),None)
    if not olt or not olt.get('user') or not re.fullmatch(r'EPON\d+/\d+:\d+',name): return Response(status_code=404)
    def work():
        with TELNET_LIMIT, device_lock(olt,CLI_LOCKS), olt_lock(olt):
            with closing(db()) as c:
                row=c.execute('SELECT details,online FROM onu WHERE olt=? AND name=?',(olt['name'],name)).fetchone()
                if not row or not row['online']: raise ValueError('ONU offline or missing')
                meta=json.loads(row['details'] or '{}')
                if time.time()-meta.get('optical_seen',0)<30: return
                meta['optical']=detail(olt,name); meta['optical_seen']=int(time.time())
                with c: c.execute('UPDATE onu SET details=? WHERE olt=? AND name=?',(json.dumps(meta),olt['name'],name))
    try: await run_in_threadpool(work)
    except Exception as exc: return page('<div class="box error">Діагностика недоступна: '+html.escape(type(exc).__name__)+'</div><a href="/">Назад</a>',False)
    return Response(status_code=303,headers={'Location':'/onu?'+urllib.parse.urlencode({'olt':olt['name'],'name':name})})



@app.get('/diagnostics')
def diagnostics_page():
    body='<h2>Діагностика обладнання</h2><p>Тести лише читання. Зведені результати. Зразок info містить перші 24 рядки таблиці ONU; не публікуйте приватні описи/MAC.</p>'
    for o in CFG['olts']:
        body+='<div class="box"><h3>'+html.escape(o['name'])+'</h3><p>Telnet port: '+html.escape(str(o.get('port') or 23))+' · '+html.escape(profile_summary(o))+'</p>'
        for key,label in [('telnet','Test Telnet / Enable'),('version','Identify firmware'),('fdb','Read MAC / VLAN'),('active','Read active ONU'),('info','Read ONU info'),('info-sample','Зразок ONU info'),('optics','Read optics'),('snmp','Test SNMP')]:
            body+='<form method="post" action="/diagnostics">'+field('olt','',o['name'],'hidden')+field('test','',key,'hidden')+'<button>'+label+'</button></form>'
        body+='</div>'
    body+='<div class="box"><h3>MikroTik</h3><form method="post" action="/diagnostics">'+field('test','','mikrotik','hidden')+'<button>Cached API / DHCP / ARP</button></form></div>'
    return page(body,False,"diagnostics")

@app.post('/diagnostics')
async def diagnostics_run(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    key=f.get('test','')
    o=next((x for x in CFG['olts'] if x['name']==f.get('olt')),None)
    if key!='mikrotik' and (not o or key not in ('telnet','version','fdb','active','info','info-sample','optics','snmp')): return Response(status_code=404)
    def work():
        if key=='mikrotik':
            data=leases(); counts={}
            for rows in data.values():
                for r in rows:
                    k=r['nas']+' / '+r['source']; counts[k]=counts.get(k,0)+1
            return 'Cached MAC: '+str(len(data))+'; '+str(counts)+'; recent NAS jobs: '+str(POLL_STATE.get('nas',{}))
        with (SNMP_LIMIT if key=='snmp' else TELNET_LIMIT), device_lock(o,SNMP_LOCKS if key=='snmp' else CLI_LOCKS):
            rate_key=(o['name'],key)
            if time.monotonic()<MANUAL_DUE.get(rate_key,0): return 'Repeat this diagnostic after 60 seconds'
            MANUAL_DUE[rate_key]=time.monotonic()+60
            if key=='snmp':
                _,onus=read_fast(o,signal=False); return f'ONU: {len(onus)}'
            if not o.get('user'): return 'Telnet login not configured'
            return diagnose(o,key)
    try: result=await run_in_threadpool(work)
    except Exception as exc: result='Error: '+type(exc).__name__+(': '+str(exc) if isinstance(exc,(PermissionError,TimeoutError)) else '')
    return page('<div class="box"><h3>'+html.escape(key)+'</h3><pre>'+html.escape(result)+'</pre><a href="/diagnostics">Назад</a></div>',False)


@app.get('/polling')
def polling_page():
    p=settings(CFG); body='<h2>Інтервали опитування</h2><p>Інтервали у секундах. Кількість workers застосовується після перезапуску контейнера.</p><div class="box"><form class="poll-grid" method="post" action="/polling">'
    for k,v in p.items(): body+='<label>'+html.escape(k)+' '+field(k,k,v,'number','min=1 max=86400 required')+'</label>'
    body+='<button>Зберегти</button></form></div><div class="box"><h3>Останні завершені цикли (Unix timestamp)</h3><pre>'+html.escape(json.dumps(POLL_STATE,indent=2))+'</pre></div>'
    return page(body,False,"polling")

@app.post('/polling')
async def polling_save(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    CFG['polling']=settings({'polling':f}); save_config()
    return Response(status_code=303,headers={'Location':'/polling'})


def save_config(cfg=None):
    import tempfile
    fd, path=tempfile.mkstemp(prefix="config-",suffix=".tmp",dir=".")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(CFG if cfg is None else cfg,f,ensure_ascii=False,indent=2)
        os.replace(path,"config.json")
    finally:
        if os.path.exists(path): os.unlink(path)


def field(name, label, value="", kind="text", extra=""):
    return (f'<input name={name} type={kind} placeholder="{label}" title="{label}" '
            f'value="{html.escape(str(value))}" {extra}>')


@app.get("/olts", response_class=HTMLResponse)
def olts(msg: str = "", edit: str = "", nas: str = "", add_host: str = ""):
    return devices_page(msg,edit,nas,"mikrotik" if nas else "olts",add_host)

@app.get("/mikrotiks", response_class=HTMLResponse)
def mikrotiks(msg: str = "", nas: str = ""):
    return devices_page(msg,"",nas,"mikrotik")

def devices_page(msg,edit,nas,section,add_host=""):
    e = html.escape
    body = '<div class="intro"><div><h1>'+("MikroTik NAS / BGP" if section=="mikrotik" else "OLT Management")+'</h1><span class="muted">Керування джерелами моніторингу</span></div></div>'
    body += f'<div class=box>{e(msg)}</div>' if msg else ""
    if section=="olts":
        body += '<p><a href="/olts/backup">Резервні копії конфігурацій</a></p>'
        body += '<div class="box scroll"><table><tr><th>Назва<th>Адреса<th>Telnet<th>Модель / прошивка<th>ONU (кеш)<th><th></tr>'
        with closing(db()) as c:
            counts={r["olt"]:r["n"] for r in c.execute("SELECT olt,COUNT(*) n FROM onu GROUP BY olt")}
        for o in CFG["olts"]:
            link = "/olts?" + urllib.parse.urlencode({"edit": o["name"]})
            body += (f'<tr><td>{e(o["name"])}<td>{e(o["host"])}<td>{int(o.get("port") or 23)}<td>{e(profile_summary(o))}<td>{counts.get(o["name"],0)}<td><a href="{e(link)}">Редагувати</a>'
                     f'<br><a href="/olts/trunks?{urllib.parse.urlencode(dict(olt=o['name']))}">VLAN 3000 · trunk</a>'
                     f'<td><form method=post action="/olts/delete">{field("name", "", o["name"], "hidden")}'
                     '<label><input type=checkbox required> так</label><button>Видалити з панелі</button></form>'
                     +'<form method=post action="/olts/backup">'+field('name','',o['name'],'hidden')+'<button>Бекап OLT</button></form>')
        o = next((x for x in CFG["olts"] if x["name"] == edit), {})
        configured={x['host'] for x in CFG['olts']}
        missing={host:profile for host,profile in EXPECTED.items() if host not in configured}
        selected=add_host if add_host in missing and not o else ''
        body += '</table></div>'
        if missing:
            body += '<div class="box"><h3>Відомі OLT · ще не додані</h3><p class="muted">Очікувані моделі з інвентаризації; Telnet 23. Потрібні власні облікові дані.</p>'
            for host,profile in missing.items():
                body += '<p><a href="/olts?add_host='+urllib.parse.quote(host,safe='')+'">'+e(host)+'</a> · '+e(profile.label)+'</p>'
            body += '</div>'
        keep = "(порожньо = без змін)" if o else ""
        need = "" if o else "required"
        body += (f'<div class=box><h3>{"Редагувати " + e(edit) if o else "Додати OLT"}</h3>'
                 '<form method=post action="/olts/add">' + field("edit", "", o.get("name", ""), "hidden")
                 + field("name", "Назва", o.get("name", "OLT-"+selected.removeprefix("192.168.") if selected else ""), extra="readonly" if o else "required")
                 + field("host", "IP-адреса", o.get("host", selected), extra="required")
                 + field("nas_names", "NAS (назви через кому, включно з BGP)", ",".join(o.get("nas_names",[])))
                 + field("community", f"SNMP community {keep}", kind="password", extra=need)
                 + field("user", "Telnet логін (для IP)", o.get("user", ""))
                 + field("password", f"Telnet пароль {keep}", kind="password")
                 + field("enable", f"Enable {keep}", kind="password")
                 + field("port", "Порт Telnet", o.get("port", 23), "number", "min=1 max=65535")
                 + '<label><input type="checkbox" name="allow_reboot" value="yes" '+('checked' if o.get('allow_reboot') else '')+'> Дозволити reboot ONU</label>'
                 + '<label><input type="checkbox" name="allow_vlan3000" value="yes" '+('checked' if o.get('allow_vlan3000') else '')+'> Дозволити VLAN 3000 access (транк і тест підтверджено)</label>'
                 + '<label><input type="checkbox" name="allow_trunk3000" value="yes" '+('checked' if o.get('allow_trunk3000') else '')+'> Дозволити додавання VLAN 3000 на фізичні trunk-порти (add)</label>'
                 + '<label><input type="checkbox" name="vlan_tag_pvid" value="yes" '+('checked' if o.get('vlan_tag_pvid') else '')+'> Синтаксис tag pvid 3000 (лише якщо перевірено)</label>'
                 + '<button>Зберегти</button></form></div>')
        return page(body,False,"olts")
    body += '<div class="box scroll"><div class="tablehead"><strong>MikroTik NAS / BGP</strong><span class="muted">DHCP / ARP · Read only</span></div><table><tr><th>Назва<th>IP<th>API<th>Статус<th>'
    for router in routers():
        nas_name=router.get('name',router['host'])
        st=POLL_STATE.get('nas',{}).get(nas_name)
        state=badge('Немає даних','w') if not st else badge('OK','ok') if st.get('ok') and time.time()-st.get('finished',0)<=180 and not any(nas_name+' '+k in ERRORS for k in ('arp','dhcp','ppp','traffic')) else badge('Перевірити','w')
        body += ('<tr><td><strong>'+e(nas_name)+'</strong><td>'+e(router['host'])+'<td>'+e(str(router.get('port',8728)))+'<td>'+state+'<td><a href="/mikrotiks?nas='+urllib.parse.quote(nas_name,safe='')+'">Редагувати</a><br><a href="/traffic?nas='+urllib.parse.quote(nas_name,safe='')+'">Трафік</a>'
                 +'<form method="post" action="/mikrotiks/delete">'+field('name','',nas_name,'hidden')
                 +'<label><input type="checkbox" name="confirm" value="yes" required> Підтвердити</label> <button>Видалити з панелі</button></form>')
        for kind in ('arp','dhcp','ppp','traffic'):
            error=ERRORS.get(nas_name+' '+kind)
            if error:
                body += '<tr><td colspan="5" class="muted">'+e(kind.upper()+': '+error)+'</td></tr>'
    body += '</table></div>'
    m = next((r for r in routers() if r.get('name',r['host'])==nas),{})
    body += ('<div class=box><h3>MikroTik</h3><form method=post action="/mikrotik">'
             + field("edit", "", nas if m else "", "hidden")
             + field("name", "Назва NAS", m.get("name",m.get("host","")), extra="readonly" if m else "required")
             + field("host", "IP-адреса", m.get("host", ""), extra="required")
             + field("user", "Логін", m.get("user", ""), extra="required")
             + field("password", "Пароль (порожньо = без змін)", kind="password")
             + field("port", "Порт API", m.get("port", 8729 if m.get("tls") else 8728), "number", "min=1 max=65535")
             + '<label><input type="checkbox" name="tls" value="yes" '+('checked' if m.get('tls') else '')+'> TLS (API-SSL)</label>'
             + '<label><input type="checkbox" name="ppp" value="yes" '+('checked' if m.get('ppp') else '')+'> PPP</label>' 
             + '<button>Зберегти NAS</button></form></div>')
    if m:
        label=m.get('name',m['host']); chosen=traffic_ports(m.get('traffic_ports'))
        with CACHE_LOCK: catalog=dict(PORT_CATALOG.get(label,{}).get('rows',{}))
        # Preserve selected ports even if currently absent from discovery.
        for port in chosen: catalog.setdefault(port,{'name':port,'type':'not discovered','running':None})
        body+='<div class="box"><h3>Моніторинг трафіку · '+e(label)+'</h3><p class="muted">Виберіть до '+str(MAX_TRAFFIC_PORTS)+' інтерфейсів. Динамічні PPP не показуються. Загальний трафік не сумується між trunk та VLAN.</p>'
        body+='<form method="post" action="/mikrotiks/traffic" style="display:grid">'+field('name','',label,'hidden')
        if not catalog: body+='<p>Список портів з’явиться після фонового опитування. Можна ввести назви вручну.</p>'
        for port,row in sorted(catalog.items(),key=lambda kv:(kv[0] not in chosen,kv[0]))[:250]:
            body+='<label><input type="checkbox" name="ports" value="'+e(port)+'" '+('checked' if port in chosen else '')+'> '+e(port)+' <span class="muted">'+e(str(row.get('type','')))+' · '+('up' if row.get('running') else 'down' if row.get('running') is False else 'unknown')+'</span></label>'
        body+='<label>Додаткові назви портів (по одній на рядок)<textarea name="manual" rows="3" maxlength="2600" style="display:block;width:100%;background:#0c1521;color:var(--fg);border:1px solid var(--line);border-radius:6px"></textarea></label><button>Зберегти порти</button></form></div>'
    return page(body, refresh=False, section=section)


async def form_data(request,multi=()):
    if not security.same_origin(request): return None
    if request.headers.get('content-type','').split(';')[0] != 'application/x-www-form-urlencoded': return None
    try:
        raw=await request.body()
        if len(raw)>32768: return None
        fields=urllib.parse.parse_qs(raw.decode(),max_num_fields=100,keep_blank_values=True)
        if not secrets.compare_digest(fields.get('csrf',[''])[0],security.csrf_token()): return None
        return {k:(list(v) if k in multi else v[0].strip()) for k,v in fields.items() if k!='csrf'}
    except (ValueError,UnicodeError): return None


def back(msg):
    return Response(status_code=303, headers={"Location": "/olts?" + urllib.parse.urlencode({"msg": msg})})


def nas_back(msg):
    return Response(status_code=303,headers={"Location":"/mikrotiks?"+urllib.parse.urlencode({"msg":msg})})

def users_back(msg):
    return Response(status_code=303,headers={'Location':'/users?'+urllib.parse.urlencode({'msg':msg})})

@app.get('/users')
def users_page(msg:str=''):
    e=html.escape; primary=CFG['web']['user']; current=security.IDENTITY.get()[0]
    body='<h1>Користувачі</h1><p class="muted">Admin — керування; Viewer — тільки перегляд.</p>'
    if msg: body+='<div class="box">'+e(msg)+'</div>'
    for user,account in security.accounts(CFG).items():
        role=account['role']; fixed=user==primary or user==current
        body+='<div class="box"><h3>'+e(user)+(' · основний адміністратор' if user==primary else '')+'</h3><form method="post" action="/users/save">'+field('edit','',user,'hidden')+field('user','',user,'hidden')
        if fixed: body+=field('role','',role,'hidden')+'<span>'+e(role)+'</span>'
        else: body+='<select name="role"><option value="admin" '+('selected' if role=='admin' else '')+'>Admin</option><option value="viewer" '+('selected' if role=='viewer' else '')+'>Viewer</option></select>'
        body+=field('password','Новий пароль (необов’язково)',kind='password',extra='autocomplete="new-password" minlength=14 maxlength=256')+'<button>Зберегти</button></form>'
        if not fixed: body+='<form method="post" action="/users/delete">'+field('user','',user,'hidden')+'<label><input type="checkbox" name="confirm" value="yes" required> Підтвердити</label><button>Видалити</button></form>'
        body+='</div>'
    body+='<div class="box"><h3>Новий користувач</h3><form method="post" action="/users/save">'+field('user','Логін',extra='required maxlength=64')+'<select name="role"><option value="viewer">Viewer</option><option value="admin">Admin</option></select>'+field('password','Пароль від 14 символів',kind='password',extra='required autocomplete="new-password" minlength=14 maxlength=256')+'<button>Додати</button></form></div>'
    return page(body,False,'users')

@app.post('/users/save')
async def users_save(request:Request):
    global CFG
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    user=f.get('user',''); edit=f.get('edit',''); role=f.get('role',''); password=f.get('password','')
    current=security.IDENTITY.get()[0]; primary=CFG['web']['user']; accounts=security.accounts(CFG)
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',user) or role not in ('admin','viewer'): return users_back('Некоректний логін або роль')
    if edit and (edit!=user or user not in accounts): return users_back('Користувача не знайдено')
    if not edit and user in accounts: return users_back('Користувач вже існує')
    if user in (primary,current) and role!='admin': return users_back('Не можна зняти власні або основні права адміністратора')
    if (not edit and not password) or (password and not 14<=len(password)<=256): return users_back('Пароль від 14 до 256 символів')
    # Hash before rebuilding the current config; check again after await.
    digest=await run_in_threadpool(security.hash_password,password) if password else None
    accounts=security.accounts(CFG)
    if (edit and user not in accounts) or (not edit and user in accounts): return users_back('Користувач змінився, оновіть сторінку')
    if security.accounts(CFG).get(current,{}).get('role')!='admin': return Response(status_code=403)
    web=dict(CFG['web']); items=[dict(a,role='viewer' if a.get('role')=='technician' else a['role']) for a in web.get('users',[])]
    if user==primary:
        if digest: web.pop('password',None);web['password_hash']=digest
    else:
        a=dict(accounts.get(user,{}),user=user,role=role)
        if digest: a.pop('password',None);a['password_hash']=digest
        items=[x for x in items if x['user']!=user]+[a]
    web['users']=items; updated=dict(CFG,web=web)
    security.accounts(updated);save_config(updated);CFG=updated
    return users_back('Збережено')

@app.post('/users/delete')
async def users_delete(request:Request):
    global CFG
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    user=f.get('user','')
    if f.get('confirm')!='yes' or user in (CFG['web']['user'],security.IDENTITY.get()[0]): return users_back('Видалення заборонено')
    web=dict(CFG['web']);web['users']=[a for a in web.get('users',[]) if a['user']!=user]
    updated=dict(CFG,web=web);save_config(updated);CFG=updated
    return users_back('Користувача видалено')

def valid_port(value):
    return value.isdecimal() and 0 < int(value) < 65536


@app.post("/olts/add")
async def save_olt(request: Request):
    f = await form_data(request)
    if f is None:
        return Response(status_code=403)
    old = next((o for o in CFG["olts"] if o["name"] == f.get("edit")), None)
    if f.get("edit") and not old:
        return back("Такої OLT вже немає")
    name = old["name"] if old else f.get("name", "")
    if not old and any(o["name"] == name for o in CFG["olts"]):
        return back("OLT з такою назвою вже є")
    olt = dict(old or {}, name=name, host=f.get("host", ""))
    for key in ("community", "password", "enable"):
        if f.get(key):
            olt[key] = f[key]
    olt["user"] = f.get("user", "")
    if not olt["user"]:  # без логіна Telnet вимкнено
        for key in ("user", "password", "enable"):
            olt.pop(key, None)
    port = f.get("port") or "23"
    if not (name and olt["host"] and olt.get("community")) or not security.allowed_device(olt["host"],CFG):
        return back("Заповніть назву, IP та community")
    if (olt.get("user") and not olt.get("password")) or not valid_port(port):
        return back("Перевірте Telnet пароль і порт")
    names=[v.strip() for v in f.get("nas_names","").split(",") if v.strip()]
    if not set(names).issubset({r.get("name",r["host"]) for r in routers()}): return back("Невідома назва NAS")
    olt["nas_names"]=names
    olt["port"] = int(port)
    olt["allow_reboot"]=f.get("allow_reboot")=="yes"
    olt["allow_vlan3000"]=f.get("allow_vlan3000")=="yes"
    olt["allow_trunk3000"]=f.get("allow_trunk3000")=="yes"
    olt["vlan_tag_pvid"]=f.get("vlan_tag_pvid")=="yes"
    if old:
        CFG["olts"][CFG["olts"].index(old)] = olt
    else:
        CFG["olts"].append(olt)
    save_config()
    return back("Збережено. Дані оновляться під час наступного опитування.")


@app.post("/mikrotik")
async def save_mikrotik(request: Request):
    f = await form_data(request)
    if f is None:
        return Response(status_code=403)
    items=list(routers())
    old=next((r for r in items if r.get('name',r['host'])==f.get('edit')),None)
    name=f.get('name','')
    if f.get('edit') and not old: return nas_back("NAS не знайдено")
    if old and name!=f.get('edit'): return nas_back("Назву NAS не можна змінити")
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}',name): return nas_back("Некоректна назва NAS")
    if not old and any(r.get('name',r['host'])==name for r in items): return nas_back("Така назва вже існує")
    m=dict(old or {},name=name)
    m.update({k:f[k] for k in ("host","user","password") if f.get(k)})
    port=f.get("port") or "8728"
    if not all(m.get(k) for k in ("host","user","password")) or not valid_port(port) or not security.allowed_device(m["host"],CFG):
        return nas_back("MikroTik: перевірте IP, логін, пароль і порт")
    m.update(port=int(port),tls=f.get('tls')=='yes',ppp=f.get('ppp')=='yes')
    if old: items[items.index(old)]=m
    else: items.append(m)
    CFG["mikrotiks"]=items
    CFG.pop("mikrotik",None)
    save_config()
    return nas_back("NAS збережено; підключення перевіриться під час опитування")

@app.post('/mikrotiks/traffic')
async def save_traffic_ports(request:Request):
    global CFG
    f=await form_data(request,multi=('ports',))
    if f is None: return Response(status_code=403)
    label=f.get('name','')
    items=list(routers()); old=next((m for m in items if m.get('name',m['host'])==label),None)
    if old is None: return nas_back('MikroTik не знайдено')
    raw=list(dict.fromkeys(f.get('ports',[])+[n.strip() for n in f.get('manual','').splitlines() if n.strip()]))
    chosen=traffic_ports(raw)
    if len(chosen)!=len(raw): return nas_back('Некоректні назви або більше 20 інтерфейсів')
    with CACHE_LOCK:
        updated_m=dict(old,traffic_ports=chosen);items[items.index(old)]=updated_m
        updated=dict(CFG,mikrotiks=items);updated.pop('mikrotik',None)
        save_config(updated);CFG=updated
        clear_traffic(label)
        ERRORS.pop(label+' traffic',None)
    return Response(status_code=303,headers={'Location':'/mikrotiks?'+urllib.parse.urlencode(dict(nas=label,msg='Порти збережено'))})

@app.post("/mikrotiks/delete")
async def delete_mikrotik(request: Request):
    global CFG
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    if f.get("confirm")!="yes": return nas_back("Потрібно підтвердити видалення")
    name=f.get("name","")
    with CACHE_LOCK:
        items=list(routers())
        if not any(r.get("name",r["host"])==name for r in items):
            return nas_back("NAS не знайдено")
        updated=dict(CFG,mikrotiks=[r for r in items if r.get("name",r["host"])!=name])
        updated.pop("mikrotik",None)
        # Keep OLT's explicit NAS filters intact: deleting their last allowed
        # NAS must not silently allow lookup across all other routers.
        refs=[o["name"] for o in updated["olts"] if name in o.get("nas_names",[])]
        save_config(updated)
        CFG=updated
        NAS_CONFIG.pop(name,None)
        clear_traffic(name)
        ERRORS.pop(name+' traffic',None)
        for kind in NAS_PATHS:
            NAS_CACHE.pop((name,kind),None)
            NAS_DUE.pop((name,kind),None)
            ERRORS.pop(name+' '+kind,None)
        ERRORS.pop(name,None)
        POLL_STATE.get('nas',{}).pop(name,None)
    msg="MikroTik видалено лише з панелі. Історія збережена."
    if refs: msg+=" Перевірте фільтри NAS у відповідних OLT: "+", ".join(refs)
    return nas_back(msg)


def action_target(f):
    target=next((o for o in CFG['olts'] if o['name']==f.get('olt')),None)
    name=f.get('name','')
    if not target or not target.get('user') or not re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',name): raise ValueError('ONU or Telnet not configured')
    with closing(db()) as c:
        r=c.execute('SELECT * FROM onu WHERE olt=? AND name=?',(target['name'],name)).fetchone()
    if not r or not normalize_mac(r['mac']) or r['mac']!=f.get('mac') or not r['online'] or time.time()-r['seen']>max(180,settings(CFG)['status']*3):
        raise ValueError('ONU або стан змінився. Оновіть сторінку.')
    return target,r

@app.post('/onu/vlan-preview')
async def vlan_preview(request:Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    try: target,r=action_target(f)
    except ValueError as exc: return Response(str(exc),status_code=409)
    port=f.get('port','1')
    if f.get('vlan')!='3000' or port!='1': return Response('Некоректний VLAN/UNI',status_code=400)
    e=html.escape
    body='<div class="box"><h1>VLAN 3000 · access</h1><p>'+e(target['name']+' / '+r['name']+' · '+r['mac'])+'</p><p>UNI '+port+' · клієнт отримує untagged трафік. VLAN 3000 має бути дозволений по всьому uplink/trunk. DHCP/IP — у білінгу.</p><pre>'+e(vlan_command(target))+'</pre><p>Зміна може тимчасово відключити абонента. Конфігурація flash не зберігається автоматично. Шаблон PON може повторно встановити старий VLAN під час перереєстрації. Перед зміною зробіть бекап OLT.</p>'
    if target.get('allow_vlan3000'):
        body+='<form method="post" action="/onu/vlan-apply">'+''.join(field(k,'',v,'hidden') for k,v in [('olt',target['name']),('name',r['name']),('mac',r['mac']),('port',port)])+'<label><input type="checkbox" name="confirm" value="yes" required> Підтверджую access VLAN і UNI-порт</label><button>Встановити VLAN 3000</button></form>'
    else: body+='<p>Запис вимкнено. Дозвольте його в налаштуваннях OLT лише після тесту на окремій ONU.</p>'
    return page(body+'</div>',False,'subscribers')

async def run_onu_action(request,kind):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    if f.get('confirm')!='yes': return Response('Потрібне підтвердження',status_code=400)
    if kind=='vlan3000' and f.get('port')!='1': return Response('Некоректний UNI',status_code=400)
    try: target,r=action_target(f)
    except ValueError as exc: return Response(str(exc),status_code=409)
    def work():
        with TELNET_LIMIT, device_lock(target,CLI_LOCKS):
            current,row=action_target(f)
            if current is not target: raise ValueError('OLT configuration changed')
            if security.accounts(CFG).get(security.IDENTITY.get()[0],{}).get('role')!='admin': raise PermissionError('Admin required')
            with REBOOT_LOCK:
                if any(j['olt']==target['name'] and j['stage'] in REBOOT_PENDING for j in REBOOT_JOBS.values()): raise ValueError('Reboot у процесі; дочекайтеся завершення')
            key=(target['name'],'onu-write')
            if time.monotonic()<MANUAL_DUE.get(key,0): raise ValueError('Wait 60 seconds before another action')
            MANUAL_DUE[key]=time.monotonic()+60
            return set_vlan3000(target,row['name'],row['mac'],int(f['port']))
    try:
        result=await run_in_threadpool(work)
        security.LOG.info('ONU operation user=%r olt=%r onu=%r kind=%s result=returned',security.IDENTITY.get()[0],target['name'],r['name'],kind)
    except Exception as exc:
        security.LOG.warning('ONU operation user=%r olt=%r onu=%r kind=%s result=%s',security.IDENTITY.get()[0],target['name'],r['name'],kind,type(exc).__name__)
        result='Не підтверджено: '+(str(exc) if isinstance(exc,(ValueError,PermissionError)) else type(exc).__name__)+'. Перевірте стан вручну перед повтором.'
    return page('<div class="box"><h2>Результат</h2><p>'+html.escape(result)+'</p><a href="/onu?'+html.escape(urllib.parse.urlencode({'olt':target['name'],'name':r['name']}))+'">Назад до ONU</a></div>',False,'subscribers')

REBOOT_TEXT = {
    'queued':'У черзі · очікування вільного CLI OLT',
    'connecting':'Підключення до OLT',
    'firmware':'Перевірка прошивки OLT',
    'identity':'Перевірка MAC та активності ONU',
    'sending':'Надсилання команди reboot (до 15 с очікування відповіді)',
    'waiting':'Очікування перереєстрації ONU',
    'checking':'Перевірка нового Uptime / LastRegTime',
    'verified':'Перереєстрацію ONU підтверджено',
    'unconfirmed':'Результат не підтверджено. Перевірте ONU вручну, не повторюйте команду автоматично.',
    'failed':'Не вдалося виконати попередню перевірку. Команду reboot не надіслано.'
}

def reboot_progress(job_id,stage,**fields):
    with REBOOT_LOCK:
        job=REBOOT_JOBS[job_id]
        job.update(stage=stage,updated=int(time.time()),**fields)
        if stage not in REBOOT_PENDING: job['finished']=time.monotonic()
        label,name,user=job['olt'],job['name'],job['user']
    security.LOG.info('ONU reboot user=%r olt=%r onu=%r stage=%s',user,label,name,stage)

@contextmanager
def reboot_cli(target):
    # Never block the worker indefinitely waiting for the collector.
    sem=TELNET_LIMIT; lock=device_lock(target,CLI_LOCKS)
    if not sem.acquire(timeout=45): raise TimeoutError('CLI workers busy')
    try:
        if not lock.acquire(timeout=45): raise TimeoutError('OLT CLI busy')
        try: yield
        finally: lock.release()
    finally: sem.release()

def reboot_worker(job_id,target,f,user):
    attempted=False
    try:
        with reboot_cli(target):
            current,row=action_target(f)
            if current is not target or not current.get('allow_reboot'): raise PermissionError('OLT configuration changed')
            if security.accounts(CFG).get(user,{}).get('role')!='admin': raise PermissionError('Admin required')
            def progress(stage):
                nonlocal attempted
                if stage=='sending': attempted=True
                reboot_progress(job_id,stage)
            result=reboot_onu(target,row['name'],row['mac'],progress)
        reboot_progress(job_id,'waiting',ack=result['ack'])
        # Bounded, read-only attempts. Release the OLT lock between attempts,
        # no automatic resend or confirmation of an interactive prompt.
        for delay in (15,40,80):
            time.sleep(max(0,result['sent_at']+delay-time.monotonic()))
            if time.monotonic()-result['sent_at']>180: break
            if not any(o is target for o in CFG['olts']) or security.accounts(CFG).get(user,{}).get('role')!='admin': break
            reboot_progress(job_id,'checking')
            try:
                with reboot_cli(target):
                    if not any(o is target for o in CFG['olts']) or security.accounts(CFG).get(user,{}).get('role')!='admin': break
                    fresh=read_reboot_state(target,f['name'],f['mac'])
                if reboot_confirmed(result['previous'],fresh,time.monotonic()-result['sent_at']):
                    reboot_progress(job_id,'verified',uptime=fresh.get('uptime'),registration=fresh.get('registration'))
                    return
            except Exception as exc:
                security.LOG.info('ONU reboot verification %r %r: %s',target['name'],f['name'],type(exc).__name__)
            reboot_progress(job_id,'waiting')
        reboot_progress(job_id,'unconfirmed')
    except Exception as exc:
        security.LOG.warning('ONU reboot user=%r olt=%r onu=%r error=%s',user,target['name'],f['name'],type(exc).__name__)
        reboot_progress(job_id,'unconfirmed' if attempted else 'failed',error=type(exc).__name__)

@app.get('/onu/reboot-status')
def reboot_status(job:str=''):
    with REBOOT_LOCK: state=dict(REBOOT_JOBS.get(job,{}))
    if not state: return Response('Операцію не знайдено. Після перезапуску панелі перевірте ONU вручну.',status_code=404)
    e=html.escape; stage=state['stage']
    text=REBOOT_TEXT[stage]
    body='<div class="box"><h2>Перезавантаження ONU</h2><p>'+e(state['olt']+' / '+state['name'])+'</p><h3>'+e(text)+'</h3>'
    if state.get('ack') is not None:
        body+='<p class="muted">'+('CLI повернув prompt після команди.' if state['ack'] else 'CLI не повернув prompt за 15 с. Команду не повторюємо.')+'</p>'
    if stage=='verified': body+='<p>Новий Uptime: <strong>'+e(str(state.get('uptime') or '—'))+'</strong> · LastRegTime: '+e(str(state.get('registration') or '—'))+'</p>'
    if state.get('error'): body+='<p class="muted">'+e(state['error'])+'</p>'
    body+='<p class="muted">Стан оновлено: '+time.strftime('%H:%M:%S UTC',time.gmtime(state['updated']))+'</p>'
    if stage in REBOOT_PENDING: body+='<p>Ця сторінка оновлюється кожні 5 секунд. Повторно натискати reboot не потрібно.</p>'
    body+='<a href="/onu?'+e(urllib.parse.urlencode(dict(olt=state['olt'],name=state['name'])))+'">Назад до ONU</a></div>'
    return page(body,5 if stage in REBOOT_PENDING else False,'subscribers')

@app.post('/onu/reboot')
async def onu_reboot(request:Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    if f.get('confirm')!='yes': return Response('Потрібне підтвердження',status_code=400)
    try: target,r=action_target(f)
    except ValueError as exc: return Response(str(exc),status_code=409)
    if not target.get('allow_reboot'): return Response('Reboot не дозволено для цього OLT',status_code=403)
    user=security.IDENTITY.get()[0]; now=time.monotonic()
    def redirect(job_id):
        return Response(status_code=303,headers={'Location':'/onu/reboot-status?job='+job_id})
    with REBOOT_LOCK:
        # A second click/reload cannot submit a second write; one active reboot
        # per OLT, max two across devices. Keep completed jobs briefly.
        for key,j in list(REBOOT_JOBS.items()):
            if j['stage'] not in REBOOT_PENDING and now-j['finished']>3600: REBOOT_JOBS.pop(key)
        for key,j in REBOOT_JOBS.items():
            if j['olt']!=target['name']: continue
            if j['stage'] in REBOOT_PENDING:
                if j['name']==r['name']: return redirect(key)
                return Response('На цьому OLT вже виконується reboot. Зачекайте завершення.',status_code=409)
            if j['name']==r['name'] and now-j['finished']<60: return redirect(key)
        if sum(j['stage'] in REBOOT_PENDING for j in REBOOT_JOBS.values())>=2:
            return Response('Дві операції вже виконуються. Спробуйте після їх завершення.',status_code=429)
        if len(REBOOT_JOBS)>=256:
            for key,j in list(REBOOT_JOBS.items()):
                if j['stage'] not in REBOOT_PENDING and now-j['finished']>=60:
                    REBOOT_JOBS.pop(key)
                    if len(REBOOT_JOBS)<256: break
            if len(REBOOT_JOBS)>=256: return Response('Забагато недавніх операцій.',status_code=429)
        job_id=secrets.token_hex(16)
        REBOOT_JOBS[job_id]=dict(olt=target['name'],name=r['name'],user=user,stage='queued',updated=int(time.time()))
    try: REBOOT_POOL.submit(reboot_worker,job_id,target,dict(f),user)
    except Exception:
        reboot_progress(job_id,'failed',error='Worker unavailable')
    return redirect(job_id)

@app.post('/onu/vlan-apply')
async def onu_vlan_apply(request:Request): return await run_onu_action(request,'vlan3000')

BACKUP_DIR='olt-backups'
BACKUP_FILE=re.compile(r'[A-Za-z0-9_-]{1,80}_[0-9]{8}T[0-9]{6}Z_[a-f0-9]{12}\.cfg')

def store_olt_backup(target,raw):
    os.makedirs(BACKUP_DIR,mode=0o700,exist_ok=True)
    if os.path.islink(BACKUP_DIR): raise ValueError('Invalid backup directory')
    os.chmod(BACKUP_DIR,0o700)
    name=re.sub(r'[^A-Za-z0-9_-]','_',target['name'])[:80] or 'OLT'
    filename=name+'_'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'_'+secrets.token_hex(6)+'.cfg'
    path=os.path.join(BACKUP_DIR,filename)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as out:
            out.write(raw); out.flush(); os.fsync(out.fileno())
    except Exception:
        os.unlink(path);raise
    return filename

@app.get('/olts/backup')
def backups(file:str=''):
    if file:
        path=os.path.join(BACKUP_DIR,file)
        if not BACKUP_FILE.fullmatch(file) or not os.path.isfile(path) or os.path.islink(path): return Response(status_code=404)
        return FileResponse(path,media_type='application/octet-stream',filename=file)
    items=sorted((n for n in os.listdir(BACKUP_DIR) if BACKUP_FILE.fullmatch(n)),reverse=True) if os.path.isdir(BACKUP_DIR) else []
    body='<div class="box"><h2>Резервні копії OLT</h2><p class="muted">Файли можуть містити секрети; доступ лише для Admin. Збережено running-config, не flash.</p>'
    for n in items: body+='<p><a href="/olts/backup?file='+urllib.parse.quote(n,safe='')+'">'+html.escape(n)+'</a></p>'
    return page(body+'</div>',False,'olts')

@app.post('/olts/backup')
async def backup_olt(request:Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    target=next((o for o in CFG['olts'] if o['name']==f.get('name') and o.get('user')),None)
    if not target: return back('OLT / Telnet не налаштовано')
    def work():
        with TELNET_LIMIT,device_lock(target,CLI_LOCKS):
            if not any(o is target for o in CFG['olts']): raise ValueError('OLT configuration changed')
            key=(target['name'],'backup')
            if time.monotonic()<MANUAL_DUE.get(key,0): raise ValueError('Wait 60 seconds')
            MANUAL_DUE[key]=time.monotonic()+60
            raw=running_backup(target)
            return store_olt_backup(target,raw)
    try: filename=await run_in_threadpool(work)
    except Exception as exc: return back('Бекап не створено: '+type(exc).__name__)
    security.LOG.info('OLT backup user=%r olt=%r file=%r',security.IDENTITY.get()[0],target['name'],filename)
    return Response(status_code=303,headers={'Location':'/olts/backup'})

def trunk_target(name):
    target=next((o for o in CFG['olts'] if o['name']==name and o.get('user')),None)
    if not target: raise ValueError('OLT / Telnet не налаштовано')
    if security.accounts(CFG).get(security.IDENTITY.get()[0],{}).get('role')!='admin':
        raise PermissionError('Admin required')
    return target

def trunk_work(target,fn,write=False):
    with TELNET_LIMIT,device_lock(target,CLI_LOCKS):
        if trunk_target(target['name']) is not target: raise ValueError('OLT configuration changed')
        if write:
            if target.get('allow_trunk3000') is not True: raise PermissionError('Trunk VLAN write not enabled')
            with REBOOT_LOCK:
                if any(j['olt']==target['name'] and j['stage'] in REBOOT_PENDING for j in REBOOT_JOBS.values()):
                    raise ValueError('Reboot у процесі; дочекайтеся завершення')
            key=(target['name'],'onu-write')
            if time.monotonic()<MANUAL_DUE.get(key,0): raise ValueError('Wait 60 seconds before another action')
            MANUAL_DUE[key]=time.monotonic()+60
        return fn()

def trunk_page(target,body):
    return page('<div class="box"><a href="/olts">← OLT Management</a><h1>VLAN 3000 · trunk</h1><p>'+html.escape(target['name']+' · '+target['host'])+'</p>'+body+'</div>',False,'olts')

def vlan_summary(values):
    if values is None: return '—'
    groups=[]
    for v in values:
        if groups and groups[-1][-1]==v-1: groups[-1].append(v)
        else: groups.append([v])
    return ','.join(str(g[0]) if len(g)==1 else f'{g[0]}-{g[-1]}' for g in groups)

@app.get('/olts/trunks')
def olt_trunks(olt:str=''):
    try: target=trunk_target(olt)
    except (ValueError,PermissionError): return Response(status_code=403)
    return trunk_page(target,'<p>Зчитати поточні фізичні uplink та EPON-порти. Автоматичних змін немає.</p><form method="post" action="/olts/trunks/inspect">'+field('olt','',olt,'hidden')+'<button>Зчитати trunk-порти</button></form>')

@app.post('/olts/trunks/inspect')
async def olt_trunks_inspect(request:Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    try:
        target=trunk_target(f.get('olt'))
        state,rows=await run_in_threadpool(trunk_work,target,lambda:inspect_trunks(target))
    except Exception as exc: return back('Trunk: '+type(exc).__name__)
    enabled=state in ('present','missing') and target.get('allow_trunk3000') is True
    status={'present':'знайдено','missing':'відсутній у VLAN database — можна створити','unknown':'стан не підтверджено — запис заблоковано'}
    body='<p>VLAN 3000: '+status.get(state,status['unknown'])+'</p>'
    if not target.get('allow_trunk3000'): body+='<p>Запис вимкнено в налаштуваннях OLT.</p>'
    body+='<form method="post" action="/olts/trunks/preview">'+field('olt','',target['name'],'hidden')+'<div class="scroll"><table><tr><th>Вибір<th>Порт<th>Режим<th>Дозволені VLAN<th>Статус</tr>'
    for n,r in rows.items():
        present=r['vlans'] is not None and 3000 in r['vlans']
        can=enabled and not r['reason'] and not present
        body+='<tr><td>'+('<input type="checkbox" name="ports" value="'+html.escape(n)+'">' if can else '—')+'<td>'+html.escape(r['display'])+'<td>'+html.escape(r['mode'])+'<td>'+html.escape(vlan_summary(r['vlans']))+'<td>'+html.escape(r['reason'] or ('VLAN 3000 є' if present else 'Немає VLAN 3000'))+'</tr>'
    body+='</table></div>'
    if enabled: body+='<button>Попередній перегляд</button>'
    if enabled and state=='missing':
        body+='<button name="create_only" value="yes">Створити лише VLAN 3000</button>'
    return trunk_page(target,body+'</form>')

@app.post('/olts/trunks/preview')
async def olt_trunks_preview(request:Request):
    f=await form_data(request,multi=('ports',))
    if f is None: return Response(status_code=403)
    try:
        target=trunk_target(f.get('olt'))
        if target.get('allow_trunk3000') is not True: raise PermissionError('Trunk write disabled')
        names=[] if f.get('create_only')=='yes' else f.get('ports',[])
        selected,digest,state=await run_in_threadpool(trunk_work,target,lambda:inspect_trunks(target,names))
    except Exception as exc: return back('Trunk: '+(str(exc) if isinstance(exc,(ValueError,PermissionError)) else type(exc).__name__))
    body=('<p><strong>VLAN 3000 відсутній: перед налаштуванням портів його буде створено.</strong></p>' if state=='missing' else '<p>VLAN 3000 уже існує.</p>')+'<p>Наявні VLAN, режими і шаблони ONU не змінюються. Перевірте вибрані uplink / PON.</p><table><tr><th>Порт<th>До<th>Після</tr>'
    for n,v in selected.items(): body+='<tr><td>'+html.escape(n)+'<td>'+vlan_summary(v)+'<td>'+vlan_summary(sorted(set(v)|{3000}))+'</tr>'
    commands=([VLAN_CREATE] if state=='missing' else [])+([TRUNK_ADD] if selected else [])
    body+='</table><pre>'+html.escape('\n'.join(commands))+'</pre><p>Перед записом автоматичний бекап. Змінюється running-config; flash не зберігається. Можливий вплив на мережу.</p><form method="post" action="/olts/trunks/apply">'+field('olt','',target['name'],'hidden')+field('digest','',digest,'hidden')+''.join(field('ports','',n,'hidden') for n in selected)+'<label><input type="checkbox" name="confirm" value="yes" required> Підтверджую створення / додавання VLAN 3000 за цим планом</label><button>Застосувати VLAN 3000</button></form>'
    return trunk_page(target,body)

@app.post('/olts/trunks/apply')
async def olt_trunks_apply(request:Request):
    f=await form_data(request,multi=('ports',))
    if f is None: return Response(status_code=403)
    if f.get('confirm')!='yes' or not re.fullmatch(r'[0-9a-f]{64}',f.get('digest','')):
        return Response('Потрібне підтвердження',status_code=400)
    try:
        target=trunk_target(f.get('olt'))
    except (ValueError,PermissionError): return Response(status_code=403)
    try:
        result=await run_in_threadpool(trunk_work,target,lambda:add_trunk_vlan3000(target,f.get('ports',[]),f['digest'],lambda raw:store_olt_backup(target,raw)),True)
        security.LOG.info('Trunk operation user=%r olt=%r result=returned',security.IDENTITY.get()[0],target['name'])
    except Exception as exc:
        security.LOG.warning('Trunk operation user=%r olt=%r result=%s',security.IDENTITY.get()[0],target['name'],type(exc).__name__)
        result='Не підтверджено: '+(str(exc) if isinstance(exc,(ValueError,PermissionError)) else type(exc).__name__)+'. Перевірте вручну перед повтором.'
    return trunk_page(target,'<h2>Результат</h2><p>'+html.escape(result)+'</p><p><a href="/olts/backup">Резервні копії</a></p>')

# Public IP Migration. One background worker; no automatic retry or flash write.
MIGRATION_POOL=ThreadPoolExecutor(max_workers=1)

def migration_user():
    identity=security.IDENTITY.get()
    if not identity or security.accounts(CFG).get(identity[0],{}).get('role')!='admin':
        raise PermissionError('Admin required')
    return identity[0]

def migration_target(name,user):
    if security.accounts(CFG).get(user,{}).get('role')!='admin': raise PermissionError('Admin required')
    target=next((o for o in CFG['olts'] if o['name']==name and o.get('user') and o.get('allow_vlan3000') is True),None)
    if target is None: raise ValueError('OLT / ONU VLAN write disabled')
    return target

def migration_binding(olt):
    return [olt['host'],int(olt.get('port') or 23),vlan_command(olt)]

def migration_discover(macs):
    p=settings(CFG)
    with closing(db()) as c:
        onus=c.execute('SELECT olt,name,mac,online,seen,ips FROM onu').fetchall()
        fdb=c.execute('SELECT olt,name,mac,seen FROM fdb_cache').fetchall()
    return migration.resolve(macs,onus,fdb,int(time.time()),max(180,p['status']*3),max(600,p['fdb']*3))

def migration_page(body,refresh=False):
    return page('<div class="box"><h1>Public IP Migration</h1>'+body+'</div>',refresh,'migration')

def migration_error_text(exc):
    msg=str(exc) if isinstance(exc,(ValueError,PermissionError)) else type(exc).__name__
    for o in CFG['olts']:
        for k in ('password','enable','community'):
            secret=o.get(k)
            if isinstance(secret,str) and secret: msg=msg.replace(secret,'[redacted]')
    return msg[:400]

def migration_error(exc):
    return html.escape(migration_error_text(exc))

def migration_job(id,user):
    if not re.fullmatch(r'[a-f0-9]{32}',id or ''): raise ValueError('Invalid job ID')
    with closing(db()) as c:
        r=c.execute('SELECT * FROM migration_jobs WHERE id=? AND owner=?',(id,user)).fetchone()
    if not r: raise ValueError('Job not found')
    return r['state'],r['created'],json.loads(r['data'])

def migration_update(id,data,state):
    with closing(db()) as c,c:
        c.execute('UPDATE migration_jobs SET data=?,state=? WHERE id=?',(json.dumps(data),state,id))

def migration_lock_work(target,user,fn,write=False):
    with TELNET_LIMIT,device_lock(target,CLI_LOCKS):
        if migration_target(target['name'],user) is not target: raise ValueError('OLT settings changed')
        if write:
            with REBOOT_LOCK:
                if any(j['olt']==target['name'] and j['stage'] in REBOOT_PENDING for j in REBOOT_JOBS.values()): raise ValueError('Reboot in progress')
            key=(target['name'],'onu-write')
            if write!='flash' and time.monotonic()<MANUAL_DUE.get(key,0): raise ValueError('Wait 60 seconds before another action')
            MANUAL_DUE[key]=time.monotonic()+60
        return fn()

@app.get('/migration')
def migration_home():
    user=migration_user()
    body='<p>Вставте MAC роутера або ONU (один чи декілька MAC на рядок; IP можна залишити поряд). Білінг, IP та DHCP не змінюються.</p><form method="post" action="/migration/discover"><textarea name="macs" rows="8" maxlength="24000" required placeholder="MAC або IP + MAC"></textarea><p><button>Знайти ONU</button></p></form><p class="muted">До 300 MAC за імпорт; до 10 ONU за один пакет. Почніть з однієї ONU. VLAN 3000 має бути налаштований на BGP, NAS, uplink і EPON. Доступ лише Admin.</p><h2>Останні операції</h2>'
    with closing(db()) as c:
        for r in c.execute('SELECT id,state,created FROM migration_jobs WHERE owner=? ORDER BY created DESC LIMIT 20',(user,)):
            body+='<p><a href="/migration/job?id='+r['id']+'">'+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(r['created']))+'</a> · '+html.escape(r['state'])+'</p>'
    return migration_page(body)

@app.post('/migration/discover')
async def migration_discovery(request:Request):
    if (f:=await form_data(request)) is None: return Response(status_code=403)
    migration_user()
    try: macs=migration.parse_list(f.get('macs','')); rows=migration_discover(macs)
    except Exception as exc: return migration_page('<p>'+migration_error(exc)+'</p>')
    body='<p>Знайдено '+str(sum(r['status']=='candidate' for r in rows))+' із '+str(len(rows))+' MAC. Дані кешу — лише кандидати; наступний крок перевірить реальний OLT.</p><form method="post" action="/migration/preview"><div class="scroll"><table><tr><th>Вибір<th>Введений MAC<th>Тип<th>OLT / ONU<th>ONU MAC<th>IP у кеші<th>Статус</tr>'
    for r in rows:
        ok=r['status']=='candidate' and any(o['name']==r.get('olt') and o.get('allow_vlan3000') is True and o.get('user') for o in CFG['olts'])
        body+='<tr><td>'+('<input type="checkbox" name="macs" value="'+r['input']+'">' if ok else '—')
        for v in (r['input'],r.get('kind','—'),r.get('olt','')+' '+r.get('name',''),r.get('mac','—'),r.get('ips','—'),r['status'] if ok or r['status']!='candidate' else 'write disabled'):
            body+='<td>'+html.escape(str(v))
        body+='</tr>'
    return migration_page(body+'</table></div><button>Перевірити вибрані ONU (до 10)</button></form><p><a href="/migration">Новий імпорт</a></p>')

@app.post('/migration/preview')
async def migration_preview(request:Request):
    if (f:=await form_data(request,multi=('macs',))) is None: return Response(status_code=403)
    user=migration_user()
    try:
        macs=migration.parse_list('\n'.join(f.get('macs',[])))
        rows=migration_discover(macs)
        if any(r['status']!='candidate' for r in rows): raise ValueError('MAC link changed; repeat discovery')
        items=migration.targets(rows)
        groups={}
        for t in items: groups.setdefault(t['olt'],[]).append(t)
        plan={}
        for name,entries in groups.items():
            target=migration_target(name,user)
            checked=await run_in_threadpool(migration_lock_work,target,user,lambda:migration.preview(target,entries))
            plan[name]={'binding':migration_binding(target),'items':checked,'events':[],'flash':'not saved'}
        id=secrets.token_hex(16)
        with closing(db()) as c,c:
            c.execute('INSERT INTO migration_jobs VALUES(?,?,?,?,?)',(id,user,'preview',int(time.time()),json.dumps(plan)))
    except Exception as exc: return migration_page('<p>Preview blocked: '+migration_error(exc)+'</p><a href="/migration">Назад</a>')
    body='<p>Перевірено live MAC,UNI 1, поточний VLAN, PON та наявність trunk uplink з VLAN 3000. Підтвердіть, що це правильний шлях до BGP, IP/DHCP готові. Якщо CTC недоступний, перевіряємо явний VLAN у running-config; це не підтвердження стану ONU. Можливий обрив сесії абонента. Зміна стосується всіх пристроїв за UNI 1; переконайтесь, що на ньому немає інших абонентів. Інші UNI/шаблони не змінюються.</p><table><tr><th>OLT / ONU<th>ONU MAC<th>MAC зі списку<th>До<th>Після</tr>'
    for name,g in plan.items():
        for t in g['items']:
            body+='<tr>'+''.join('<td>'+html.escape(str(v)) for v in (name+' / '+t['name'],t['mac'],', '.join(t['inputs']),str(t['before'])+' ('+t.get('before_source','CTC')+')',3000))+'</tr>'
    body+='</table><form method="post" action="/migration/apply">'+field('id','',id,'hidden')+'<label><input type="checkbox" name="confirm" value="yes" required> Підтверджую перенесення вибраних ONU та готовність BGP/DHCP</label><button>Запустити пакет</button></form><p>Перед змінами — бекап кожної OLT. Після помилки пакет зупиниться; flash лише окремим підтвердженням.</p>'
    return migration_page(body)

def migration_worker(id,user,plan):
    try:
        for name,g in plan.items():
            target=migration_target(name,user)
            if migration_binding(target)!=g['binding']: raise ValueError('OLT settings changed')
            def report(stage,value):
                g['events'].append([stage,value]); migration_update(id,plan,'running')
            def run():
                return migration.apply(target,g['items'],lambda raw:store_olt_backup(target,raw),report)
            g['hash']=migration_lock_work(target,user,run,True)
            # No flash button for unchanged ONU batches or incomplete writes.
            g['flash']='ready' if any(v[0]=='attempted' for v in g['events']) else 'not needed'
            migration_update(id,plan,'running')
        migration_update(id,plan,'verified')
    except Exception as exc:
        # Configuration may already be partially changed; never retry on timeout.
        g['events'].append(['stopped',migration_error_text(exc)])
        migration_update(id,plan,'stopped')
    security.LOG.info('Public IP migration user=%r job=%s finished',user,id)

@app.post('/migration/apply')
async def migration_apply(request:Request):
    if (f:=await form_data(request)) is None: return Response(status_code=403)
    user=migration_user();id=f.get('id','')
    if f.get('confirm')!='yes': return Response('Потрібне підтвердження',status_code=400)
    try:
        state,created,plan=migration_job(id,user)
        if state!='preview' or time.time()-created>900: raise ValueError('Preview expired or already used')
        with closing(db()) as c,c:
            if not c.execute("UPDATE migration_jobs SET state='running' WHERE id=? AND owner=? AND state='preview' AND NOT EXISTS (SELECT 1 FROM migration_jobs WHERE state='running')",(id,user)).rowcount:
                raise ValueError('Migration running or preview already used')
        try: MIGRATION_POOL.submit(migration_worker,id,user,plan)
        except Exception:
            migration_update(id,plan,'stopped'); raise
    except Exception as exc: return migration_page('<p>'+migration_error(exc)+'</p>')
    return Response(status_code=303,headers={'Location':'/migration/job?id='+id})

@app.get('/migration/job')
def migration_status(id:str=''):
    user=migration_user()
    try: state,created,plan=migration_job(id,user)
    except ValueError: return Response(status_code=404)
    body='<p>Стан: <strong>'+html.escape(state)+'</strong></p>'
    if state=='running': body+='<p>Пакет виконується. Якщо сервер перезапускався, не повторюйте операцію до ручної перевірки.</p>'
    if state=='stopped': body+='<p>Пакет зупинено. Частина змін могла бути виконана. Перевірте усі attempted ONU вручну; автоматичного повтору немає.</p>'
    for name,g in plan.items():
        body+='<h2>'+html.escape(name)+'</h2><p>Flash: '+html.escape(g['flash'])+'</p><table><tr><th>ONU<th>До<th>Результат</tr>'
        for t in g['items']:
            events=[v[0] for v in g['events'] if v[1]==t['name']]
            body+='<tr><td>'+html.escape(t['name'])+'<td>'+str(t['before'])+'<td>'+('VLAN 3000 verified (CTC)' if 'verified' in events else 'VLAN 3000 verified (running-config only; verify client)' if 'verified-config' in events else 'attempted — verify manually' if 'attempted' in events else 'not sent')+'</tr>'
        body+='</table>'
        for event,value in g['events']:
            if event=='backup': body+='<p>Бекап: <a href="/olts/backup?file='+urllib.parse.quote(value,safe='')+'">'+html.escape(value)+'</a></p>'
            if event=='stopped': body+='<p>Зупинка: '+html.escape(value)+'</p>'
        if state=='verified' and g['flash']=='ready':
            body+='<form method="post" action="/migration/save">'+field('id','',id,'hidden')+field('olt','',name,'hidden')+'<p>write all зберігає ВСЮ поточну конфігурацію OLT, не лише вибрані ONU. Перевірте доступ абонентів і готовність маршрутизації.</p><label><input type="checkbox" name="confirm" value="yes" required> Підтверджую запис усієї конфігурації у flash</label><button>Зберегти OLT (write all)</button></form>'
        if g.get('save_result'): body+='<p>'+html.escape(g['save_result'])+'</p>'
    return migration_page(body+'<p><a href="/migration">Новий пакет</a></p>',5 if state=='running' else False)

@app.post('/migration/save')
async def migration_save(request:Request):
    if (f:=await form_data(request)) is None: return Response(status_code=403)
    user=migration_user();id=f.get('id','');name=f.get('olt','')
    if f.get('confirm')!='yes': return Response(status_code=400)
    try:
        state,created,plan=migration_job(id,user)
        g=plan.get(name)
        if state!='verified' or not g or g['flash']!='ready': raise ValueError('No verified migration to save')
        target=migration_target(name,user)
        if migration_binding(target)!=g['binding']: raise ValueError('OLT settings changed')
        # Atomically claim the save so double-clicks cannot issue write all twice.
        g['flash']='saving'
        with closing(db()) as c,c:
            old=c.execute('SELECT data,state FROM migration_jobs WHERE id=? AND owner=?',(id,user)).fetchone()
            current=json.loads(old['data'])
            if old['state']!='verified' or current[name]['flash']!='ready' or any(x['flash']=='saving' for x in current.values()): raise ValueError('Save already claimed')
            current[name]['flash']='saving'
            if not c.execute('UPDATE migration_jobs SET data=? WHERE id=? AND data=?',(json.dumps(current),id,old['data'])).rowcount: raise ValueError('Save already claimed')
        plan=current;g=plan[name]
        try:
            result=await run_in_threadpool(migration_lock_work,target,user,lambda:migration.save_flash(target,g['items'],g['hash'],lambda raw:store_olt_backup(target,raw)),'flash')
            g['flash']='acknowledged';g['save_result']=result
        except Exception as exc:
            g['flash']='unconfirmed';g['save_result']='Не підтверджено; перевірте вручну: '+migration_error_text(exc)
        migration_update(id,plan,'verified')
    except Exception as exc: return migration_page('<p>'+migration_error(exc)+'</p>')
    return Response(status_code=303,headers={'Location':'/migration/job?id='+id})

@app.post("/olts/delete")
async def delete_olt(request: Request):
    f = await form_data(request)
    if f is None:
        return Response(status_code=403)
    CFG["olts"][:] = [o for o in CFG["olts"] if o["name"] != f.get("name")]
    save_config()
    return back("Видалено з панелі. Саму OLT не змінено.")


if __name__ == "__main__":
    os.umask(0o077)
    security.accounts(CFG)
    for device in CFG['olts']+routers():
        if not security.allowed_device(device.get('host'),CFG): sys.exit('Device host outside allowed networks')
    if "CHANGE" in CFG["web"].get("password", "") or not (CFG['web'].get('password') or CFG['web'].get('password_hash')):
        sys.exit("Задайте свій пароль веб-панелі в config.json")
    with closing(db()) as c,c:
        # Process restart means any in-flight CLI may have partially executed.
        # Never resume or retry an interrupted write automatically.
        c.execute("UPDATE migration_jobs SET state='stopped' WHERE state='running'")
        for r in c.execute("SELECT id,data FROM migration_jobs WHERE state='verified'").fetchall():
            plan=json.loads(r['data'])
            if any(g['flash']=='saving' for g in plan.values()):
                for g in plan.values():
                    if g['flash']=='saving': g['flash']='unconfirmed';g['save_result']='Restart during write; verify manually'
                c.execute('UPDATE migration_jobs SET data=? WHERE id=?',(json.dumps(plan),r['id']))
    threading.Thread(target=alert_worker,daemon=True).start()
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=billing_worker, daemon=True).start()
    tls = CFG['web'].get('tls', {})
    if CFG.get('security',{}).get('require_https') and not (tls.get('cert') and tls.get('key')):
        sys.exit('HTTPS requires web.tls.cert and web.tls.key')
    uvicorn.run(app, host=CFG["web"].get("host", "0.0.0.0"), port=8080, proxy_headers=False, access_log=False,
                ssl_certfile=tls.get('cert'), ssl_keyfile=tls.get('key'))
