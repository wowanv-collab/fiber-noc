"""Панель моніторингу ONU (BDCOM EPON). З OLT тільки читає. Запуск: python3 app.py"""
import base64, html, json, os, re, secrets, sqlite3, sys, threading, time, urllib.parse, urllib.request

import uvicorn
import security
import billing
import ssl
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response
from librouteros import connect

from bdcom_onu import level
from cli import add_macs, collect, detail, diagnose
from mikrotik import record, match_clients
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

from snmp import read_olt, normalize_mac, read_fast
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
                CREATE TABLE IF NOT EXISTS fdb_cache(olt TEXT,name TEXT,mac TEXT,vlan INT,seen INT,PRIMARY KEY(olt,name,mac,vlan));
                """)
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

def nas_job(m):
    label=m.get("name",m["host"]); p=settings(CFG); now=time.monotonic()
    signature=tuple(m.get(k) for k in ('host','port','user','password','ppp','tls','ca_file'))
    if NAS_CONFIG.get(label)!=signature:
        NAS_CONFIG[label]=signature
        with CACHE_LOCK:
            for k in NAS_PATHS: NAS_CACHE.pop((label,k),None); NAS_DUE.pop((label,k),None)
    kinds=[k for k in NAS_PATHS if now>=NAS_DUE.get((label,k),0) and (k!='ppp' or m.get('ppp',False))]
    if not kinds: return True
    ok=True
    try:
        with NAS_LIMIT:
            kwargs={}
            if m.get('tls'):
                ctx=ssl.create_default_context(cafile=m.get('ca_file') or None)
                kwargs['ssl_wrapper']=lambda sock: ctx.wrap_socket(sock,server_hostname=m['host'])
            api=connect(host=m['host'],username=m['user'],password=m['password'],port=int(m.get('port') or (8729 if m.get('tls') else 8728)),timeout=10,**kwargs)
            try:
                for kind in kinds:
                    try:
                        rows=[]
                        for x in api.path(*NAS_PATHS[kind]):
                            r=record(x,kind,label)
                            if r: rows.append(dict(r,source_seen=int(time.time())))
                        with CACHE_LOCK: NAS_CACHE[label,kind]=rows
                        ERRORS.pop(label+' '+kind,None)
                        NAS_DUE[label,kind]=time.monotonic()+p[kind]
                    except Exception as exc:
                        ERRORS[label+' '+kind]=type(exc).__name__; ok=False
                        NAS_DUE[label,kind]=time.monotonic()+max(60,p[kind])
            finally: api.close()
        ERRORS.pop(label,None)
    except Exception as exc:
        ERRORS[label]=type(exc).__name__; return False
    return ok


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
            if name in rx_olt: meta['rx_olt_seen']=now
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
                    ERRORS.pop(label+' signal',None)
                except Exception as exc: ERRORS[label+' signal']=type(exc).__name__
                FAST_DUE[label,'signal']=time.monotonic()+p['signal']
        with olt_lock(o): update_olt(o,rows,signal=signal)
        ERRORS.pop(label+' SNMP',None); return True
    except Exception as exc:
        ERRORS[label+' SNMP']=type(exc).__name__; return False


def cli_job(o):
    label=o['name']; p=settings(CFG); now=time.monotonic()
    signature=tuple(o.get(k) for k in ('host','port','user','password','enable'))
    if CLI_CONFIG.get(label)!=signature:
        CLI_CONFIG[label]=signature
        for k in ('fdb','active','info','optics'): CLI_DUE.pop((label,k),None)
    keys=[k for k in ('fdb','active','info','optics') if now>=CLI_DUE.get((label,k),0)]
    if not keys: return True
    try:
        with TELNET_LIMIT, device_lock(o,CLI_LOCKS):
            data,errors=collect(o,keys)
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
                last_cleanup=time.monotonic()
            except Exception as exc: ERRORS['history cleanup']=type(exc).__name__
        time.sleep(2)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def auth(request: Request, call_next):
    return await security.protect(request, call_next, CFG)


CSS = """
.customer-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:14px;margin-top:12px}.customer-card h1{font-size:25px;color:#e7eef9}.customer-card{border-left:3px solid #38bdf8}

:root{color-scheme:dark;--bg:#0b1120;--card:#111c2e;--fg:#e7eef9;--mut:#91a3bc;--line:#24344b;--accent:#62c7ff}*{box-sizing:border-box}body{font:14px/1.5 system-ui,sans-serif;margin:0;background:var(--bg);color:var(--fg)}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:5;background:#101a2b;border-bottom:1px solid var(--line);padding:16px 28px;display:flex;align-items:center;justify-content:space-between;gap:16px}.brand{display:flex;align-items:center;gap:12px;color:var(--fg);font-size:18px;font-weight:750}.logo{background:#163c58;color:#7dd3fc;border:1px solid #285878;border-radius:10px;padding:8px 10px;font-size:13px;letter-spacing:1px}.sub{display:block;font-size:11px;color:var(--mut);font-weight:500;letter-spacing:1px}nav{display:flex;gap:18px;align-items:center}nav a{color:var(--mut);font-weight:600}.readonly{font-size:11px;color:#86efac;border:1px solid #24523e;border-radius:6px;padding:5px 9px;white-space:nowrap}
main{max-width:1600px;margin:auto;padding:28px}.intro{display:flex;justify-content:space-between;align-items:end;gap:12px;margin-bottom:22px}h1{font-size:29px;letter-spacing:-.8px;margin:0}h2,h3{margin:0 0 12px;font-size:17px}.muted{color:var(--mut);font-size:12px}.box{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:18px;margin-bottom:16px}.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px}.cards .box{margin:0;color:var(--mut);position:relative;overflow:hidden;border-top:3px solid var(--tone,#62c7ff)}.cards .box:hover{background:#17243a;text-decoration:none}.cards b{display:block;font-size:36px;line-height:1.25;color:var(--fg);margin:8px 0;font-variant-numeric:tabular-nums}.cards .selected{outline:2px solid var(--tone,#62c7ff);outline-offset:-2px}.meter{height:9px;display:flex;overflow:hidden;border-radius:9px;background:#26354b;margin:12px 0}.meter span{display:block}.summary{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}.legend{display:flex;gap:18px;color:var(--mut);flex-wrap:wrap}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:currentColor}.green{color:#4ade80}.red{color:#fb7185}.amber{color:#fbbf24}form{display:flex;gap:10px;flex-wrap:wrap;align-items:center}input,select,button{font:inherit;padding:10px 12px;border:1px solid #34465f;border-radius:8px;background:#0c1627;color:var(--fg);min-width:0}input::placeholder{color:var(--mut)}input:focus,select:focus,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}input[name=q]{flex:1;min-width:160px}button{background:#2563eb;border-color:#3976f5;color:white;font-weight:650;cursor:pointer}button:hover{background:#1d4ed8}form[action='/olts/delete'] button{background:#502437;border-color:#814052}table{border-collapse:collapse;width:100%;white-space:nowrap;font-variant-numeric:tabular-nums}td,th{padding:13px 12px;border-bottom:1px solid var(--line);text-align:left}th{color:var(--mut);font-size:11px;letter-spacing:.6px;text-transform:uppercase;background:#152238}tr:last-child td{border-bottom:0}tr:hover td{background:#17253a}td:first-child a{font-weight:700}td:last-child{font-family:ui-monospace,monospace;font-size:12px;color:var(--mut)}.scroll{overflow-x:auto;padding:0}.tablehead{padding:17px 18px;display:flex;justify-content:space-between;align-items:center;gap:10px}.t{display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:6px;font-weight:650;font-size:12px}.ok{background:#123d31;color:#86efac}.w{background:#46351c;color:#fcd34d}.c{background:#472333;color:#fda4af}.off{background:#402636;color:#fda4af}.empty{padding:28px;text-align:center;color:var(--mut)}.error{border-left:3px solid #fb7185;color:#fecdd3}.foot{color:var(--mut);font-size:12px;text-align:center;padding:12px}.chart{padding:20px;background:var(--card);border:1px solid var(--line);border-radius:13px}.chart svg{display:block;margin-top:18px;max-height:380px} @media(max-width:760px){header{padding:12px 15px;flex-wrap:wrap}nav{gap:12px}.readonly{display:none}main{padding:16px}.cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.cards .box{padding:12px}.cards b{font-size:28px}.intro{align-items:start;flex-direction:column}h1{font-size:24px}form input,form select{flex:1 1 130px}td,th{padding:10px}}
.onu-detail{max-width:1200px;margin:auto}.onu-tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:18px}.onu-tile{margin:0;display:flex;flex-direction:column;gap:9px;min-width:0}.onu-tile strong{font-size:23px;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}.onu-info{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:18px}.info-row{display:grid;grid-template-columns:minmax(95px,1fr) minmax(0,2fr);gap:14px;padding:12px 0;border-bottom:1px solid var(--line)}.info-row:last-child{border:0}.info-row span{color:var(--mut)}.info-row strong{overflow-wrap:anywhere;font-size:13px;text-align:right}.ranges{display:flex;gap:5px;flex-wrap:wrap}.range{display:inline-block;padding:5px 10px;border:1px solid var(--line);border-radius:7px;color:var(--mut)}.range.active{color:var(--accent);border-color:var(--accent);background:#16334b}@media(max-width:760px){.onu-tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.onu-info{grid-template-columns:1fr}.onu-tile strong{font-size:18px}}

"""


def page(body, refresh=True):
    body = security.add_csrf(body)
    meta = '<meta http-equiv="refresh" content="60">' if refresh else ""
    return HTMLResponse(f"""<!doctype html><html lang="uk"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}<title>Fiber NOC · Моніторинг</title>
<style>{CSS}</style></head><body><header><a class="brand" href="/"><span class="logo">NOC</span><span>Fiber Monitor<span class="sub">NETWORK OPERATIONS</span></span></a><nav><a href="/">Огляд мережі</a><a href="/olts">Налаштування</a><a href="/diagnostics">Діагностика</a><a href="/polling">Polling</a><span class="readonly">● READ ONLY</span></nav></header><main>{body}<footer class="foot">Fiber NOC · BDCOM EPON / MikroTik · Моніторинг без зміни обладнання</footer></main></body></html>""")


def badge(text, css):
    return f'<span class="t {css}">{text}</span>'


@app.get("/", response_class=HTMLResponse)
def index(q: str = "", olt: str = "", port: str = "", show: str = "", pn: int = 1):
    pn=max(1,pn); page_size=100
    with closing(db()) as c:
        rows = c.execute("SELECT olt,name,mac,online,rx,ips,seen,client_macs,vlans,distance,last_active,rx_seen,client_seen,clients,rx_olt FROM onu ORDER BY online, rx IS NULL, rx,olt,name").fetchall()
    rows = [r for r in rows if r["olt"] in {o["name"] for o in CFG["olts"]}]
    e = html.escape
    grade = lambda r: level(r["rx"]) if r["rx"] is not None else ""
    total = len(rows)
    current=[r for r in rows if time.time()-r["seen"]<=max(180,settings(CFG)["status"]*3)]
    online = sum(bool(r["online"]) for r in current)
    offline = len(current) - online
    unknown=total-len(current)
    weak = sum(grade(r) in ("увага", "критично") for r in rows)
    percent = 100 * online / len(current) if current else 0
    counts = [("Усього ONU", total, "", "#62c7ff", "Зареєстровані пристрої"),
              ("Online", online, "online", "#4ade80", "Активні підключення"),
              ("Offline", offline, "offline", "#fb7185", "Потребують уваги"),
              ("Слабкий сигнал", weak, "weak", "#fbbf24", "Rx ≤ −24 дБм")]
    body = '<div class="intro"><div><h1>Огляд мережі</h1><div class="muted">Стан абонентських пристроїв та оптичної мережі</div></div><span class="muted">Вебсторінка оновлюється кожні 60 с</span></div>'
    body += "".join(f'<div class="box error">{e(k)}: {e(v)}</div>' for k, v in list(ERRORS.items()))
    body += '<div class="cards">' + "".join(
        f'<a class="box {"selected" if show == key else ""}" style="--tone:{tone}" href="/?show={key}">{title}<b>{n}</b><span class="muted">{hint}</span></a>'
        for title, n, key, tone, hint in counts) + "</div>"
    body += (f'<div class="box"><div class="summary"><h3>Доступність ONU</h3><strong>{percent:.1f}% online</strong></div>'
             f'<div class="meter" role="img" aria-label="Online {percent:.1f}%"><span style="width:{percent:.2f}%;background:#4ade80"></span><span style="width:{100-percent if current else 0:.2f}%;background:#fb7185"></span></div>'
             f'<div class="legend"><span><i class="dot green"></i>Online: {online}</span><span><i class="dot red"></i>Offline: {offline}</span><span>Застарілі: {unknown} · OLT: {len(CFG["olts"])}</span></div></div>')

    def select(name, label, values, current):
        opts = "".join(f'<option {"selected" if v == current else ""}>{e(v)}</option>' for v in values)
        return f'<select name={name}><option value="">{label}</option>{opts}</select>'

    body += (f'<div class=box><form>{select("olt", "Усі OLT", sorted({r["olt"] for r in rows}), olt)}'
             f'{select("port", "Усі порти", sorted({r["name"].split(":")[0] for r in rows}), port)}'
             f'<input type=hidden name=show value="{e(show)}"><input name=q value="{e(q)}" placeholder="IP, MAC, абонент"><button>Знайти</button>'
             '<a href="/" style="align-self:center">Скинути</a></form></div>'
             '<div class="box scroll"><div class="tablehead"><strong>Абонентські пристрої</strong><span class="muted">ONU / EPON</span></div><table><tr><th>Абонент / ONU<th>OLT<th>Стан<th>Rx ONU / OLT, дБм<th>IP / NAS (останній відомий)<th>ONU MAC<th>Client MAC (останній відомий)<th>VLAN (останній відомий)<th>Distance, m<th>Last Active (UTC)</tr>')
    displayed = 0
    bi, _ = billing.load()
    cutoff=int(time.time())-max(600,settings(CFG)['fdb']*3,settings(CFG)['dhcp']*3,settings(CFG)['arp']*3)
    for r in rows:
        customer, _ = billing.match(json.loads(r['clients'] or '[]'),bi,cutoff)
        if not r['online'] or time.time()-r['seen']>max(180,settings(CFG)['status']*3): customer=None
        if ((olt and r["olt"] != olt) or (port and r["name"].split(":")[0] != port)
                or (show == "online" and (not r["online"] or time.time()-r["seen"]>max(180,settings(CFG)["status"]*3)))
                or (show == "offline" and (r["online"] or time.time()-r["seen"]>max(180,settings(CFG)["status"]*3)))
                or (show == "weak" and grade(r) not in ("увага", "критично"))
                or q.lower() not in f'{r["name"]} {r["mac"]} {r["ips"]} {r["client_macs"]} {r["vlans"]} {json.dumps(customer or {},ensure_ascii=False)}'.lower()):
            continue
        displayed += 1
        if not ( (pn-1)*page_size < displayed <= pn*page_size): continue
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
    links=' '.join(f'<a class="range" href="?{e(urllib.parse.urlencode(dict(q=q,olt=olt,port=port,show=show,pn=n)))}">{label}</a>' for n,label in [(pn-1,'← Назад'),(pn+1,'Далі →')] if 1<=n<=(displayed+page_size-1)//page_size)
    return page(body+f'</table><div class=foot>Сторінка {pn} · знайдено {displayed} із {total} ONU · {links}</div></div>')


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
    body = f'<div class="onu-detail"><p><a href="/">← Усі ONU</a></p><div class="intro"><div><span class="muted">{e(olt)} / {e(name.split(":")[0])}</span><h1>{e(name)}</h1><span class="muted">Останнє опитування: {stamp(r["seen"])}</span></div><div>{state} <a class="range" href="?{e(urllib.parse.urlencode({"olt":olt,"name":name,"days":days}))}">Оновити</a></div></div>'
    bi, billing_status = billing.load()
    cutoff=now-max(600,settings(CFG)['fdb']*3,settings(CFG)['dhcp']*3,settings(CFG)['arp']*3)
    customer, matching = billing.match(json.loads(r['clients'] or '[]'),bi,cutoff)
    if stale or not r['online']: customer=None; matching='Немає свіжого підтвердження'
    body += '<div class="box customer-card"><h3>Абонент · білінг</h3><p class="muted">'+e(billing_status+' · '+matching)+'</p>'
    if customer:
        body += '<h1>'+e(customer['name'])+'</h1><div class="customer-grid">'+''.join('<div><span class="muted">'+e(k)+'</span><br><strong>'+val(customer.get(v))+'</strong></div>' for k,v in [('Договір','contract'),('Адреса','address'),('Тариф','tariff'),('Баланс','balance'),('Статус','status')])+'</div>'
    body += '</div>'
    if stale:
        body += '<div class="box error">Дані застарілі або OLT недоступна. Показано останні відомі значення.</div>'
    body += '<div class="onu-tiles">' + ''.join([tile("Rx ONU", f"{signal:.1f} dBm" if signal is not None else None, (level(signal)+" · "+stamp(r["rx_seen"])) if signal is not None else "Немає вимірювання", tone),tile("Distance", f'{r["distance"]:,} m'.replace(","," ") if r["distance"] is not None else None,"За даними колектора"),tile("VLAN",r["vlans"],"Останні відомі VLAN"),tile("Last Active",stamp(r["last_active"]),"Останній підтверджений Online"),tile("Rx OLT",r["rx_olt"],"dBm · CLI · "+stamp(meta.get("rx_olt_seen"))),tile("Tx Power",optical.get("tx_dbm"),"dBm · детальна діагностика"),tile("Температура",optical.get("temperature_c"),"°C · детальна діагностика"),tile("Uptime",meta.get("uptime"),"На момент опитування: "+stamp(meta.get("active_seen")))]) + '</div>'
    body += '<div class="box"><h3>Керування VLAN</h3><p class="muted">Лише попередній перегляд. IP та DHCP налаштовуються у білінгу. FDB VLAN не є доказом конфігурації UNI.</p>'
    if not stale and r['online']:
        body += '<form method="post" action="/onu/vlan-preview">'+field('olt','',olt,'hidden')+field('name','',name,'hidden')+field('mac','',r['mac'],'hidden')+field('vlan','Цільовий VLAN',3000,'number','min=1 max=4094 required')+'<button>Переглянути зміну VLAN</button></form>'
    else: body += '<p>ONU недоступна або дані застарілі.</p>'
    body += '</div>'
    body += '<div class="chart"><div class="summary"><h3>Історія оптичного сигналу · Rx ONU</h3><div class="ranges">'
    for d in (1,7,30,90):
        url = e(urllib.parse.urlencode({"olt":olt,"name":name,"days":d}))
        body += f'<a class="range {"active" if d==days else ""}" href="?{url}">{d} д</a>'
    body += '</div></div>'
    if data:
        values = [x["rx"] for x in data]
        lo, hi = min(min(values)-1,-28), max(max(values)+1,-16)
        start = now-days*86400
        def xy(t,v): return (54+ (t-start)/(days*86400)*820, 18+(hi-v)/(hi-lo)*200)
        body += f'<p class="muted">Min {min(values):.1f} · Avg {sum(values)/len(values):.1f} · Max {max(values):.1f} dBm · {len(values)} вимірювань</p><svg viewBox="0 0 900 250" role="img" aria-label="Графік Rx ONU">'
        for i in range(6):
            v=hi-(hi-lo)*i/5; y=18+i*40
            body += f'<line x1="54" x2="874" y1="{y}" y2="{y}" stroke="#34465f" stroke-dasharray="4 4"/><text x="4" y="{y+4}" fill="#91a3bc" font-size="12">{v:.1f}</text>'
        for i in range(5):
            t=start+days*86400*i/4; x=54+820*i/4
            body += f'<text x="{x}" y="242" text-anchor="{"start" if i==0 else "end" if i==4 else "middle"}" fill="#91a3bc" font-size="12">{time.strftime("%d.%m %H:%M",time.gmtime(t))}</text>'
        # Do not draw a continuous line across polling gaps.
        segments=[]; segment=[]
        for a in data:
            if segment and a["ts"]-segment[-1]["ts"]>max(600,settings(CFG)["history"]*3):
                segments.append(segment); segment=[]
            segment.append(a)
        segments.append(segment)
        for seg in segments:
            coords=[xy(a["ts"],a["rx"]) for a in seg]
            if len(coords)==1:
                x,y=coords[0]; body+=f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="#4ade80"/>'
            else:
                p=' '.join(f'{x:.1f},{y:.1f}' for x,y in coords)
                body+=f'<polyline points="{p}" stroke="#4ade80" stroke-width="2" fill="none" stroke-linejoin="round"/>'
        body += '</svg><p class="muted">Час UTC · розриви означають відсутність вимірювань</p>'
    else:
        body += '<p class="muted">Немає вимірювань за цей період.</p>'
    body += '</div><div class="onu-info"><div class="box"><h3>Мережеві параметри · останні відомі</h3>'
    def info(label,value): return f'<div class="info-row"><span>{e(label)}</span><strong>{val(value)}</strong></div>'
    body += ''.join(info(k,v) for k,v in [("ONU MAC",r["mac"]),("Client MAC",r["client_macs"]),("IP / NAS",r["ips"]),("VLAN",r["vlans"])])
    body += '</div><div class="box"><h3>Інформація про підключення</h3>'
    body += ''.join(info(k,v) for k,v in [("OLT",olt),("PON",name.split(":")[0]),("ONU ID",name.split(":")[1]),("Last Active",stamp(r["last_active"])),("Vendor",meta.get("vendor")),("Model",meta.get("model")),("RTT",meta.get("rtt")),("Last Registration (OLT clock)",meta.get("registration")),("Last Deregistration (OLT clock)",meta.get("deregistration")),("Last Offline Reason",meta.get("reason"))])
    body += '</div></div><div class="box"><h3>Детальна діагностика ONU</h3><p class="muted">Час вимірювання: '+stamp(meta.get('optical_seen'))+' · час реєстрації OLT може бути некоректним (1970).</p>'
    body += ''.join(info(k,v) for k,v in [('Voltage (V)',optical.get('voltage_v')),('Bias (mA)',optical.get('bias_ma')),('Rx ONU (dBm)',optical.get('rx_dbm')),('Tx ONU (dBm)',optical.get('tx_dbm')),('PON Tx (dBm)',meta.get('pon_optics',{}).get('tx'))])
    body += '<form method="post" action="/onu/diagnostics">'+field('olt','',olt,'hidden')+field('name','',name,'hidden')+'<button>Оновити оптичну діагностику</button></form></div>'
    body += '<div class="box scroll"><h3>IP / MikroTik · останні відомі дані</h3><p class="muted">Збіг отримано: '+stamp(r['client_seen'])+'</p><table><tr><th>IP<th>MAC<th>VLAN<th>NAS<th>Джерело<th>Hostname<th>Rate limit<th>DHCP Last Seen<th>Lease age<th>Expires<th>Збіг<th>NAS observed (UTC)<th>FDB observed (UTC)</tr>'
    for client in json.loads(r['clients'] or '[]'):
        body += '<tr>'+''.join('<td>'+val(v) for v in [client['ip'],client['mac'],client.get('vlan') or client.get('observed_vlan'),client['nas'],client['source']+(' / invalid' if not client['valid'] else ''),client['hostname'],client['rate'],client['last_seen'],client['age'],client['expires'],client['match'],stamp(client.get('source_seen')),stamp(client.get('fdb_seen'))])+'</tr>'
    body += '</table></div>'
    return page(body+'</div>', refresh=False)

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
    body='<h2>Діагностика V5</h2><p>Тести лише читання. Результати не містять паролів або сирих відповідей.</p>'
    for o in CFG['olts']:
        body+='<div class="box"><h3>'+html.escape(o['name'])+'</h3><p>Telnet port: '+html.escape(str(o.get('port') or 23))+'</p>'
        for key,label in [('telnet','Test Telnet / Enable'),('fdb','Read MAC / VLAN'),('active','Read active ONU'),('info','Read ONU info'),('optics','Read optics'),('snmp','Test SNMP')]:
            body+='<form method="post" action="/diagnostics">'+field('olt','',o['name'],'hidden')+field('test','',key,'hidden')+'<button>'+label+'</button></form>'
        body+='</div>'
    body+='<div class="box"><h3>MikroTik</h3><form method="post" action="/diagnostics">'+field('test','','mikrotik','hidden')+'<button>Cached API / DHCP / ARP</button></form></div>'
    return page(body,False)

@app.post('/diagnostics')
async def diagnostics_run(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    key=f.get('test','')
    o=next((x for x in CFG['olts'] if x['name']==f.get('olt')),None)
    if key!='mikrotik' and (not o or key not in ('telnet','fdb','active','info','optics','snmp')): return Response(status_code=404)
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
    return page('<div class="box"><h3>'+html.escape(key)+'</h3><p>'+html.escape(result)+'</p><a href="/diagnostics">Назад</a></div>',False)


@app.get('/polling')
def polling_page():
    p=settings(CFG); body='<h2>Polling V5 · 5000 ONU</h2><p>Інтервали у секундах. Кількість workers застосовується після перезапуску контейнера.</p><div class="box"><form method="post" action="/polling">'
    for k,v in p.items(): body+='<label>'+html.escape(k)+' '+field(k,k,v,'number','min=1 max=86400 required')+'</label>'
    body+='<button>Зберегти</button></form></div><div class="box"><h3>Останні завершені цикли (Unix timestamp)</h3><pre>'+html.escape(json.dumps(POLL_STATE,indent=2))+'</pre></div>'
    return page(body,False)

@app.post('/polling')
async def polling_save(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    CFG['polling']=settings({'polling':f}); save_config()
    return Response(status_code=303,headers={'Location':'/polling'})


def save_config():
    import tempfile
    fd, path=tempfile.mkstemp(prefix="config-",suffix=".tmp",dir=".")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(CFG,f,ensure_ascii=False,indent=2)
        os.replace(path,"config.json")
    finally:
        if os.path.exists(path): os.unlink(path)


def field(name, label, value="", kind="text", extra=""):
    return (f'<input name={name} type={kind} placeholder="{label}" title="{label}" '
            f'value="{html.escape(str(value))}" {extra}>')


@app.get("/olts", response_class=HTMLResponse)
def olts(msg: str = "", edit: str = "", nas: str = ""):
    e = html.escape
    body = '<div class="intro"><div><h1>Налаштування обладнання</h1><span class="muted">Керування джерелами моніторингу</span></div></div>'
    body += f'<div class=box>{e(msg)}</div>' if msg else ""
    body += '<div class="box scroll"><table><tr><th>Назва<th>Адреса<th><th></tr>'
    for o in CFG["olts"]:
        link = "/olts?" + urllib.parse.urlencode({"edit": o["name"]})
        body += (f'<tr><td>{e(o["name"])}<td>{e(o["host"])}<td><a href="{e(link)}">Редагувати</a>'
                 f'<td><form method=post action="/olts/delete">{field("name", "", o["name"], "hidden")}'
                 '<label><input type=checkbox required> так</label><button>Видалити з панелі</button></form>')
    o = next((x for x in CFG["olts"] if x["name"] == edit), {})
    keep = "(порожньо = без змін)" if o else ""
    need = "" if o else "required"
    body += (f'</table></div><div class=box><h3>{"Редагувати " + e(edit) if o else "Додати OLT"}</h3>'
             '<form method=post action="/olts/add">' + field("edit", "", o.get("name", ""), "hidden")
             + field("name", "Назва", o.get("name", ""), extra="readonly" if o else "required")
             + field("host", "IP-адреса", o.get("host", ""), extra="required")
             + field("nas_names", "NAS (назви через кому, включно з BGP)", ",".join(o.get("nas_names",[])))
             + field("community", f"SNMP community {keep}", kind="password", extra=need)
             + field("user", "Telnet логін (для IP)", o.get("user", ""))
             + field("password", f"Telnet пароль {keep}", kind="password")
             + field("enable", f"Enable {keep}", kind="password")
             + field("port", "Порт Telnet", o.get("port", 23), "number", "min=1 max=65535")
             + '<button>Зберегти</button></form></div>')
    body += '<div class="box"><h3>MikroTik NAS / BGP</h3><p class="muted">Пакетний збір DHCP та ARP · Read only</p>'
    for router in routers():
        nas_name=router.get('name',router['host'])
        body += '<p><strong>'+e(nas_name)+'</strong> · '+e(router['host'])+' · '+e(str(router.get('port',8728)))+' · <a href="/olts?nas='+urllib.parse.quote(nas_name,safe='')+'">Редагувати</a></p>'
    body += '</div>'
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
    return page(body, refresh=False)


async def form_data(request):
    if not security.same_origin(request): return None
    if request.headers.get('content-type','').split(';')[0] != 'application/x-www-form-urlencoded': return None
    try:
        raw=await request.body()
        if len(raw)>32768: return None
        fields=urllib.parse.parse_qs(raw.decode(),max_num_fields=100,keep_blank_values=True)
        if not secrets.compare_digest(fields.get('csrf',[''])[0],security.csrf_token()): return None
        return {k:v[0].strip() for k,v in fields.items() if k!='csrf'}
    except (ValueError,UnicodeError): return None


def back(msg):
    return Response(status_code=303, headers={"Location": "/olts?" + urllib.parse.urlencode({"msg": msg})})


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
    if f.get('edit') and not old: return back("NAS не знайдено")
    if old and name!=f.get('edit'): return back("Назву NAS не можна змінити")
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}',name): return back("Некоректна назва NAS")
    if not old and any(r.get('name',r['host'])==name for r in items): return back("Така назва вже існує")
    m=dict(old or {},name=name)
    m.update({k:f[k] for k in ("host","user","password") if f.get(k)})
    port=f.get("port") or "8728"
    if not all(m.get(k) for k in ("host","user","password")) or not valid_port(port) or not security.allowed_device(m["host"],CFG):
        return back("MikroTik: перевірте IP, логін, пароль і порт")
    m.update(port=int(port),tls=f.get('tls')=='yes',ppp=f.get('ppp')=='yes')
    if old: items[items.index(old)]=m
    else: items.append(m)
    CFG["mikrotiks"]=items
    CFG.pop("mikrotik",None)
    save_config()
    return back("NAS збережено; підключення перевіриться під час опитування")

@app.post('/onu/vlan-preview')
async def vlan_preview(request: Request):
    f=await form_data(request)
    if f is None: return Response(status_code=403)
    olt,name=f.get('olt',''),f.get('name','')
    target=next((o for o in CFG['olts'] if o['name']==olt),None)
    if not target or not re.fullmatch(r'EPON\d+/\d+:\d+',name): return Response(status_code=404)
    if not f.get('vlan','').isascii() or not f['vlan'].isdecimal() or len(f['vlan'])>4 or not 1<=int(f['vlan'])<=4094:
        return Response('Некоректний VLAN',status_code=400)
    with closing(db()) as c:
        r=c.execute('SELECT * FROM onu WHERE olt=? AND name=?',(olt,name)).fetchone()
    if not r or not normalize_mac(r['mac']) or r['mac']!=f.get('mac') or not r['online'] or time.time()-r['seen']>max(180,settings(CFG)['status']*3):
        return Response('ONU або стан змінився. Оновіть сторінку.',status_code=409)
    e=html.escape
    return page('<div class="box"><h1>Попередній перегляд VLAN</h1><p>'+e(olt+' / '+name+' · '+r['mac'])+'</p><p>Спостережені VLAN (FDB): '+e(r['vlans'] or 'невідомо')+'</p><h2>Цільовий VLAN: '+e(f['vlan'])+'</h2><p>Перевірити конфігурацію UNI, цільовий VLAN на trunk і підготовку IP у білінгу. Після зміни перевірити DHCP / ARP.</p><p class="muted">DRY RUN: жодної команди не відправлено. Запис на MikroTik відсутній. Реальна зміна OLT недоступна до перевірки команд конкретної прошивки.</p><a href="/onu?'+e(urllib.parse.urlencode(dict(olt=olt,name=name)))+'">Повернутися до ONU</a></div>',False)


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
    with closing(db()): pass
    threading.Thread(target=alert_worker,daemon=True).start()
    threading.Thread(target=poller, daemon=True).start()
    tls = CFG['web'].get('tls', {})
    if CFG.get('security',{}).get('require_https') and not (tls.get('cert') and tls.get('key')):
        sys.exit('HTTPS requires web.tls.cert and web.tls.key')
    uvicorn.run(app, host=CFG["web"].get("host", "0.0.0.0"), port=8080, proxy_headers=False, access_log=False,
                ssl_certfile=tls.get('cert'), ssl_keyfile=tls.get('key'))
