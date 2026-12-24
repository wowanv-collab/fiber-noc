"""Web access, sessions, and authorization."""
import base64, hashlib, hmac, ipaddress, json, logging, os, re, secrets, threading, time
from collections import OrderedDict
from contextvars import ContextVar
from urllib.parse import urlsplit
from fastapi.responses import Response

LOG = logging.getLogger('uvicorn.error')
IDENTITY = ContextVar('identity', default=None)
CSRF_KEY = secrets.token_bytes(32)
LOCK = threading.Lock()
FAILURES = OrderedDict()
SESSIONS = OrderedDict()
COOKIE = 'fiber_noc_session'
SESSION_TTL = 8*3600
ADMIN_PATHS = {'/migration','/migration/discover','/migration/preview','/migration/apply','/migration/job','/migration/save','/olts/trunks','/olts/trunks/inspect','/olts/trunks/preview','/olts/trunks/apply','/network-map/streets/search','/network-map/streets/save','/network-map/streets/confirm','/network-map/location','/billing/config','/billing/sync','/olts','/olts/add','/olts/delete','/mikrotik','/mikrotiks','/mikrotiks/delete','/mikrotiks/traffic','/polling','/users','/users/save','/users/delete','/olts/backup','/onu/reboot','/onu/reboot-status','/onu/vlan-apply','/onu/vlan-preview'}
TECH_PATHS = {'/diagnostics','/onu/diagnostics','/onu/vlan-preview'}

def hash_password(password):
    salt=secrets.token_bytes(16)
    return 'pbkdf2_sha256$600000$'+salt.hex()+'$'+hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000).hex()

def verify(password, account):
    try:
        if account.get('password_hash'):
            alg, rounds, salt, digest=account['password_hash'].split('$')
            if alg!='pbkdf2_sha256' or int(rounds)!=600000: return False
            return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex(),digest)
        return bool(account.get('password')) and hmac.compare_digest(password.encode(),account['password'].encode())
    except (ValueError,TypeError,AttributeError): return False

def accounts(cfg):
    w=cfg['web']; result={w['user']:dict(w,role='admin')}
    for a in w.get('users',[]):
        if a['user'] in result or a.get('role') not in ('admin','technician','viewer'): raise ValueError('Duplicate user or invalid role')
        result[a['user']]=dict(a,role='viewer' if a['role']=='technician' else a['role'])
    return result

def csrf_token(identity=None):
    identity=identity or IDENTITY.get()
    return hmac.new(CSRF_KEY,(identity[0]+':'+(identity[2] if len(identity)>2 else 'basic')).encode(),hashlib.sha256).hexdigest() if identity else ''

def add_csrf(body):
    token=csrf_token()
    if not token: return body
    return re.sub(r'(<form\b[^>]*\bmethod\s*=\s*["\']?post["\']?[^>]*>)',lambda m:m[0]+'<input type="hidden" name="csrf" value="'+token+'">',body,flags=re.I)

def allowed_device(host,cfg):
    # Literal IPs only when an allowlist is configured, preventing DNS rebinding.
    if not isinstance(host,str) or not host or host.startswith('-') or any(c.isspace() for c in host): return False
    nets=cfg.get('security',{}).get('device_networks',[])
    if not nets: return bool(re.fullmatch(r'[A-Za-z0-9.:%_-]+',host))
    try: return any(ipaddress.ip_address(host) in ipaddress.ip_network(n,strict=False) for n in nets)
    except ValueError: return False

def same_origin(request):
    origin=request.headers.get('origin','')
    try:
        p=urlsplit(origin)
        return p.scheme in ('http','https') and p.netloc==request.headers.get('host') and not p.path and not p.query and not p.fragment and p.scheme==request.url.scheme
    except ValueError: return False

def headers(response):
    for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'Permissions-Policy':'camera=(), microphone=(), geolocation=()'}.items(): response.headers[k]=v
    return response

def fingerprint(account):
    return hashlib.sha256(repr((account.get('role'),account.get('password'),account.get('password_hash'))).encode()).hexdigest()

def login_blocked(ip):
    now=time.monotonic()
    with LOCK:
        count,until=FAILURES.get(ip,(0,0))
        return max(1,int(until-now)) if now<until and count>=8 else 0

def fail_login(ip):
    now=time.monotonic()
    with LOCK:
        c,u=FAILURES.get(ip,(0,0))
        FAILURES[ip]=(c+1 if now<u else 1,now+300)
        FAILURES.move_to_end(ip)
        while len(FAILURES)>4096: FAILURES.popitem(last=False)
    LOG.warning('web authentication failed from %s',ip)

async def login_session(request,cfg,user,password):
    from starlette.concurrency import run_in_threadpool
    ip=request.client.host if request.client else 'unknown'
    account=accounts(cfg).get(user)
    if login_blocked(ip): return None
    if not account or not await run_in_threadpool(verify,password,account):
        fail_login(ip); return None
    sid=secrets.token_urlsafe(32); now=time.monotonic()
    with LOCK:
        for k,v in list(SESSIONS.items()):
            if v[1]<=now: SESSIONS.pop(k,None)
        SESSIONS.pop(request.cookies.get(COOKIE,''),None)
        SESSIONS[sid]=(user,now+SESSION_TTL,fingerprint(account))
        FAILURES.pop(ip,None)
        while len(SESSIONS)>4096: SESSIONS.popitem(last=False)
    return sid

def revoke_session(request):
    with LOCK: SESSIONS.pop(request.cookies.get(COOKIE,''),None)

def session_identity(request,cfg):
    sid=request.cookies.get(COOKIE,'')
    with LOCK: entry=SESSIONS.get(sid)
    if not entry: return None
    user,expiry,fp=entry
    a=accounts(cfg).get(user)
    if expiry<=time.monotonic() or not a or not hmac.compare_digest(fp,fingerprint(a)):
        revoke_session(request); return None
    return (user,a['role'],sid)

def browser(request):
    return 'text/html' in request.headers.get('accept','').lower()

async def protect(request,call_next,cfg):
    from starlette.concurrency import run_in_threadpool
    sec=cfg.get('security',{}); ip=request.client.host if request.client else 'unknown'
    allowed=sec.get('client_networks',[])
    if allowed:
        try: ok=any(ipaddress.ip_address(ip) in ipaddress.ip_network(n,strict=False) for n in allowed)
        except ValueError: ok=False
        if not ok: return headers(Response(status_code=403))
    if sec.get('require_https',False) and request.url.scheme!='https': return headers(Response('HTTPS required',status_code=403))
    if request.method=='POST':
        if not same_origin(request): return headers(Response(status_code=403))
        try: length=int(request.headers.get('content-length','-1'))
        except ValueError: length=-1
        if not 0<=length<=32768: return headers(Response(status_code=413))
    if request.url.path=='/login':
        return headers(await call_next(request))
    identity=session_identity(request,cfg)
    if not identity:
        if browser(request):
            return headers(Response(status_code=303,headers={'Location':'/login'}))
        wait=login_blocked(ip)
        if wait: return headers(Response('Too many failed logins',status_code=429,headers={'Retry-After':str(wait)}))
        # Explicit HTTP Basic retained for non-browser recovery/API clients.
        user=password=''; account=None
        try:
            raw=request.headers.get('authorization',''); scheme,encoded=raw.split(' ',1)
            if scheme.lower()!='basic' or len(encoded)>4096: raise ValueError()
            user,password=base64.b64decode(encoded,validate=True).decode().split(':',1)
            account=accounts(cfg).get(user)
        except (ValueError,UnicodeError): pass
        if not account or not await run_in_threadpool(verify,password,account):
            if raw: fail_login(ip)
            return headers(Response(status_code=401,headers={'WWW-Authenticate':'Basic realm="Fiber NOC", charset="UTF-8"'}))
        identity=(user,account['role'])
    user,role=identity[:2]; path=request.url.path
    if (path in ADMIN_PATHS|TECH_PATHS and role!='admin') or (request.method not in ('GET','HEAD') and role=='viewer' and path!='/logout'):
        return headers(Response(status_code=403))
    token=IDENTITY.set(identity)
    try:
        response=await call_next(request)
        if request.method=='POST': LOG.info('web action user=%r role=%s path=%s status=%s',user,role,path,response.status_code)
        response=headers(response)
        if path in ('/network-map','/network-map/streets') and request.method=='GET' and response.status_code==200:
            mode=request.query_params.get('tiles')
            if mode=='1':
                response.headers['Content-Security-Policy']=response.headers['Content-Security-Policy'].replace("img-src 'self' data:","img-src 'self' data: https://tile.openstreetmap.org")
                response.headers['Referrer-Policy']='strict-origin-when-cross-origin'
            elif mode=='2':
                response.headers['Content-Security-Policy']=response.headers['Content-Security-Policy'].replace("img-src 'self' data:","img-src 'self' data: https://tiles.maps.eox.at")
        return response
    finally: IDENTITY.reset(token)
