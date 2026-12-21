"""Read-only BDCOM P3310B CLI collectors (build 63244)."""
import re
import time
from contextlib import contextmanager
from snmp import normalize_mac
from bdcom_onu import parse_signal

MAC = re.compile(r'^\s*(\d+)\s+([0-9a-f.:-]+)\s+(\S+)\s+(epon\d+/\d+:\d+)\s*$', re.I|re.M)
ACTIVE = re.compile(r'^\s*(EPON\d+/\d+:\d+)\s+([\da-f.]+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d{4}\.\d\d\.\d\d\.\d\d:\d\d:\d\d)\s+(\d{4}\.\d\d\.\d\d\.\d\d:\d\d:\d\d)\s+(\S+)(?:[ \t]+|\s*\n\s*)(\d+\.\d\d:\d\d:\d\d)',re.I|re.M)
INFO = re.compile(r'^\s*(EPON\d+/\d+:\d+)\s+(\S+)\s+(\S+)\s+([\da-f.]+)\s+(.*?)\s+(static|dynamic)\s+(\S+)\s+(\S+)\s*$',re.I|re.M)
NUM = r'(-?\d+(?:\.\d+)?)'

def parse_fdb(text):
    out={}
    for vlan,mac,kind,onu in MAC.findall(text):
        mac=normalize_mac(mac)
        if mac and 1<=int(vlan)<=4094:
            entry={'mac':mac,'vlan':int(vlan),'type':kind}
            rows=out.setdefault(onu.upper(),[])
            if entry not in rows: rows.append(entry)
    return out

def parse_macs(text):
    return {k:sorted({r['mac'] for r in v}) for k,v in parse_fdb(text).items()}

ONU_ROW = re.compile(r'^\s*(EPON\d+/\d+:\d+)\s+', re.I)
MAC_TOKEN = r'(?:[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{12})'
DATE_TOKEN = r'(?:\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}[.T ]\d{1,2}:\d{2}:\d{2}|N/A|--+|unknown)'
ACTIVE_HEAD = re.compile(r'^('+MAC_TOKEN+r')\s+(\S+)\s+(\S+)\s+(\d+|N/A|--+)\s+(\d+|N/A|--+)(?:\s+|$)',re.I)
ACTIVE_TAIL = re.compile(r'^('+DATE_TOKEN+r')\s+('+DATE_TOKEN+r')\s+(.*?)$',re.I)
UPTIME = re.compile(r'(?:^|\s)((?:\d+\.)?\d{1,3}:\d{2}:\d{2})\s*$',re.I)
INFO_ROW = re.compile(r'^(\S+)\s+(\S+)\s+('+MAC_TOKEN+r')\s+(.*?)\s*(?:\s|^)(static|dynamic)\s+(\S+)(?:\s+(.*))?$',re.I)


def onu_records(text):
    """Collect wrapped table rows without crossing table or ONU boundaries."""
    name=None; parts=[]
    for raw in clean(text).splitlines():
        line=raw.strip()
        m=ONU_ROW.match(line)
        if m:
            if name: yield name, ' '.join(parts)
            name=m.group(1).upper(); parts=[line[m.end():]]
        elif (re.match(r'^(?:Interface\s|IntfName\s|Alivetime\s*$|[- ]{4,}$|\S+[#>](?:\s|$))',line,re.I)):
            if name: yield name, ' '.join(parts)
            name=None; parts=[]
        elif name and line:
            parts.append(line)
    if name: yield name, ' '.join(parts)


def parse_active(text):
    out={}
    for n,body in onu_records(text):
        m=ACTIVE_HEAD.match(body)
        if not m: continue
        mac,status,oam,d,r=m.groups()
        if not normalize_mac(mac): continue
        row=dict(mac=normalize_mac(mac),distance=int(d) if d.isdecimal() else None,rtt=int(r) if r.isdecimal() else None,oam=oam,online=True)
        tail=body[m.end():].strip()
        dates=ACTIVE_TAIL.match(tail)
        if dates:
            reg,dereg,reason=dates.groups()
            row.update(registration=reg,deregistration=dereg)
            up=UPTIME.search(reason)
            if up:
                row['uptime']=up.group(1)
                reason=reason[:up.start()].strip()
            if reason: row['reason']=reason
        out[n]=row
    return out


def parse_info(text):
    out={}
    for n,body in onu_records(text):
        m=INFO_ROW.match(body)
        if not m: continue
        vendor,model,mac,desc,bind,status,reason=m.groups()
        if not normalize_mac(mac): continue
        out[n]=dict(mac=normalize_mac(mac),vendor=None if vendor=='----' else vendor,model=None if model=='----' else model,description=desc.strip(),cli_status=status,reason=reason or None,online=True if status.lower()=='auto-configured' else False if status.lower()=='deregistered' else None)
    return out

def parse_optics(text):
    ports={}; rx={}
    for row in re.findall(r'^\s*(epon\d+/\d+)\s+'+r'\s+'.join([NUM]*4)+r'[ \t]*$',text,re.I|re.M):
        ports[row[0].upper()]=dict(zip(('temperature','voltage','current','tx'),map(float,row[1:])))
    for n,v in re.findall(r'^\s*(epon\d+/\d+:\d+)\s+'+NUM+r'[ \t]*$',text,re.I|re.M):
        if -50<float(v)<10: rx[n.upper()]=float(v)
    return ports,rx

# Wait for an actual CLI prompt, not a gap in network traffic.
PROMPT = re.compile(r'(?:^|\n)[^\n\r ]+([#>])[ \t]*$')
PAGER = re.compile(r'(?:--+\s*more\s*--+|press (?:any key|space)(?: to continue)?|<more>)[ \t]*$', re.I)
PASSWORD = re.compile(r'password\s*:[ \t]*$', re.I)
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')

def clean(text):
    text=ANSI.sub('',text).replace('\r\n','\n').replace('\r','\n').replace('\x00','')
    # Paging erasure sequences must not eat valid table columns.
    return re.sub(r'\x08+', '', text)

def trace(conn, direction, text):
    logger = getattr(conn, '_noc_trace', None)
    if logger is not None:
        logger(direction, text)


def debug_prompt(conn):
    trace(conn, 'SEND', '<find_prompt: newline>')
    result = conn.find_prompt()
    trace(conn, 'PROMPT', result)
    return result


def exchange(conn, command, timeout=120, allow_password=False, clock=time.monotonic, sleep=time.sleep):
    trace(conn, 'SEND', '[HIDDEN PASSWORD]' if allow_password else command)
    conn.write_channel(command+'\n')
    deadline=clock()+timeout
    buf=''; pages=0
    while clock()<deadline:
        chunk=conn.read_channel()
        if chunk:
            if not allow_password:
                trace(conn, 'RECV CHUNK', chunk)
            buf+=chunk
            text=clean(buf)
            pager=PAGER.search(text)
            if pager:
                pages+=1
                if pages>500: raise RuntimeError('CLI pagination limit exceeded')
                buf=text[:pager.start()]+'\n'
                trace(conn, 'SEND', '<pagination space>')
                conn.write_channel(' ')
                continue
            if PROMPT.search(text) or (allow_password and PASSWORD.search(text)):
                if allow_password:
                    trace(conn, 'RECV', text)
                return text
        sleep(0.1)
    raise TimeoutError('CLI prompt not returned before timeout')

def privileged(text):
    m=PROMPT.search(text)
    return bool(m and m.group(1)=='#')

def timing(conn, command, timeout=180):
    trace(conn, 'SEND', command)
    raw = conn.send_command_timing(command, last_read=5.0, read_timeout=timeout,
                                   strip_prompt=False, strip_command=False)
    trace(conn, 'RECV', raw)
    text=clean(raw)
    # Fall back to channel reads only for pagination; never resend a show command mid-page.
    deadline=time.monotonic()+timeout
    for _ in range(500):
        pager=PAGER.search(text)
        if not pager: return text
        trace(conn, 'SEND', '<pagination space>')
        remaining=deadline-time.monotonic()
        if remaining<5: raise TimeoutError('CLI pagination deadline exceeded')
        conn.write_channel(' ')
        raw = conn.read_channel_timing(last_read=5.0, read_timeout=min(timeout,remaining))
        trace(conn, 'RECV', raw)
        text=text[:pager.start()]+'\n'+clean(raw)
    raise RuntimeError('CLI pagination limit exceeded')

USERNAME = re.compile(r'(?:^|\n)\s*(?:user\s*name|login|user)\s*:[ \t]*$', re.I)
LOGIN_FAILED = re.compile(r'(?:login incorrect|authentication failed|access denied|invalid password|bad password)', re.I)


def login_state(text):
    text = clean(text).rstrip()
    if LOGIN_FAILED.search(text):
        return 'failed'
    if USERNAME.search(text):
        return 'username'
    if PASSWORD.search(text):
        return 'password'
    if PROMPT.search(text):
        return 'prompt'
    return None


def complete_login(conn, username, password, timeout=30, clock=time.monotonic, sleep=time.sleep):
    """Recover when Netmiko returns before BDCOM has finished login."""
    initial = conn.find_prompt()
    state = login_state(initial)
    trace(conn, 'LOGIN STATE', state or 'unrecognized')
    if state == 'prompt':
        return initial
    if state not in ('username', 'password'):
        raise PermissionError('Telnet login: unexpected initial prompt')
    end = clock() + timeout
    sent = set()
    while state in ('username', 'password'):
        if state in sent:
            raise PermissionError('Telnet login: repeated credential request')
        sent.add(state)
        trace(conn, 'SEND', '[LOGIN USERNAME]' if state == 'username' else '[LOGIN PASSWORD HIDDEN]')
        conn.write_channel((username if state == 'username' else password) + getattr(conn, 'TELNET_RETURN', '\r\n'))
        buf = ''
        while clock() < end:
            chunk = conn.read_channel()
            if chunk:
                buf += chunk
                if len(buf) > 65536:
                    raise PermissionError('Telnet login: unexpected response size')
                next_state = login_state(buf)
                if next_state:
                    state = next_state
                    trace(conn, 'LOGIN STATE', state)
                    break
            sleep(0.1)
        else:
            raise PermissionError('Telnet login: timeout waiting for authentication response')
        if state == 'failed':
            raise PermissionError('Telnet login: authentication rejected')
        if state == 'prompt':
            return clean(buf).strip().splitlines()[-1]
    raise PermissionError('Telnet login: unexpected state')


def enter_enable(conn, secret=None):
    """BDCOM: enable without password; send secret only on explicit challenge."""
    prompt = clean(debug_prompt(conn)).strip()
    if privileged(prompt):
        return
    if not PROMPT.search(prompt):
        raise PermissionError('Enable not sent: login prompt is not a CLI prompt')
    trace(conn, 'SEND', 'enable')
    raw = conn.send_command_timing('enable', last_read=3.0,
        read_timeout=30, strip_prompt=False, strip_command=False)
    trace(conn, 'RECV', raw)
    reply = clean(raw)
    if PASSWORD.search(reply):
        if not secret:
            raise PermissionError('Enable password requested but not configured')
        reply = exchange(conn, secret, timeout=30, allow_password=True)
        if PASSWORD.search(reply):
            raise PermissionError('Enable password rejected')
    if privileged(reply) or clean(debug_prompt(conn)).strip().endswith('#'):
        return
    raise PermissionError('Enable: privileged prompt not detected after enable')

@contextmanager
def session(olt):
    from netmiko import ConnectHandler
    # Trace after login, never record raw login writes or configured secrets.
    import threading
    session_id = f"{olt.get('name','OLT')}/{threading.get_ident()}"
    secrets = sorted({str(olt[k]) for k in ('password','enable','community') if olt.get(k)}, key=len, reverse=True)
    def logger(direction, value):
        value = str(value)
        for secret in secrets:
            value = value.replace(secret, '[HIDDEN]')
        if False:  # raw CLI debug disabled in security edition
            print(f'[TELNET DEBUG {session_id}] {direction}: {value!r}', flush=True)
    logger('CONNECT', f"{olt['host']}:{int(olt.get('port') or 23)}")
    conn=ConnectHandler(device_type='generic_telnet',host=olt['host'],port=int(olt.get('port') or 23),username=olt['user'],password=olt['password'],secret=olt.get('enable') or '',conn_timeout=30,auth_timeout=30,banner_timeout=30,global_delay_factor=2,fast_cli=False)
    try:
        conn._noc_trace = logger
        logger('LOGIN', 'Netmiko connected; verifying authentication')
        complete_login(conn, olt['user'], olt['password'])
        logger('LOGIN', 'CLI prompt confirmed')
        enter_enable(conn, olt.get('enable'))
        timing(conn,'terminal length 0',30)
        def run(cmd):
            text=timing(conn,cmd)
            if re.search(r'(?:^|\n)\s*%?\s*(?:invalid input|unknown command|unrecognized command|incomplete command|permission denied)',text,re.I):
                raise ValueError('CLI command rejected')
            if not privileged(text):
                raise TimeoutError('CLI output ended without privileged prompt')
            return text
        yield run
    except Exception as exc:
        logger('ERROR', type(exc).__name__)
        raise
    finally:
        try: conn.disconnect()
        except Exception: pass

COMMANDS=[('fdb','show mac address-table',parse_fdb),('active','show epon active-onu',parse_active),('info','show epon onu-information',parse_info),('optics','show epon optical-transceiver-diagnosis',parse_optics)]

def stats(key, raw, parsed):
    count=sum(map(len,parsed.values())) if key=='fdb' else sum(map(len,parsed)) if key=='optics' else len(parsed)
    return f'{len(raw)} chars / {len(raw.splitlines())} lines / {count} parsed rows'

def diagnose(olt, key):
    with session(olt) as run:
        if key=='telnet': return 'Login and enable OK; privileged prompt confirmed'
        cmd, parser=next((c,p) for k,c,p in COMMANDS if k==key)
        raw=run(cmd); parsed=parser(raw)
        return stats(key,raw,parsed)

def collect(olt, keys=None):
    data={}; errors={}
    commands=[item for item in COMMANDS if keys is None or item[0] in keys]
    # Reconnect on the next command if a channel fails. Keep good results.
    from contextlib import ExitStack
    with ExitStack() as stack:
        run=None
        for key,cmd,parser in commands:
            for attempt in range(1):
                try:
                    if run is None: run=stack.enter_context(session(olt))
                    raw=run(cmd); parsed=parser(raw)
                    if not parsed or (key=='optics' and not any(parsed)):
                        raise ValueError(f'no parsed rows ({len(raw)} chars, {len(raw.splitlines())} lines); inspect CLI output')
                    print(olt.get('name','OLT'), 'CLI', key, stats(key,raw,parsed), flush=True)
                    data[key]=parsed; errors.pop(key,None); break
                except Exception as exc:
                    # Do not log raw authentication traffic or credentials.
                    errors[key]=str(exc)[:160] if isinstance(exc,(ValueError,PermissionError,TimeoutError)) else type(exc).__name__
                    stack.close(); run=None
                    if isinstance(exc, PermissionError):
                        for remaining, _, _ in commands:
                            if remaining not in data:
                                errors[remaining] = errors[key]
                        return data, errors
    return data,errors

def detail(olt,name):
    if not re.fullmatch(r'EPON\d+/\d+:\d+',name): raise ValueError('invalid ONU')
    with session(olt) as run:
        raw=run('show epon interface '+name.lower()+' onu ctc optical-transceiver-diagnosis')
    result=parse_signal(raw)
    if not result: raise ValueError('no optical diagnostics returned')
    return result

def add_macs(olt,behind,onus=None):
    data,errors=collect(olt)
    if 'fdb' not in data: raise ValueError(errors.get('fdb','no FDB'))
    for name,rows in data['fdb'].items():
        behind[name]=sorted(set(behind.get(name,[])+[r['mac'] for r in rows]))
    if onus is not None:
        for o in onus: o.setdefault('vlans',set()).update(str(r['vlan']) for r in data['fdb'].get(o['onu'],[]))
    return behind
