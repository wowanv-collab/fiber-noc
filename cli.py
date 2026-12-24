"""Read-only BDCOM EPON collectors with firmware identity and bounded fallbacks."""
import re
import hashlib
import json
import time
from dataclasses import dataclass
from contextlib import contextmanager
from snmp import normalize_mac
from bdcom_onu import parse_signal

MAC = re.compile(r'^[ \t]*(\d+)[ \t]+([0-9a-f.:-]+)[ \t]+(\S+)[ \t]+(?:epon|e)[ \t]*(\d+/\d+:\d+)[ \t]*$', re.I|re.M)
ACTIVE = re.compile(r'^\s*(EPON\d+/\d+:\d+)\s+([\da-f.]+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d{4}\.\d\d\.\d\d\.\d\d:\d\d:\d\d)\s+(\d{4}\.\d\d\.\d\d\.\d\d:\d\d:\d\d)\s+(\S+)(?:[ \t]+|\s*\n\s*)(\d+\.\d\d:\d\d:\d\d)',re.I|re.M)
INFO = re.compile(r'^\s*(EPON\d+/\d+:\d+)\s+(\S+)\s+(\S+)\s+([\da-f.]+)\s+(.*?)\s+(static|dynamic)\s+(\S+)\s+(\S+)\s*$',re.I|re.M)
NUM = r'(-?\d+(?:\.\d+)?)'

def parse_fdb(text):
    out={}
    for vlan,mac,kind,onu in MAC.findall(clean(text)):
        mac=normalize_mac(mac)
        if mac and 1<=int(vlan)<=4094:
            entry={'mac':mac,'vlan':int(vlan),'type':kind}
            rows=out.setdefault("EPON"+onu,[])
            if entry not in rows: rows.append(entry)
    return out

def parse_macs(text):
    return {k:sorted({r['mac'] for r in v}) for k,v in parse_fdb(text).items()}

ONU_ROW = re.compile(r'^\s*(?:EPON|E)\s*(\d+/\d+:\d+)\s+', re.I)
MAC_TOKEN = r'(?:[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{12})'
DATE_TOKEN = r'(?:\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}[.T ]\d{1,2}:\d{2}:\d{2}|N/A|--+|unknown)'
ACTIVE_HEAD = re.compile(r'^('+MAC_TOKEN+r')\s+(\S+)\s+(\S+)\s+(\d+|N/A|--+)\s+(\d+|N/A|--+)(?:\s+|$)',re.I)
ACTIVE_TAIL = re.compile(r'^('+DATE_TOKEN+r')\s+('+DATE_TOKEN+r')\s+(.*?)$',re.I)
UPTIME = re.compile(r'(?:^|\s)((?:\d+\.)?\d{1,3}:\d{2}:\d{2})\s*$',re.I)
INFO_LEGACY = re.compile(r'^('+MAC_TOKEN+r')\s+(.*?)\s*(?:\s|^)(static|dynamic)\s+(auto[-_]configured|deregistered|registered|authenticated)(?:\s+(.*))?$',re.I)
INFO_ROW = re.compile(r'^(\S+)\s+(\S+)\s+('+MAC_TOKEN+r')\s+(.*?)\s*(?:\s|^)(static|dynamic)\s+(\S+)(?:\s+(.*))?$',re.I)


def onu_records(text):
    """Collect wrapped table rows without crossing table or ONU boundaries."""
    name=None; parts=[]
    for raw in clean(text).splitlines():
        line=raw.strip()
        m=ONU_ROW.match(line)
        if m:
            if name: yield name, ' '.join(parts)
            name='EPON'+m.group(1); parts=[line[m.end():]]
        elif (re.match(r'^(?:Interface\s|Intf\s*Name\s|Alivetime\s*$|[- ]{4,}$|\S+[#>](?:\s|$))',line,re.I)):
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
        legacy=False
        if m:
            vendor,model,mac,desc,bind,status,reason=m.groups()
        else:
            # Older 3310 tables start with MAC, without vendor/model columns.
            m=INFO_LEGACY.match(body)
            if not m: continue
            mac,desc,bind,status,reason=m.groups()
            vendor=model=None; legacy=True
        if not normalize_mac(mac): continue
        status=status.lower().replace('_','-')
        row=dict(mac=normalize_mac(mac),vendor=None if vendor=='----' else vendor,model=None if model=='----' else model,description=desc.strip(),cli_status=status,reason=None if legacy else reason or None,online=True if status=='auto-configured' else False if status=='deregistered' else None)
        # Numeric legacy tails can be distance / RTT rather than dereg reason.
        # Only map when both explicit column names follow Status in this order.
        if legacy and re.search(r'Status[ \t]+Distance\(m\)\s+RTT\(TQ\)',text,re.I):
            values=(reason or '').split()
            if len(values)==2:
                for key,value in zip(('distance','rtt'),values):
                    if value.isdecimal(): row[key]=int(value)
        out[n]=row
    return out

def parse_optics(text):
    text=clean(text)
    ports={}; rx={}
    for row in re.findall(r'^\s*(epon\d+/\d+)\s+'+r'\s+'.join([NUM]*4)+r'[ \t]*$',text,re.I|re.M):
        ports[row[0].upper()]=dict(zip(('temperature','voltage','current','tx'),map(float,row[1:])))
    for n,v in re.findall(r'^\s*(epon\d+/\d+:\d+)\s+'+NUM+r'[ \t]*$',text,re.I|re.M):
        if -50<float(v)<10: rx[n.upper()]=float(v)
    return ports,rx

# Wait for an actual CLI prompt, not a gap in network traffic.
PROMPT = re.compile(r'(?:^|\n)[^\n\r ]+([#>])[ \t]*$')
PAGER = re.compile(r'(?:--+\s*more\s*--+|press (?:any key|space(?: bar)?)(?: to continue)?|<more>)[ \t]*$', re.I)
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
    conn.write_channel(command+getattr(conn,'TELNET_RETURN','\r\n'))
    deadline=clock()+timeout
    buf=''; pages=0
    while clock()<deadline:
        chunk=conn.read_channel()
        if chunk:
            if not allow_password:
                trace(conn, 'RECV CHUNK', chunk)
            buf+=chunk
            if len(buf)>8*1024*1024: raise RuntimeError('CLI output size limit exceeded')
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
def session(olt, operation=None, command_timeout=180):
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
        # Session-only setting. Older builds may reject it; pagination is still handled.
        init=exchange(conn,'terminal length 0',timeout=30)
        if not privileged(init): raise PermissionError('CLI privilege lost')
        def run(cmd):
            if not allowed_show(cmd) and not allowed_action(olt,operation,cmd):
                raise ValueError('Command not in approved operation allowlist')
            timeout=15 if operation and operation[0]=='reboot' and allowed_action(olt,operation,cmd) else min(command_timeout,30) if operation and operation[0]=='reboot' else command_timeout
            text=exchange(conn,cmd,timeout=timeout)
            if not privileged(text):
                raise TimeoutError('CLI output ended without privileged prompt')
            if REJECTED.search(text):
                raise CommandRejected('CLI command rejected')
            return text
        yield run
    except Exception as exc:
        logger('ERROR', type(exc).__name__)
        raise
    finally:
        try: conn.disconnect()
        except Exception: pass

# All seven new builds and the original P3310B have explicit identities.
# Command grammars are shared candidates until real output proves a difference.
# Do not infer SNMP OIDs or configuration commands from the build number.
@dataclass(frozen=True)
class Profile:
    model: str
    version: str
    build: int
    @property
    def label(self):
        return f'{self.model} {self.version} / {self.build}'
    def candidates(self, key):
        return COMMAND_CANDIDATES[key]

PROFILES = { (m,v,b): Profile(m,v,b) for m,v,b in (
    ('P3310B','10.1.0B',63244),
    ('P3310C','10.1.0E',37276), ('P3310C','10.1.0E',46085),
    ('P3310D','10.1.0F',69083), ('P3310D','10.1.0F',74816),
    ('P3608B','10.1.0F',72136), ('P3608B','10.1.0F',108072),
    ('P3600-16E','10.1.0G',104155),
)}
EXPECTED = { '192.168.'+ip: PROFILES[m,v,b] for ip,m,v,b in (
    ('20.12','P3608B','10.1.0F',72136), ('20.17','P3310D','10.1.0F',74816),
    ('20.21','P3310D','10.1.0F',69083), ('20.30','P3608B','10.1.0F',72136),
    ('20.34','P3310C','10.1.0E',46085), ('20.45','P3310C','10.1.0E',37276),
    ('20.240','P3600-16E','10.1.0G',104155), ('20.242','P3600-16E','10.1.0G',104155),
    ('21.25','P3608B','10.1.0F',108072), ('21.26','P3608B','10.1.0F',72136),
    ('21.29','P3310C','10.1.0E',46085), ('21.41','P3310C','10.1.0E',46085),
)}
GENERIC = Profile('BDCOM','unknown',0)
VERSION = re.compile(r'BDCOM(?:\(tm\))?\s+(P[\w-]+)\s+Software,\s*Version\s+([\w.]+)\s+Build\s+(\d+)',re.I)
REJECTED = re.compile(r'(?:^|\n)[ \t]*%?[ \t]*(?:invalid (?:input|command|parameter)|unknown command|unrecognized command|incomplete command|ambiguous command|command not found|permission denied|error: (?:invalid|unknown|unrecognized))',re.I)
class CommandRejected(ValueError): pass

COMMAND_CANDIDATES = {
    'fdb': ('show mac address-table','show mac address-table brief'),
    'active': ('show epon active-onu',),
    'info': ('show epon onu-information',),
    'optics': ('show epon optical-transceiver-diagnosis',),
}
PARSERS = dict(fdb=parse_fdb,active=parse_active,info=parse_info,optics=parse_optics)
IDENTITY_CACHE = {}
COMMAND_CACHE = {}

def allowed_show(cmd):
    return (cmd in ('show version','show ver','show running-config','show vlan','show vlan id 3000') or
            bool(re.fullmatch(r'show running-config interface epon[0-9]+/[0-9]+:[0-9]+',cmd)) or
            bool(re.fullmatch(r'show epon (?:active-onu|onu-information) interface epon\d+/\d+',cmd)) or
            bool(re.fullmatch(r'show epon interface epon\d+/\d+:\d+ onu port [1-8] ctc vlan',cmd)) or
            any(cmd in candidates for candidates in COMMAND_CANDIDATES.values()) or
            bool(re.fullmatch(r'show epon optical-transceiver-diagnosis interface epon\d+/\d+',cmd)) or
            bool(re.fullmatch(r'show epon interface epon\d+/\d+:\d+ onu ctc optical-transceiver-diagnosis',cmd)))

def allowed_action(olt,operation,cmd):
    if not operation: return False
    kind,name,port=operation
    if kind=='migration3000':
        return (olt.get('allow_vlan3000') is True and isinstance(name,tuple) and 1<=len(name)<=10
                and all(re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',n) for n in name) and port==1
                and cmd in ('config','exit',vlan_command(olt),*('interface '+n.lower() for n in name)))
    if kind=='migration-save':
        return olt.get('allow_vlan3000') is True and name==() and port==0 and cmd=='write all'
    if kind=='trunk3000':
        return (olt.get('allow_trunk3000') is True and isinstance(name,tuple) and 0<=len(name)<=32 and (name or port is True)
                and all(TRUNK_PORT.fullmatch(n) for n in name)
                and (cmd in ('config','exit',*('interface '+n for n in name)) or
                     (bool(name) and cmd==TRUNK_ADD) or (port is True and cmd==VLAN_CREATE)))
    if not re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',name): return False
    if kind=='reboot' and olt.get('allow_reboot') is True:
        return cmd=='epon reboot onu interface '+name.lower()
    if kind=='vlan3000' and olt.get('allow_vlan3000') is True and port==1:
        return cmd in ('config','interface '+name.lower(),vlan_command(olt),'exit')
    return False

def verify_live_onu(run,name,mac):
    if not re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',name) or not normalize_mac(mac):
        raise ValueError('invalid ONU identity')
    port=name.split(':')[0]
    try: raw=run('show epon active-onu interface '+port.lower())
    except CommandRejected: raw=run('show epon active-onu')
    current=parse_active(raw).get(name)
    if not current or current['mac']!=normalize_mac(mac):
        raise ValueError('live ONU MAC mismatch or ONU offline; no action sent')
    return current

def known_firmware(olt,run):
    profile=detect_profile(olt,run,force=True)
    if (profile.model,profile.version,profile.build) not in PROFILES:
        raise ValueError('unknown actual firmware; no action sent')
    return profile

def uptime_seconds(value):
    m=re.fullmatch(r'(?:(\d+)\.)?(\d{1,3}):(\d{2}):(\d{2})',str(value or ''))
    if not m: return None
    days,hours,mins,secs=(int(v or 0) for v in m.groups())
    if mins>=60 or secs>=60 or days>36500: return None
    return days*86400+hours*3600+mins*60+secs

def reboot_confirmed(previous,current,elapsed):
    # Require a fresh read of the same ONU and a new registration or uptime
    # reset consistent with the time since the command. Never infer from online alone.
    if not previous or not current or not previous.get('mac') or previous.get('mac')!=current.get('mac'): return False
    before=uptime_seconds(previous.get('uptime')); after=uptime_seconds(current.get('uptime'))
    if after is None or elapsed<0 or after>elapsed+5: return False
    a=previous.get('registration'); b=current.get('registration')
    changed=bool(a and b and a!=b and re.match(r'^\d{4}',a) and re.match(r'^\d{4}',b))
    reset=before is not None and before+elapsed-after>=10
    return changed or reset

def read_reboot_state(olt,name,mac):
    with session(olt,command_timeout=25) as run:
        return verify_live_onu(run,name,mac)

def reboot_onu(olt,name,mac,progress=lambda stage:None):
    op=('reboot',name,0)
    cmd='epon reboot onu interface '+name.lower()
    if not allowed_action(olt,op,cmd): raise PermissionError('ONU reboot not enabled for this OLT')
    progress('connecting')
    with session(olt,operation=op) as run:
        progress('firmware')
        known_firmware(olt,run)
        progress('identity')
        previous=verify_live_onu(run,name,mac)
        progress('sending')
        sent_at=time.monotonic()
        try:
            result=run(cmd)
        except (TimeoutError,OSError,EOFError):
            # The command may already have executed; never resend it.
            return dict(sent=True,ack=False,previous=previous,sent_at=sent_at)
        if re.search(r'(?im)^\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',result):
            raise ValueError('OLT reported an error; check ONU state')
        return dict(sent=True,ack=True,previous=previous,sent_at=sent_at)

def vlan_state(raw):
    # Firmware variants print either "Default VLAN ID" or "VLAN ID".
    # Reject conflicting or malformed read-back values rather than guessing.
    modes={v.strip().lower() for v in re.findall(r'(?im)^[ \t]*VLAN[ \t]+mode[ \t]*:[ \t]*([^\r\n]*)',raw)}
    values={v.strip() for v in re.findall(r'(?im)^[ \t]*(?:Default[ \t]+)?VLAN[ \t]+ID[ \t]*:[ \t]*([^\r\n]*)',raw)}
    mode=next(iter(modes)) if len(modes)==1 else None
    vid=None
    parsed=[re.fullmatch(r'([0-9]{1,4})(?:[ \t]+priority[ \t]+[0-7])?',v,re.I) for v in values]
    if parsed and all(parsed):
        numbers={int(m[1]) for m in parsed}
        if len(numbers)==1:
            candidate=next(iter(numbers))
            if 0<=candidate<=4094: vid=candidate
    if len(values)>0 and vid is None: mode=None
    return mode,vid

def configured_uni_vlan(raw,name,port=1):
    """Only explicit settings in the exact ONU interface, never a PON/template."""
    if not re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',name) or port!=1: return None
    blocks=re.findall(r'(?im)^interface[ \t]+(?:epon|e)[ \t]*'+re.escape(name[4:])+r'[ \t]*$([\s\S]*?)(?=^interface[ \t]|^![ \t]*$|\Z)',clean(raw))
    if len(blocks)!=1: return None
    lines=re.findall(r'(?im)^[ \t]*epon onu (?:port 1|all-port) ctc vlan mode[ \t]+([^\n]+)',blocks[0])
    values=[]
    for line in lines:
        m=re.fullmatch(r'tag[ \t]+(?:pvid[ \t]+)?([0-9]{1,4})(?:[ \t]+priority[ \t]+([0-7]))?',line.strip(),re.I)
        if not m or not 1<=int(m[1])<=4094: return None
        values.append(int(m[1]))
    if not values or len(set(values))!=1: return None
    return values[0]

def read_uni_vlan(run,name,port=1,raw=None):
    """Read CTC when available, otherwise verify explicit running-config.
    The fallback proves configuration, not the current ONU operational state.
    """
    if not re.fullmatch(r'EPON[0-9]+/[0-9]+:[0-9]+',name) or port!=1: raise ValueError('Invalid ONU UNI')
    show=f'show epon interface {name.lower()} onu port {port} ctc vlan'
    try:
        response=run(show)
    except CommandRejected:
        response=''
    mode,vid=vlan_state(response)
    if mode=='tag' and vid and 1<=vid<=4094: return mode,vid,'CTC'
    if mode=='transparent': return mode,vid,'CTC'
    # Do not override an explicit but unsupported/conflicting VLAN response.
    if re.search(r'(?im)^\s*(?:Default\s+)?VLAN\s+ID\s*:',response) or (mode is not None and mode!='tag'):
        return mode,vid,'unreadable'
    if mode is None and re.search(r'(?im)^\s*VLAN\s+mode\s*:',response):
        return None,None,'unreadable'
    configured=configured_uni_vlan(raw,name,port) if raw is not None else None
    if configured is None:
        try: config=run('show running-config interface '+name.lower())
        except CommandRejected: config=run('show running-config')
        configured=configured_uni_vlan(config,name,port)
    if configured is None: return None,None,'unreadable'
    return 'tag',configured,'running-config'

def vlan_command(olt):
    suffix='pvid 3000' if olt.get('vlan_tag_pvid') is True else '3000'
    return 'epon onu port 1 ctc vlan mode tag '+suffix

def pon_allows_vlan3000(raw,name):
    pon=name.split(':')[0]
    match=re.search(r'(?im)^interface[ \t]+(?:epon|e)[ \t]*'+re.escape(pon[4:])+r'[ \t]*$([\s\S]*?)(?=^interface[ \t]|^![ \t]*$|\Z)',clean(raw))
    if not match: return False
    block=match[1]
    if not re.search(r'(?im)^\s*switchport mode trunk\s*$',block): return False
    allowed=re.search(r'(?im)^\s*switchport trunk vlan-allowed[ \t]+([^\n]+)',block)
    if not allowed: return False
    for item in allowed[1].strip().split(','):
        if item.strip()=='3000': return True
        m=re.fullmatch(r'\s*(\d+)-(\d+)\s*',item)
        if m and int(m[1])<=3000<=int(m[2]): return True
    return False

def set_vlan3000(olt,name,mac,port):
    op=('vlan3000',name,port)
    cmd=vlan_command(olt)
    if not allowed_action(olt,op,cmd): raise PermissionError('VLAN 3000 not enabled for this OLT')
    show=f'show epon interface {name.lower()} onu port {port} ctc vlan'
    with session(olt,operation=op) as run:
        known_firmware(olt,run)
        verify_live_onu(run,name,mac)
        raw=run('show running-config')
        if not pon_allows_vlan3000(raw,name):
            raise ValueError('VLAN 3000 not explicitly allowed on this PON trunk; no action sent')
        before=read_uni_vlan(run,name,port,raw)
        if before[0] not in ('tag','transparent') or (before[0]=='tag' and not (before[1] and 1<=before[1]<=4094)):
            raise ValueError('unsupported or unreadable existing VLAN mode; no action sent')
        if before[:2]==('tag',3000): return 'VLAN 3000 already configured ('+before[2]+'); no change'
        reply=run('config')
        if not re.search(r'(?i)(?:_config|\(config\))[^\n]*#\s*$',reply):
            raise ValueError('configuration prompt not verified; no change sent')
        reply=run('interface '+name.lower())
        # Refuse a generic config prompt: verify the selected UNI's parent ONU.
        expected=name[4:]
        if not re.search(r'(?i)(?:epon|e)'+re.escape(expected)+r'[^\n]*#\s*$',reply):
            raise ValueError('ONU interface prompt not verified; no change sent')
        result=run(cmd)
        if re.search(r'(?im)^\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',result):
            raise ValueError('OLT reported an error; verify current VLAN')
        run('exit'); run('exit')
        after=read_uni_vlan(run,name,port)
        if after[:2]!=('tag',3000):
            raise ValueError('VLAN command sent but read-back not verified; check manually, no retry')
        return f'VLAN 3000 verified via {after[2]} (previous mode={before[0]}, PVID={before[1]}); running config only; check client connectivity' 

def running_backup(olt):
    with session(olt) as run:
        raw=run('show running-config')
    return backup_text(raw)

def backup_text(raw):
    # Strip command echo and final prompt, keep configuration exactly otherwise.
    lines=clean(raw).splitlines()
    if lines and re.search(r'show running-config\s*$',lines[0],re.I): lines.pop(0)
    if lines and privileged(lines[-1]): lines.pop()
    result='\n'.join(lines).strip()+'\n'
    if len(result)<100 or not re.search(r'(?im)^\s*(?:interface |hostname |vlan |!|version )',result):
        raise ValueError('running-config output not recognized; no backup saved')
    return result

# Physical ports only: never ONU logical interfaces, never access ports.
TRUNK_PORT = re.compile(r'(?:tgigaethernet|gigaethernet|epon)[0-9]{1,2}/[0-9]{1,3}')
TRUNK_ADD = 'switchport trunk vlan-allowed add 3000'
VLAN_CREATE = 'vlan 3000'

def vlan_set(value):
    result=set()
    for part in value.split(','):
        m=re.fullmatch(r' *([0-9]{1,4})(?: *- *([0-9]{1,4}))? *',part)
        if not m: return None
        a,b=int(m[1]),int(m[2] or m[1])
        if not 1<=a<=b<=4094: return None
        result.update(range(a,b+1))
    return result

def trunk_inventory(raw):
    cfg=backup_text(raw)
    vlan_exists=any(3000 in (vlan_set(v) or set()) for v in re.findall(r'(?im)^vlan[ \t]+([0-9, \t-]+)$',cfg))
    rows={}
    for m in re.finditer(r'(?im)^interface[ \t]+([^\n]+)\n([\s\S]*?)(?=^interface[ \t]|^![ \t]*$|\Z)',cfg):
        name=re.sub(r'\s+','',m[1]).lower()
        if not TRUNK_PORT.fullmatch(name): continue
        block=m[2]
        modes=re.findall(r'(?im)^\s*switchport mode[ \t]+([^\n]+)',block)
        allowed=re.findall(r'(?im)^\s*switchport trunk vlan-allowed[ \t]+([^\n]+)',block)
        vlans=vlan_set(allowed[0].strip()) if len(allowed)==1 else None
        mode=modes[0].strip().lower() if len(modes)==1 else 'unknown'
        reason=''
        if name in rows: reason='duplicate interface'
        elif re.search(r'(?im)^\s*shutdown\s*$',block): reason='shutdown'
        elif mode!='trunk': reason='not trunk'
        elif vlans is None: reason='unreadable VLAN list'
        rows[name]=dict(mode=mode,vlans=sorted(vlans) if vlans is not None else None,
                        reason=reason,display=m[1].strip())
    return vlan_exists,rows

def vlan_table_state(raw):
    # Actual BDCOM table: VLAN Status Name Ports. A name or VLAN number
    # appearing in a description is not evidence of an existing VLAN.
    lines=clean(raw).splitlines()
    header=next((i for i,x in enumerate(lines) if re.fullmatch(r'\s*VLAN\s+Status\s+Name\s+Ports\s*',x,re.I)),None)
    if header is None: return None
    rows=set()
    for line in lines[header+1:]:
        m=re.match(r'^\s*(\d{1,4})\s+(?:Static|Dynamic)\s+\S+',line,re.I)
        if m: rows.add(int(m[1]))
    return 'present' if 3000 in rows else None

def vlan3000_state(run,raw):
    # Exact missing message supplied by the operator on their BDCOM OLT.
    # Unknown/rejected/empty output is NOT proof of absence.
    configured,_=trunk_inventory(raw)
    try:
        out=run('show vlan id 3000')
        if vlan_table_state(out)=='present': return 'present'
        if re.search(r'(?im)^\s*%?\s*VLAN 3000 not found in current VLAN database[.!]?\s*$',clean(out)):
            return 'unknown' if configured else 'missing'
    except CommandRejected:
        pass
    try:
        if vlan_table_state(run('show vlan'))=='present': return 'present'
    except CommandRejected:
        pass
    # Older firmware may omit the targeted table; explicit config is
    # positive evidence only, never negative evidence.
    return 'present' if configured else 'unknown'

def trunk_plan(raw,names,olt,state=None):
    exists,rows=trunk_inventory(raw)
    if state is None: state='present' if exists else 'unknown'
    if state not in ('present','missing'): raise ValueError('VLAN 3000 state unknown; no write allowed')
    if state=='missing' and exists: raise ValueError('Conflicting VLAN 3000 state')
    if not 0<=len(names)<=32 or len(set(names))!=len(names) or (not names and state!='missing'):
        raise ValueError('Select 1–32 distinct physical ports, or create missing VLAN only')
    selected={}
    for n in sorted(names):
        if not TRUNK_PORT.fullmatch(n) or n not in rows or rows[n]['reason']:
            raise ValueError('Selected port is not an eligible active trunk')
        selected[n]=rows[n]['vlans']
    payload=json.dumps([olt['host'],int(olt.get('port') or 23),state,selected],sort_keys=True,separators=(',',':'))
    return selected,hashlib.sha256(payload.encode()).hexdigest()

def inspect_trunks(olt,names=None):
    with session(olt) as run:
        known_firmware(olt,run)
        raw=run('show running-config')
        state=vlan3000_state(run,raw)
    if names is None: return state,trunk_inventory(raw)[1]
    selected,digest=trunk_plan(raw,names,olt,state)
    return selected,digest,state

def trunk_prompt(reply,name):
    # BDCOM models abbreviate epon/giga/tgiga in config prompts.
    family,number=re.fullmatch(r'(tgigaethernet|gigaethernet|epon)([0-9]+/[0-9]+)',name).groups()
    alias={'epon':'(?:epon|e)','gigaethernet':'(?:gigaethernet|g)','tgigaethernet':'(?:tgigaethernet|tg)'}[family]
    last=clean(reply).splitlines()[-1].strip() if clean(reply).splitlines() else ''
    return bool(re.search(r'(?i)(?:_|\(|-)' + alias+re.escape(number)+r'\)?#$',last))

def add_trunk_vlan3000(olt,names,digest,save_backup):
    op=('trunk3000',tuple(names),True)
    if not allowed_action(olt,op,VLAN_CREATE): raise PermissionError('Trunk VLAN write not enabled')
    with session(olt,operation=op) as run:
        known_firmware(olt,run)
        raw=run('show running-config')
        state=vlan3000_state(run,raw)
        selected,current=trunk_plan(raw,names,olt,state)
        if current!=digest: raise ValueError('Trunk or VLAN configuration changed; preview again')
        todo=[n for n,v in selected.items() if 3000 not in v]
        if not todo and state=='present': return 'VLAN 3000 already allowed; no change'
        backup=save_backup(backup_text(raw))
        attempted=[]
        creation_attempted=False
        try:
            if state=='missing':
                if not re.search(r'(?i)(?:_config|\(config\))#\s*$',run('config')):
                    raise ValueError('Configuration prompt not verified')
                creation_attempted=True
                reply=run(VLAN_CREATE)
                if re.search(r'(?im)^\s*%?\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',reply):
                    raise ValueError('OLT rejected VLAN creation')
                if re.search(r'(?i)(?:_config_vlan[ _]?3000|\(config-vlan\))#\s*$',reply):
                    reply=run('exit')
                if not re.search(r'(?i)(?:_config|\(config\))#\s*$',reply):
                    raise ValueError('VLAN creation prompt not verified')
                run('exit')
                fresh=run('show running-config')
                if vlan3000_state(run,fresh)!='present':
                    raise ValueError('Created VLAN not confirmed; no port changes sent')
                fresh_rows=trunk_inventory(fresh)[1]
                if any(n not in fresh_rows or fresh_rows[n]['reason'] or fresh_rows[n]['vlans']!=v for n,v in selected.items()):
                    raise ValueError('Selected ports changed during VLAN creation; preview again')
            for n in todo:
                if not re.search(r'(?i)(?:_config|\(config\))#\s*$',run('config')):
                    raise ValueError('Configuration prompt not verified')
                if not trunk_prompt(run('interface '+n),n):
                    raise ValueError('Physical interface prompt not verified')
                attempted.append(n)
                reply=run(TRUNK_ADD)
                if re.search(r'(?im)^\s*%?\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',reply):
                    raise ValueError('OLT rejected additive VLAN command')
                run('exit'); run('exit')
            fresh=run('show running-config')
            if vlan3000_state(run,fresh)!='present': raise ValueError('VLAN 3000 read-back not verified')
            after=trunk_inventory(fresh)[1]
            if any(n not in after or after[n]['reason'] or set(after[n]['vlans'])!=set(v)|{3000} for n,v in selected.items()):
                raise ValueError('Read-back differs from expected VLAN list')
        except Exception as exc:
            raise ValueError('Stopped; VLAN creation attempted: '+('yes' if creation_attempted else 'no')+
                             '; attempted ports: '+(', '.join(attempted) or 'none')+
                             '; backup: '+backup+'; '+type(exc).__name__+
                             '; verify manually before retry') from exc
        return 'Verified: '+('VLAN 3000 created; ' if creation_attempted else '')+(', '.join(todo) or 'no port changes')+'; backup: '+backup+'; running config only'

def parse_version(text):
    m=VERSION.search(clean(text))
    if not m: return None
    model,version,build=m.groups()
    key=(model.upper(),version.upper(),int(build))
    return PROFILES.get(key,Profile(*key))

def device_key(olt):
    return (olt['host'],int(olt.get('port') or 23))

def profile_summary(olt):
    expected=EXPECTED.get(olt.get('host'))
    entry=IDENTITY_CACHE.get(device_key(olt))
    actual=entry[1] if entry else None
    if actual:
        result=actual.label
        if (actual.model,actual.version,actual.build) not in PROFILES:
            result+=' · generic / unverified build'
        if expected and actual!=expected: result+=' · expected '+expected.label
        if time.monotonic()-entry[0]>86400: result+=' · stale identity'
        return result
    return (expected.label+' · expected, not verified' if expected else 'Auto-detect / not verified')

def detect_profile(olt,run,force=False):
    key=device_key(olt); prev=IDENTITY_CACHE.get(key)
    if not force and prev and time.monotonic()-prev[0] < (86400 if prev[1] else 900):
        return prev[1] or GENERIC
    actual=None
    for cmd in ('show version','show ver'):
        try: actual=parse_version(run(cmd))
        except CommandRejected: continue
        if actual: break
    IDENTITY_CACHE[key]=(time.monotonic(),actual)
    if not prev or prev[1]!=actual:
        for cmd_key in list(COMMAND_CACHE):
            if cmd_key[:2]==key: COMMAND_CACHE.pop(cmd_key,None)
    return actual or GENERIC

def stats(key, raw, parsed):
    count=sum(map(len,parsed.values())) if key=='fdb' else sum(map(len,parsed)) if key=='optics' else len(parsed)
    return f'{len(raw)} chars / {len(raw.splitlines())} lines / {count} parsed rows'

def parsed_rows(key,parsed):
    return any(parsed) if key=='optics' else bool(parsed)

def read_table(olt,run,profile,key,ports=()):
    # Prefer last successful syntax for this endpoint/profile. Never retry a transport
    # failure as an alternate command, and never return an incomplete per-port walk.
    cache_key=(*device_key(olt),profile,key)
    candidates=list(profile.candidates(key))
    preferred=COMMAND_CACHE.get(cache_key)
    if preferred in candidates:
        candidates.remove(preferred); candidates.insert(0,preferred)
    raw=''; parsed=None
    for cmd in candidates:
        try: raw=run(cmd)
        except CommandRejected: continue
        parsed=PARSERS[key](raw)
        if parsed_rows(key,parsed):
            COMMAND_CACHE[cache_key]=cmd
            return raw,parsed
    if key=='optics':
        # Try per-PON optics only for observed PON interfaces, not every ONU.
        observed=sorted({p.lower() for p in ports if re.fullmatch(r'EPON\d+/\d+',p,re.I)})
        if 0<len(observed)<=16:
            all_raw=[]; all_ports={}; all_rx={}
            for port in observed:
                chunk=run('show epon optical-transceiver-diagnosis interface '+port)
                p,r=parse_optics(chunk)
                if not p and not r: raise ValueError('no parsed optics rows for '+port)
                all_raw.append(chunk); all_ports.update(p); all_rx.update(r)
            return '\n'.join(all_raw),(all_ports,all_rx)
    raise ValueError(f'no parsed rows ({len(raw)} chars, {len(raw.splitlines())} lines); check firmware / CLI output')

def diagnose(olt,key):
    with session(olt) as run:
        profile=detect_profile(olt,run,force=key=='version')
        if key=='info-sample':
            raw=run('show epon onu-information')
            return '\n'.join(raw.splitlines()[:24])
        if key in ('telnet','version'):
            return 'Login and enable OK; '+profile_summary(olt)
        raw,parsed=read_table(olt,run,profile,key)
        return profile_summary(olt)+'; '+stats(key,raw,parsed)

def collect(olt,keys=None,ports=()):
    data={}; errors={}; observed=set(ports)
    commands=[k for k in PARSERS if keys is None or k in keys]
    from contextlib import ExitStack
    with ExitStack() as stack:
        run=None; profile=None
        for key in commands:
            try:
                if run is None:
                    run=stack.enter_context(session(olt))
                    profile=detect_profile(olt,run)
                raw,parsed=read_table(olt,run,profile,key,observed)
                if key in ('active','info'): observed.update(n.split(':')[0] for n in parsed)
                print(olt.get('name','OLT'), 'CLI', key, stats(key,raw,parsed),flush=True)
                data[key]=parsed
            except Exception as exc:
                errors[key]=str(exc)[:160] if isinstance(exc,(ValueError,PermissionError,TimeoutError)) else type(exc).__name__
                # Parse/unsupported-command failures don't require a new connection.
                # Other failures can leave the stream unsynchronized.
                if profile is None or not isinstance(exc,ValueError):
                    stack.close(); run=None; profile=None
                if isinstance(exc,PermissionError):
                    for remaining in commands:
                        if remaining not in data: errors[remaining]=errors[key]
                    break
    return data,errors

def detail(olt,name):
    if not re.fullmatch(r'EPON\d+/\d+:\d+',name): raise ValueError('invalid ONU')
    with session(olt) as run:
        detect_profile(olt,run)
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

