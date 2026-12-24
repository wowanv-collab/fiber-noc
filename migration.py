"""Public IP migration: explicit MAC list, verified identity, bounded ONU batches."""
import re, hashlib, json
from collections import defaultdict
from snmp import normalize_mac
import cli

MAX_IMPORT=300
MAX_BATCH=10
MAC_PATTERN=re.compile(r'(?<![0-9a-f])(?:[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{12})(?![0-9a-f])',re.I)
ONU_NAME=re.compile(r'EPON[0-9]+/[0-9]+:[0-9]+')

def parse_list(text):
    if len(text)>24000: raise ValueError('MAC list too long')
    out=[]
    for line in text.splitlines():
        if not line.strip(): continue
        found=MAC_PATTERN.findall(line)
        if not found: raise ValueError('Every nonempty line must contain a MAC')
        for match in found:
            mac=normalize_mac(match)
            if not mac or mac in ('000000000000','ffffffffffff') or int(mac[:2],16)&1:
                raise ValueError('Invalid unicast MAC')
            if mac not in out: out.append(mac)
    if not 1<=len(out)<=MAX_IMPORT: raise ValueError('Enter 1–300 distinct MAC addresses')
    return out

def resolve(macs,onus,fdb,now,status_age,fdb_age):
    """Cached discovery only. Never act on a stale or ambiguous association."""
    by_key={(r['olt'],r['name']):dict(r) for r in onus}
    owners=defaultdict(set)
    for key,r in by_key.items():
        mac=normalize_mac(r['mac'])
        if mac: owners[mac].add(key)
    for r in fdb:
        mac=normalize_mac(r['mac'])
        if mac and r['seen']>=now-fdb_age: owners[mac].add((r['olt'],r['name']))
    out=[]
    for mac in macs:
        keys=owners.get(mac,set())
        if len(keys)!=1:
            out.append(dict(input=mac,status='ambiguous' if keys else 'not found'))
            continue
        key=next(iter(keys)); r=by_key.get(key)
        if not r or not r['online'] or r['seen']<now-status_age or not ONU_NAME.fullmatch(r['name']) or not normalize_mac(r['mac']):
            out.append(dict(input=mac,status='offline/stale'))
            continue
        out.append(dict(input=mac,status='candidate',olt=r['olt'],name=r['name'],mac=normalize_mac(r['mac']),kind='ONU' if normalize_mac(r['mac'])==mac else 'client',ips=r['ips'] or ''))
    return out

def targets(rows):
    result={}
    for r in rows:
        key=(r['olt'],r['name'])
        t=result.setdefault(key,dict(olt=r['olt'],name=r['name'],mac=r['mac'],inputs=[]))
        if t['mac']!=r['mac']: raise ValueError('Conflicting ONU MAC')
        t['inputs'].append(r['input'])
    if not 1<=len(result)<=MAX_BATCH: raise ValueError('Select 1–10 unique ONUs per batch')
    return list(result.values())

def config_hash(raw):
    return hashlib.sha256(cli.backup_text(raw).encode()).hexdigest()

def live_state(run,olt,items,raw):
    if cli.vlan3000_state(run,raw)!='present': raise ValueError('Global VLAN 3000 not verified')
    _,ports=cli.trunk_inventory(raw)
    if not any(n.startswith(('gigaethernet','tgigaethernet')) and not r['reason'] and 3000 in (r['vlans'] or []) for n,r in ports.items()):
        raise ValueError('No eligible uplink explicitly allows VLAN 3000')
    active=cli.parse_active(run('show epon active-onu'))
    client_macs={m for t in items for m in t['inputs'] if m!=t['mac']}
    fdb={}
    if client_macs:
        try: fdb=cli.parse_fdb(run('show mac address-table'))
        except cli.CommandRejected: fdb=cli.parse_fdb(run('show mac address-table brief'))
    result=[]
    for t in items:
        name=t['name'];pon=name.split(':')[0].lower()
        if not ONU_NAME.fullmatch(name) or not normalize_mac(t['mac']): raise ValueError('Invalid ONU identity')
        if not active.get(name) or active[name]['mac']!=t['mac']: raise ValueError('ONU MAC mismatch or offline: '+name)
        if pon not in ports or ports[pon]['reason'] or 3000 not in (ports[pon]['vlans'] or []): raise ValueError('PON VLAN 3000 not verified: '+pon)
        for m in t['inputs']:
            if m==t['mac']: continue
            where={n for n,rows in fdb.items() if any(x['mac']==m and x['type'].lower()=='dynamic' for x in rows)}
            if where!={name}: raise ValueError('Live client MAC association not unique: '+name)
        show=f'show epon interface {name.lower()} onu port 1 ctc vlan'
        mode,vid,source=cli.read_uni_vlan(run,name,1,raw)
        if mode!='tag' or not vid or not 1<=vid<=4094: raise ValueError('Unsupported/missing existing UNI VLAN: '+name)
        result.append({**t,'before':vid,'before_source':source})
    return result

def preview(olt,items):
    if olt.get('allow_vlan3000') is not True: raise PermissionError('ONU VLAN write not enabled')
    with cli.session(olt) as run:
        cli.known_firmware(olt,run)
        raw=run('show running-config')
        return live_state(run,olt,items,raw)

def apply(olt,items,backup,report):
    """Single CLI session, full preflight before first write, stop on uncertainty."""
    names=tuple(t['name'] for t in items)
    op=('migration3000',names,1)
    cmd=cli.vlan_command(olt)
    if not cli.allowed_action(olt,op,cmd): raise PermissionError('Migration disabled')
    with cli.session(olt,operation=op) as run:
        cli.known_firmware(olt,run)
        raw=run('show running-config')
        checked=live_state(run,olt,items,raw)
        if checked!=items: raise ValueError('Live preflight changed; preview again')
        filename=backup(cli.backup_text(raw))
        report('backup',filename)
        for t in items:
            name=t['name']
            cli.verify_live_onu(run,name,t['mac'])
            show=f'show epon interface {name.lower()} onu port 1 ctc vlan'
            if cli.read_uni_vlan(run,name)[:2]!=('tag',t['before']): raise ValueError('VLAN changed: '+name)
            if t['before']==3000:
                report('verified-config' if t.get('before_source')=='running-config' else 'verified',name)
                continue
            if not re.search(r'(?i)(?:_config|\(config\))#\s*$',run('config')): raise ValueError('Config prompt not verified')
            if not re.search(r'(?i)(?:_|\(|-)(?:epon|e)'+re.escape(name[4:])+r'\)?#\s*$',run('interface '+name.lower())): raise ValueError('ONU prompt not verified')
            report('attempted',name)
            reply=run(cmd)
            if re.search(r'(?im)^\s*%?\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',reply): raise ValueError('VLAN command rejected')
            run('exit'); run('exit')
            after=cli.read_uni_vlan(run,name)
            if after[:2]!=('tag',3000): raise ValueError('VLAN read-back failed: '+name)
            report('verified-config' if after[2]=='running-config' else 'verified',name)
        fresh=run('show running-config')
        return config_hash(fresh)

def save_flash(olt,items,expected_hash,backup):
    if not cli.allowed_action(olt,('migration-save',(),0),'write all'): raise PermissionError('Migration disabled')
    with cli.session(olt,operation=('migration-save',(),0)) as run:
        cli.known_firmware(olt,run)
        raw=run('show running-config')
        if config_hash(raw)!=expected_hash: raise ValueError('Running config changed since migration; no flash write')
        for t in items:
            cli.verify_live_onu(run,t['name'],t['mac'])
            show=f"show epon interface {t['name'].lower()} onu port 1 ctc vlan"
            if cli.read_uni_vlan(run,t['name'],1,raw)[:2]!=('tag',3000): raise ValueError('UNI read-back failed; no flash write')
        filename=backup(cli.backup_text(raw))
        result=run('write all')
        if re.search(r'(?im)^\s*%?\s*(?:error|fail(?:ed|ure)?|not supported|not found|no such)',result):
            raise ValueError('OLT reported write error; verify manually, backup '+filename)
        if not re.search(r'(?im)^\s*(?:OK!?|(?:write|save|saving|configuration|config)[^\n]*(?:successfully|success|done|complete)[.!]?)\s*$',result):
            raise ValueError('write all sent; success not confirmed, verify manually; backup '+filename)
        return 'OLT acknowledged write all; startup-config not independently verified; backup '+filename
