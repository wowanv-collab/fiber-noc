"""Read-only, optional billing export. No database credentials or billing writes."""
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

def load(path='subscribers.csv'):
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
