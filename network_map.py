"""Locality map: read-only billing associations and bounded Web Mercator viewport."""
import math
import json
import time
import hashlib
from collections import defaultdict
from snmp import normalize_mac
import billing

SCHEMA = """
CREATE TABLE IF NOT EXISTS onu_billing_link(olt TEXT,name TEXT,mac TEXT,uid TEXT,city TEXT,seen INT,scope TEXT,PRIMARY KEY(olt,name));
CREATE TABLE IF NOT EXISTS map_location(city TEXT PRIMARY KEY,lat REAL NOT NULL,lon REAL NOT NULL);
"""
LIFETIME=30*86400

def city_key(value):
    return ' '.join(str(value or '').split()).casefold()[:120]

def scope(cfg):
    b=billing.config(cfg)
    return hashlib.sha256(json.dumps([b.get('mode'),b.get('host'),b.get('port',3306),b.get('database')]).encode()).hexdigest()

def associations(rows, links, index, cfg, settings, now=None):
    """One record per ONU; never use historical identity on a currently online ONU."""
    now=int(time.time() if now is None else now)
    cutoff=now-max(600,settings['fdb']*3,settings['dhcp']*3,settings['arp']*3)
    status_cutoff=now-max(180,settings['status']*3)
    source=scope(cfg)
    result={}; updates=[]
    if not isinstance(index,billing.ABillsIndex): index=billing.ABillsIndex([],available=False)
    for r in rows:
        key=(r['olt'],r['name'])
        state='unknown' if not r['seen'] or r['seen']<status_cutoff or r['online'] is None else ('online' if r['online'] else 'offline')
        mac=normalize_mac(r['mac'])
        city=''; label=''; uid=''; historical=False
        if state=='online':
            customer,_=billing.match(json.loads(r['clients'] or '[]'),index,cutoff)
            if index.available and customer and city_key(customer.get('city')) and mac and mac!='000000000000':
                label=' '.join(customer['city'].split())[:120]; city=city_key(label); uid=customer['id']
                updates.append((*key,mac,uid,label,now,source))
        else:
            old=links.get(key)
            if (old and mac and old['mac']==mac and old['scope']==source and now-LIFETIME<=old['seen']<=now
                    and (not index.available or city_key(old['city']) in index.cities.get(old['uid'],set()))):
                label=old['city']; city=city_key(label); uid=old['uid']; historical=True
        result[key]=dict(city=city,label=label,uid=uid,state=state,historical=historical)
    return result,updates

def aggregate(associations):
    result={}
    for a in associations.values():
        key=a['city']
        g=result.setdefault(key,dict(label=a['label'] or 'Без прив’язки',online=0,offline=0,unknown=0,total=0,historical=0))
        g[a['state']]+=1; g['total']+=1; g['historical']+=a['historical']
    return result

def coordinates(lat,lon):
    lat,lon=float(lat),float(lon)
    if not (-85<=lat<=85 and -180<=lon<=180): raise ValueError('Invalid coordinates')
    return lat,lon

def project(lat,lon,z):
    n=256*2**z
    s=math.radians(max(-85.0511,min(85.0511,lat)))
    return ((lon+180)/360*n,(1-math.asinh(math.tan(s))/math.pi)/2*n)

def unproject(x,y,z):
    n=256*2**z
    return (math.degrees(math.atan(math.sinh(math.pi*(1-2*y/n)))),(x/n*360-180+180)%360-180)

W,H=768,512

def viewport(points,lat=None,lon=None,z=None):
    if lat is None or lon is None:
        lat=(min(p[0] for p in points)+max(p[0] for p in points))/2 if points else 49
        lon=(min(p[1] for p in points)+max(p[1] for p in points))/2 if points else 31
    lat,lon=coordinates(lat,lon)
    if z is None:
        z=11 if len(points)==1 else 6
        if len(points)>1:
            for candidate in range(15,2,-1):
                cx,cy=project(lat,lon,candidate)
                if all(abs(project(*pt,candidate)[0]-cx)<W/2-65 and abs(project(*pt,candidate)[1]-cy)<H/2-55 for pt in points):
                    z=candidate;break
    z=max(3,min(18,int(z)))
    cx,cy=project(lat,lon,z); left,top=cx-W/2,cy-H/2
    tiles=[]
    n=2**z
    for x in range(math.floor(left/256),math.ceil((left+W)/256)):
        for y in range(math.floor(top/256),math.ceil((top+H)/256)):
            if 0<=y<n: tiles.append((z,x%n,y,(x*256-left)/W*100,(y*256-top)/H*100))
    return lat,lon,z,left,top,tiles
