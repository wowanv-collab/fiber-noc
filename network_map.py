"""Locality map: read-only billing associations and bounded Web Mercator viewport."""
import math
import json
import time
import hashlib
import re
import urllib.request
import urllib.parse
from collections import defaultdict
from snmp import normalize_mac
import billing

SCHEMA = """
CREATE TABLE IF NOT EXISTS onu_billing_link(olt TEXT,name TEXT,mac TEXT,uid TEXT,city TEXT,seen INT,scope TEXT,PRIMARY KEY(olt,name));
CREATE TABLE IF NOT EXISTS map_location(city TEXT PRIMARY KEY,lat REAL NOT NULL,lon REAL NOT NULL);
CREATE TABLE IF NOT EXISTS map_street(city TEXT,street TEXT,lat REAL,lon REAL,status TEXT NOT NULL,seen INT NOT NULL,PRIMARY KEY(city,street));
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
        city=''; label=''; uid=''; historical=False; street=''; street_label=''
        if state=='online':
            customer,_=billing.match(json.loads(r['clients'] or '[]'),index,cutoff)
            if index.available and customer and city_key(customer.get('city')) and mac and mac!='000000000000':
                label=' '.join(customer['city'].split())[:120]; city=city_key(label); uid=customer['id']
                street_label=customer.get('street',''); street=street_key(street_label)
                updates.append((*key,mac,uid,label,now,source))
        else:
            old=links.get(key)
            if (old and mac and old['mac']==mac and old['scope']==source and now-LIFETIME<=old['seen']<=now
                    and (not index.available or city_key(old['city']) in index.cities.get(old['uid'],set()))):
                label=old['city']; city=city_key(label); uid=old['uid']; historical=True
                names=index.street_names.get((uid,city),set())
                if index.available and len({street_key(n) for n in names})==1:
                    street_label=sorted(names)[0]; street=street_key(street_label)
        result[key]=dict(city=city,label=label,uid=uid,state=state,historical=historical,street=street,street_label=street_label)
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

def street_key(value):
    name=city_key(value).replace('’',"'").replace('ʼ',"'").replace('‘',"'")
    # Preserve the distinction between street, lane, square, avenue, etc.
    name=re.sub(r'^(?:вулиця|вул\.)\s*','',name)
    name=re.sub(r'\s+(?:вулиця|вул\.)$','',name)
    name=re.sub(r'^пров\.\s*','провулок ',name)
    return name.strip()

def street_groups(associations, city):
    groups={}
    for a in associations.values():
        if a['city']!=city: continue
        k=a.get('street','')
        g=groups.setdefault(k,dict(label=a.get('street_label') or 'Без вулиці',online=0,offline=0,unknown=0,total=0))
        g[a['state']]+=1;g['total']+=1
    return groups

def distance(a,b):
    # Local equirectangular distance in kilometres; suitable for this small region.
    return math.hypot((a[0]-b[0])*111.2,(a[1]-b[1])*111.2*math.cos(math.radians((a[0]+b[0])/2)))

def region_bbox(points):
    if not points: raise ValueError('Missing locality coordinates')
    points=[coordinates(*p) for p in points]
    south=min(p[0] for p in points)-.035; north=max(p[0] for p in points)+.035
    west=min(p[1] for p in points)-.06; east=max(p[1] for p in points)+.06
    if north-south>0.65 or east-west>1.0 or not (-85<south<north<85 and -180<west<east<180):
        raise ValueError('Region too large; select one locality')
    return south,west,north,east

OVERPASS_URL='https://overpass-api.de/api/interpreter'
MAX_OSM_BYTES=20*1024*1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def fetch_roads(points):
    # Only a public geographic bounding rectangle leaves the server. Never send
    # billing street strings, names, house numbers, subscriber counts or identifiers.
    bbox=','.join(f'{x:.6f}' for x in region_bbox(points))
    query=f'[out:json][timeout:45][maxsize:67108864];way["highway"]["name"]({bbox});out geom;'
    request=urllib.request.Request(OVERPASS_URL,data=urllib.parse.urlencode({'data':query}).encode(),
        headers={'User-Agent':'Fiber-NOC/6.9 (explicit regional road import)','Accept':'application/json'})
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=65) as response:
        raw=response.read(MAX_OSM_BYTES+1)
    if len(raw)>MAX_OSM_BYTES: raise ValueError('OSM response too large')
    payload=json.loads(raw)
    if payload.get('remark') or not isinstance(payload.get('elements'),list): raise ValueError('Incomplete OSM response')
    return payload['elements']

def road_index(elements):
    result=defaultdict(list)
    for way in elements:
        if way.get('type')!='way': continue
        tags=way.get('tags',{}); names={street_key(tags.get(k)) for k in ('name','name:uk','official_name','alt_name')}
        geom=[]
        for node in way.get('geometry',[]):
            try: geom.append(coordinates(node['lat'],node['lon']))
            except (KeyError,ValueError,TypeError): continue
        if not geom: continue
        # A point on the actual road, not an arbitrary mean between roads.
        for name in names-{''}: result[name].append(geom[len(geom)//2])
    return result

def suggest_street(city, street, cities, roads):
    if city not in cities:return None,'missing_city'
    origin=cities[city]; candidates=[]
    for pt in roads.get(street,[]):
        d=distance(pt,origin)
        if d>3.5: continue
        if any(k!=city and distance(origin,other)>.05 and distance(pt,other)+.15<d for k,other in cities.items()): continue
        candidates.append((d,pt))
    if not candidates:return None,'not_found'
    candidates.sort()
    pt=candidates[0][1]
    # Separated same-name roads are not automatically assigned to this town.
    if any(distance(pt,other)>1.5 for _,other in candidates[1:]):return None,'ambiguous'
    return pt,'candidate'

EOX_HOST='https://tiles.maps.eox.at'
EOX_NATIVE_ZOOM=14

def basemap_mode(value):
    return value if value in (0,1,2) else 0

def basemap_tiles(mode,z,left,top):
    """Only visible tiles. Overzoom the archival imagery without additional requests."""
    mode=basemap_mode(mode)
    if not mode:return []
    native=min(z,EOX_NATIVE_ZOOM) if mode==2 else z
    size=256*2**(z-native)
    n=2**native
    result=[]
    for x in range(math.floor(left/size),math.ceil((left+W)/size)):
        for y in range(math.floor(top/size),math.ceil((top+H)/size)):
            if not 0<=y<n:continue
            if mode==1:url=f'https://tile.openstreetmap.org/{native}/{x%n}/{y}.png'
            else:url=f'{EOX_HOST}/wmts/1.0.0/s2cloudless_3857/default/g/{native}/{y}/{x%n}.jpg'
            result.append((url,(x*size-left)/W*100,(y*size-top)/H*100,size/W*100,size/H*100))
    return result

def google_satellite(lat,lon,z):
    lat,lon=coordinates(lat,lon)
    return 'https://www.google.com/maps/@?'+urllib.parse.urlencode(dict(api=1,map_action='map',center=f'{lat:.6f},{lon:.6f}',zoom=max(3,min(20,int(z))),basemap='satellite'))
