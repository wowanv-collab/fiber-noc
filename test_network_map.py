import unittest, json, time
from unittest.mock import patch
import network_map as m
import billing

class MapTests(unittest.TestCase):
    def setUp(self):
        self.now=1700000000
        self.cfg={'billing':{'mode':'abills','host':'192.168.100.6','database':'abills'}}
        self.settings=dict(fdb=300,dhcp=60,arp=60,status=60)
        self.index=billing.ABillsIndex([dict(id=12,mac='AA:BB:CC:DD:EE:01',ip='192.168.1.2',city='Тернопіль')])
        self.row=dict(olt='OLT',name='EPON0/1:1',mac='020000000001',online=1,seen=self.now,clients=json.dumps([dict(valid=True,ip='192.168.1.2',mac='aabbccddee01',match='MAC+VLAN',source_seen=self.now,fdb_seen=self.now)]))
        self.key=('OLT','EPON0/1:1')
    def run_map(self,row=None,links=None,index=None):
        return m.associations([row or self.row],links or {},index if index is not None else self.index,self.cfg,self.settings,self.now)
    def test_online_and_offline_identity(self):
        a,u=self.run_map()
        self.assertEqual(a[self.key]['city'],'тернопіль')
        self.assertEqual(len(u),1)
        history=dict(zip(('olt','name','mac','uid','city','seen','scope'),u[0]))
        links={self.key:history}
        a,_=self.run_map(dict(self.row,online=0),links)
        self.assertTrue(a[self.key]['historical'])
        self.assertEqual(m.aggregate(a)['тернопіль']['offline'],1)
        a,_=self.run_map(dict(self.row,seen=self.now-1000),links)
        self.assertEqual(a[self.key]['state'],'unknown')
        for row in (dict(self.row,online=0,mac='020000000002'),dict(self.row,clients='[]')):
            self.assertEqual(self.run_map(row,links)[0][self.key]['city'],'')
        self.assertEqual(self.run_map(dict(self.row,online=0),links,billing.ABillsIndex([]))[0][self.key]['city'],'')
        self.assertEqual(self.run_map(dict(self.row,online=0),links,billing.ABillsIndex([],available=False))[0][self.key]['city'],'тернопіль')
        expired=dict(history,seen=self.now-m.LIFETIME-1)
        self.assertEqual(self.run_map(dict(self.row,online=0),{self.key:expired})[0][self.key]['city'],'')
    def test_coordinates_and_tiles(self):
        for p in ((float('nan'),0),(0,float('inf')),(90,0),(0,181)):
            with self.assertRaises(ValueError): m.coordinates(*p)
        for lat,lon,z in ((49.55,25.59,12),(85,180,18),(-85,-180,3)):
            _,_,_,_,_,tiles=m.viewport([],lat,lon,z)
            self.assertLessEqual(len(tiles),16)
            self.assertTrue(all(0<=x<2**z and 0<=y<2**z for z,x,y,_,_ in tiles))
            self.assertAlmostEqual(m.unproject(*m.project(lat,lon,z),z)[0],lat,places=4)

    def test_street_grouping_and_local_road_matching(self):
        self.index=billing.ABillsIndex([dict(id=12,mac='AA:BB:CC:DD:EE:01',ip='192.168.1.2',city='Буринь',address_street='вул. Шевченка')])
        a,u=self.run_map()
        self.assertEqual(a[self.key]['street'],'шевченка')
        self.assertEqual(m.street_groups(a,'буринь')['шевченка']['online'],1)
        history=dict(zip(('olt','name','mac','uid','city','seen','scope'),u[0]))
        a,_=self.run_map(dict(self.row,online=0),{self.key:history})
        self.assertEqual(m.street_groups(a,'буринь')['шевченка']['offline'],1)
        cities={'буринь':(51.19,33.82),'інше':(51.22,33.82)}
        roads=m.road_index([dict(type='way',tags={'name':'вулиця Шевченка'},geometry=[dict(lat=51.191,lon=33.821),dict(lat=51.192,lon=33.82)]),dict(type='way',tags={'name':'Шевченка'},geometry=[dict(lat=51.22,lon=33.82)])])
        pt,status=m.suggest_street('буринь','шевченка',cities,roads)
        self.assertEqual(status,'candidate')
        self.assertEqual(pt,(51.192,33.82))
        self.assertEqual(m.suggest_street('буринь','невідома',cities,roads)[1],'not_found')
        self.assertEqual(m.suggest_street('буринь','шевченка',cities,{'шевченка':[(51.19,33.82),(51.17,33.82)]})[1],'ambiguous')
        with self.assertRaises(ValueError): m.region_bbox([(49,25),(51,33)])
        self.assertNotEqual(m.street_key('пров. Шевченка'),m.street_key('вул. Шевченка'))

    def test_road_fetch_only_bbox(self):
        import json
        from unittest.mock import MagicMock
        opener=MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value=json.dumps({'elements':[]}).encode()
        with patch('network_map.urllib.request.build_opener',return_value=opener):
            self.assertEqual(m.fetch_roads([(51.19,33.82)]),[])
        req=opener.open.call_args.args[0]
        self.assertEqual(req.full_url,m.OVERPASS_URL)
        self.assertIn(b'highway',req.data)
        self.assertNotIn(b'192.168',req.data)

    def test_basemaps_and_native_overzoom(self):
        import urllib.parse
        lat,lon,z,left,top,_=m.viewport([],51.19594,33.82742,18)
        self.assertEqual(m.basemap_tiles(0,z,left,top),[])
        self.assertEqual(m.basemap_tiles(10,z,left,top),[])
        osm=m.basemap_tiles(1,z,left,top)
        self.assertTrue(all(t[0].startswith('https://tile.openstreetmap.org/18/') for t in osm))
        sat=m.basemap_tiles(2,z,left,top)
        self.assertTrue(1<=len(sat)<=4)
        self.assertTrue(all('s2cloudless_3857/default/g/14/' in t[0] and t[3]>100 for t in sat))
        url=m.google_satellite(lat,lon,z)
        q=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(q['basemap'],['satellite'])
        self.assertEqual(q['map_action'],['map'])
        self.assertEqual(q['center'],['51.195940,33.827420'])
