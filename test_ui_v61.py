import unittest, tempfile, sys, os, types, json, time, re
from pathlib import Path
from unittest.mock import patch
import httpx

class UI61(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.cwd=os.getcwd(); os.chdir(self.tmp.name)
        cfg={'web':{'user':'admin','password':'test','users':[{'user':'view','password':'test','role':'viewer'},{'user':'tech','password':'test','role':'technician'}]},'olts':[dict(name='OLT-01',host='192.0.2.10')],'mikrotiks':[dict(name='CORE1',host='192.0.2.1',user='read',password='test')]}
        Path('config.json').write_text(json.dumps(cfg))
        self.prev=sys.modules.pop('app',None)
        self.patch=patch.dict(sys.modules,{'librouteros':types.SimpleNamespace(connect=lambda **kw: (_ for _ in ()).throw(AssertionError('Do not access network')))})
        self.patch.start()
        import app
        self.app=app
        app.update_olt(cfg['olts'][0],[dict(onu='EPON0/1:1',mac='020000000003',online=True,rx=-21.4)],{'optics':({}, {'EPON0/1:1':-24.6})},signal=True)
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url='http://test')
    async def asyncTearDown(self):
        await self.client.aclose();self.patch.stop()
        sys.modules.pop('app',None)
        if self.prev: sys.modules['app']=self.prev
        os.chdir(self.cwd);self.tmp.cleanup()
    async def test_pages_and_two_series(self):
        for path in ('/','/subscribers','/billing','/olts','/mikrotiks','/polling','/diagnostics','/onu?olt=OLT-01&name=EPON0/1:1'):
            r=await self.client.get(path,auth=('admin','test'))
            self.assertEqual(r.status_code,200,path)
            self.assertIn('class="sidebar"',r.text)
        detail=(await self.client.get('/onu?olt=OLT-01&name=EPON0/1:1',auth=('admin','test'))).text
        self.assertIn('OLT RX',detail)
        self.assertIn('fill="#38bdf8"',detail)
        with self.app.closing(self.app.db()) as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM olt_rx_history').fetchone()[0],1)
            self.assertEqual(c.execute('SELECT COUNT(*) FROM history').fetchone()[0],1)
    async def test_map_roles_location_and_city_filter(self):
        from billing import ABillsIndex
        now=int(time.time())
        b=ABillsIndex([dict(id=42,city='Тернопіль',name='Test User',mac='aabbccddee01',ip='192.168.1.3')])
        client=dict(valid=True,match='MAC+VLAN',mac='aabbccddee01',ip='192.168.1.3',source_seen=now,fdb_seen=now)
        with self.app.closing(self.app.db()) as c,c:
            c.execute('UPDATE onu SET clients=?',(json.dumps([client]),))
        auth=('admin','test')
        with patch.object(self.app.billing,'load',return_value=(b,'ABillS test')):
            self.app.refresh_map_links()
            r=await self.client.get('/network-map',auth=auth)
            self.assertEqual(r.status_code,200)
            self.assertIn('Тернопіль',r.text)
            self.assertNotIn('tile.openstreetmap.org',r.text)
            token=re.search(r'name="csrf" value="([a-f0-9]+)"',r.text)[1]
            data=dict(city='тернопіль',lat='49.55',lon='25.59',csrf=token)
            self.assertEqual((await self.client.post('/network-map/location',auth=('view','test'),data=data,headers={'Origin':'http://test'})).status_code,403)
            self.assertEqual((await self.client.post('/network-map/location',auth=auth,data=dict(data,csrf='bad'),headers={'Origin':'http://test'})).status_code,403)
            self.assertEqual((await self.client.post('/network-map/location',auth=auth,data=data,headers={'Origin':'http://test'})).status_code,303)
            r=await self.client.get('/network-map?tiles=1',auth=('view','test'))
            self.assertEqual(r.status_code,200)
            self.assertIn('https://tile.openstreetmap.org/',r.text)
            self.assertIn('https://tile.openstreetmap.org',r.headers['content-security-policy'])
            self.assertNotIn('action="/network-map/location"',r.text)
            r=await self.client.get('/subscribers',params={'city':'тернопіль'},auth=auth)
            self.assertIn('Test User',r.text)
            with self.app.closing(self.app.db()) as c,c:
                c.execute('UPDATE onu SET online=0')
            r=await self.client.get('/subscribers',params={'city':'тернопіль','show':'offline'},auth=auth)
            self.assertIn('EPON0/1:1',r.text)

    async def test_street_map_save_confirm_and_search_role(self):
        from billing import ABillsIndex
        now=int(time.time())
        b=ABillsIndex([dict(id=42,city='Буринь',name='Test User',address_street='вул. Шевченка',mac='aabbccddee01',ip='192.168.1.3')])
        client=dict(valid=True,match='MAC+VLAN',mac='aabbccddee01',ip='192.168.1.3',source_seen=now,fdb_seen=now)
        with self.app.closing(self.app.db()) as c,c:
            c.execute('UPDATE onu SET clients=?',(json.dumps([client]),))
            c.execute('INSERT INTO map_location VALUES(?,?,?)',('буринь',51.19,33.82))
        auth=('admin','test')
        params={'city':'буринь'}
        headers={'Origin':'http://test'}
        with patch.object(self.app.billing,'load',return_value=(b,'ABillS test')):
            r=await self.client.get('/network-map/streets',params=params,auth=auth)
            self.assertEqual(r.status_code,200)
            self.assertIn('Шевченка',r.text)
            token=re.search(r'name="csrf" value="([a-f0-9]+)"',r.text)[1]
            for path in ('search','save','confirm'):
                self.assertEqual((await self.client.post('/network-map/streets/'+path,auth=('view','test'),data={'csrf':token},headers=headers)).status_code,403)
            with patch.object(self.app.network_map,'fetch_roads',return_value=[dict(type='way',tags={'name':'вулиця Шевченка'},geometry=[dict(lat=51.191,lon=33.821)])]):
                self.app.street_job('буринь')
            r=await self.client.get('/network-map/streets',params=params,auth=auth)
            self.assertIn('Кандидат',r.text)
            self.assertEqual((await self.client.post('/network-map/streets/confirm',auth=auth,data=dict(city='буринь',csrf=token,confirm='yes'),headers=headers)).status_code,303)
            r=await self.client.get('/network-map/streets',params=dict(params,tiles=1),auth=('view','test'))
            self.assertIn('Підтверджено',r.text)
            self.assertNotIn('action="/network-map/streets/save"',r.text)
            self.assertIn('tile.openstreetmap.org',r.headers['content-security-policy'])
            r=await self.client.get('/subscribers',params=dict(params,street='шевченка'),auth=auth)
            self.assertIn('Test User',r.text)
            r=await self.client.get('/subscribers',params=dict(params,street='інша'),auth=auth)
            self.assertNotIn('Test User',r.text)

    async def test_satellite_mode_and_scoped_csp(self):
        from billing import ABillsIndex
        b=ABillsIndex([dict(id=42,city='Буринь',address_street='вул. Шевченка',mac='aabbccddee01',ip='192.168.1.3')])
        now=int(time.time())
        client=dict(valid=True,match='MAC+VLAN',mac='aabbccddee01',ip='192.168.1.3',source_seen=now,fdb_seen=now)
        with self.app.closing(self.app.db()) as c,c:
            c.execute('UPDATE onu SET clients=?',(json.dumps([client]),))
            c.execute('INSERT INTO map_location VALUES(?,?,?)',('буринь',51.19,33.82))
            c.execute('INSERT INTO map_street VALUES(?,?,?,?,?,?)',('буринь','шевченка',51.19,33.82,'confirmed',now))
        with patch.object(self.app.billing,'load',return_value=(b,'ABillS test')):
            for path in ('/network-map','/network-map/streets'):
                r=await self.client.get(path,params={'city':'буринь','tiles':2},auth=('view','test'))
                self.assertEqual(r.status_code,200)
                self.assertIn('https://tiles.maps.eox.at/wmts/',r.text)
                self.assertIn('CC BY 4.0',r.text)
                self.assertIn('basemap=satellite',r.text)
                self.assertIn('https://tiles.maps.eox.at',r.headers['content-security-policy'])
                self.assertNotIn('tile.openstreetmap.org',r.headers['content-security-policy'])
                r=await self.client.get(path,params={'city':'буринь','tiles':0},auth=('view','test'))
                self.assertNotIn('tiles.maps.eox.at/wmts/',r.text)
                self.assertNotIn('tiles.maps.eox.at',r.headers['content-security-policy'])
            r=await self.client.get('/subscribers?tiles=2',auth=('view','test'))
            self.assertNotIn('tiles.maps.eox.at',r.headers['content-security-policy'])

    async def test_firmware_inventory_prefill(self):
        r=await self.client.get('/olts?add_host=192.168.20.240',auth=('admin','test'))
        self.assertEqual(r.status_code,200)
        self.assertIn('P3600-16E 10.1.0G / 104155',r.text)
        self.assertIn('value="192.168.20.240"',r.text)
        self.assertIn('value="OLT-20.240"',r.text)
        self.assertIn('value="23"',r.text)
        self.assertEqual(len(self.app.CFG['olts']),1)
        bad=await self.client.get('/olts?add_host=8.8.8.8',auth=('admin','test'))
        self.assertNotIn('value="8.8.8.8"',bad.text)
    async def test_delete_nas_permissions_confirmation_and_cache(self):
        auth=('admin','test'); headers={'Origin':'http://test'}
        page=await self.client.get('/mikrotiks',auth=auth)
        self.assertIn('action="/mikrotiks/delete"',page.text)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        data={'name':'CORE1','confirm':'yes','csrf':token}
        self.app.CFG['olts'][0]['nas_names']=['CORE1']
        self.app.NAS_CACHE['CORE1','arp']=[{'mac':'020000000003'}]
        self.app.NAS_DUE['CORE1','arp']=123
        self.app.ERRORS['CORE1 arp']='TrapError: failure'
        old=self.app.routers()[0]
        for user in ('view','tech'):
            response=await self.client.post('/mikrotiks/delete',auth=(user,'test'),data=data,headers=headers)
            self.assertEqual(response.status_code,403)
        for bad,origin in [(dict(data,csrf='bad'),'http://test'),(data,'http://evil')]:
            response=await self.client.post('/mikrotiks/delete',auth=auth,data=bad,headers={'Origin':origin})
            self.assertEqual(response.status_code,403)
        response=await self.client.post('/mikrotiks/delete',auth=auth,data=dict(data,confirm=''),headers=headers)
        self.assertEqual(response.status_code,303)
        self.assertEqual(len(self.app.routers()),1)
        response=await self.client.post('/mikrotiks/delete',auth=auth,data=data,headers=headers)
        self.assertEqual(response.status_code,303)
        self.assertEqual(self.app.routers(),[])
        self.assertEqual(json.loads(Path('config.json').read_text())['mikrotiks'],[])
        self.assertEqual(self.app.CFG['olts'][0]['nas_names'],['CORE1'])
        self.assertNotIn(('CORE1','arp'),self.app.NAS_CACHE)
        self.assertNotIn(('CORE1','arp'),self.app.NAS_DUE)
        self.assertNotIn('CORE1 arp',self.app.ERRORS)
        self.assertTrue(self.app.nas_job(old)) # queued job does not contact a removed NAS
        with self.app.closing(self.app.db()) as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM onu').fetchone()[0],1)
    async def test_delete_legacy_nas(self):
        m=self.app.CFG.pop('mikrotiks')[0]
        self.app.CFG['mikrotik']=m
        auth=('admin','test')
        page=await self.client.get('/mikrotiks',auth=auth)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        result=await self.client.post('/mikrotiks/delete',auth=auth,data={'name':'CORE1','confirm':'yes','csrf':token},headers={'Origin':'http://test'})
        self.assertEqual(result.status_code,303)
        self.assertNotIn('mikrotik',self.app.CFG)
        self.assertEqual(self.app.routers(),[])
    async def test_browser_session_roles_and_logout(self):
        h={'Accept':'text/html','Origin':'http://test'}
        self.assertEqual((await self.client.get('/',headers=h)).status_code,303)
        bad=await self.client.post('/login',headers=dict(h,Origin='http://evil'),data={'user':'admin','password':'test'})
        self.assertEqual(bad.status_code,403)
        r=await self.client.post('/login',headers=h,data={'user':'admin','password':'test'})
        self.assertEqual(r.status_code,303)
        self.assertIn('HttpOnly',r.headers['set-cookie'])
        page=await self.client.get('/users',headers=h)
        self.assertEqual(page.status_code,200)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        r=await self.client.post('/users/save',headers=h,data={'csrf':token,'user':'newviewer','role':'viewer','password':'longpassphrase123'})
        self.assertEqual(r.status_code,303)
        self.assertIn('password_hash',self.app.security.accounts(self.app.CFG)['newviewer'])
        self.assertNotIn('password',self.app.security.accounts(self.app.CFG)['newviewer'])
        self.assertEqual((await self.client.post('/logout',headers=h,data={'csrf':token})).status_code,303)
        self.assertEqual((await self.client.get('/users',headers=h)).status_code,303)
        self.assertEqual((await self.client.post('/login',headers=h,data={'user':'newviewer','password':'longpassphrase123'})).status_code,303)
        self.assertEqual((await self.client.get('/users',headers=h)).status_code,403)
        self.assertEqual((await self.client.get('/olts/backup',headers=h)).status_code,403)
        self.assertEqual((await self.client.post('/onu/reboot',headers=h,data={'csrf':'x'})).status_code,403)
    async def test_backup_admin_only_and_private(self):
        from unittest.mock import patch
        self.app.CFG['olts'][0]['user']='testuser'
        auth=('admin','test')
        page=await self.client.get('/olts',auth=auth)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        with patch.object(self.app,'running_backup',return_value='hostname test\n!\n'):
            r=await self.client.post('/olts/backup',auth=auth,headers={'Origin':'http://test'},data={'name':'OLT-01','csrf':token})
        self.assertEqual(r.status_code,303)
        paths=list(Path('olt-backups').glob('*.cfg'));self.assertEqual(len(paths),1)
        self.assertEqual(paths[0].stat().st_mode & 0o777,0o600)
        self.assertEqual((await self.client.get('/olts/backup?file='+paths[0].name,auth=auth)).status_code,200)
        self.assertEqual((await self.client.get('/olts/backup?file='+paths[0].name,auth=('view','test'))).status_code,403)
        self.assertEqual((await self.client.get('/olts/backup?file=../config.json',auth=auth)).status_code,404)
    async def test_viewer_permissions(self):
        self.assertEqual((await self.client.get('/mikrotiks',auth=('view','test'))).status_code,403)
        self.assertEqual((await self.client.get('/subscribers',auth=('view','test'))).status_code,200)
        self.assertNotIn('href="/mikrotiks"',(await self.client.get('/',auth=('view','test'))).text)
    async def test_traffic_multi_router_roles_history(self):
        self.app.CFG['mikrotiks'].append(dict(name='CORE2',host='192.0.2.2',user='read',password='test'))
        auth=('admin','test'); headers={'Origin':'http://test'}
        page=await self.client.get('/mikrotiks?nas=CORE1',auth=auth)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        self.assertIn('action="/mikrotiks/traffic"',page.text)
        data={'name':'CORE1','csrf':token,'manual':'sfp1','ports':'ether2'}
        for user in ('view','tech'):
            self.assertEqual((await self.client.post('/mikrotiks/traffic',auth=(user,'test'),data=data,headers=headers)).status_code,403)
        self.assertEqual((await self.client.post('/mikrotiks/traffic',auth=auth,data=data,headers=headers)).status_code,303)
        self.assertEqual((await self.client.post('/mikrotiks/traffic',auth=auth,data={'name':'CORE2','csrf':token,'manual':'sfp2'},headers=headers)).status_code,303)
        self.assertEqual(self.app.routers()[0]['traffic_ports'],['ether2','sfp1'])
        self.assertEqual(self.app.routers()[1]['traffic_ports'],['sfp2'])
        self.assertEqual(json.loads(Path('config.json').read_text())['mikrotiks'][1]['traffic_ports'],['sfp2'])
        now=int(time.time())
        self.app.store_traffic('CORE1','192.0.2.1',[('sfp1',now-120,1e9,2e8),('sfp1',now-60,2e9,3e8)])
        self.app.store_traffic('CORE1','192.0.2.1',[('sfp1',now-60,6e9,6e9)])
        self.app.store_traffic('CORE2','192.0.2.2',[('sfp2',now-60,3e9,1e9)])
        with self.app.closing(self.app.db()) as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM traffic_samples').fetchone()[0],3)
            self.assertEqual(c.execute('SELECT SUM(n) FROM traffic_rollup WHERE period=300').fetchone()[0],3)
        for span in ('1h','24h','7d','30d','90d','365d'):
            r=await self.client.get('/traffic?nas=CORE1&iface=sfp1&span='+span,auth=('view','test'))
            self.assertEqual(r.status_code,200)
            self.assertIn('CORE1 / sfp1',r.text)
            self.assertIn('CORE2',r.text);self.assertIn('sfp2',r.text)
            self.assertIn('RX peak 2.00 Gbps',r.text)
        m=self.app.routers()[0]
        row=dict(id='*1',name='sfp1',running=True,dynamic=False,type='ether',rx=100,tx=200)
        other=dict(row,name='sfp9')
        with patch.object(self.app,'read_interfaces',side_effect=[{'sfp1':row,'sfp9':other},{'sfp1':dict(row,rx=7500000100),'sfp9':other}]) as read:
            with patch.object(self.app.time,'monotonic',side_effect=[100,160]),patch.object(self.app.time,'time',side_effect=[now-30,now]):
                self.app.collect_traffic(None,m,{'traffic':60})
                self.app.collect_traffic(None,m,{'traffic':60})
            self.assertEqual(read.call_count,2)
        self.assertEqual(self.app.TRAFFIC_LATEST['CORE1','192.0.2.1','sfp1']['rx'],1e9)
        self.assertNotIn(('CORE1','192.0.2.1','sfp9'),self.app.TRAFFIC_LATEST)
    async def test_reboot_job_single_submission_and_role(self):
        target=self.app.CFG['olts'][0]; target.update(user='read',allow_reboot=True)
        auth=('admin','test'); headers={'Origin':'http://test'}
        page=await self.client.get('/onu?olt=OLT-01&name=EPON0/1:1',auth=auth)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        data={'olt':'OLT-01','name':'EPON0/1:1','mac':'020000000003','confirm':'yes','csrf':token}
        self.assertEqual((await self.client.post('/onu/reboot',auth=('view','test'),data=data,headers=headers)).status_code,403)
        with patch.object(self.app.REBOOT_POOL,'submit') as submit:
            result=await self.client.post('/onu/reboot',auth=auth,data=data,headers=headers)
            self.assertEqual(result.status_code,303)
            url=result.headers['location']
            dupe=await self.client.post('/onu/reboot',auth=auth,data=data,headers=headers)
            self.assertEqual(dupe.headers['location'],url)
            submit.assert_called_once()
        self.assertEqual((await self.client.get(url,auth=('view','test'))).status_code,403)
        self.assertIn('content="5"',(await self.client.get(url,auth=auth)).text)
        self.assertIn('стан останнього reboot',(await self.client.get('/onu?olt=OLT-01&name=EPON0/1:1',auth=auth)).text)
        job=url.split('=')[-1]
        previous=dict(mac=data['mac'],uptime='1.00:00:00',registration='1970.01.01.00:00:00')
        fresh=dict(previous,uptime='0.00:00:15',registration='1970.01.02.00:00:00')
        def send(olt,name,mac,progress):
            progress('sending')
            return dict(sent=True,ack=False,previous=previous,sent_at=time.monotonic()-30)
        with patch.object(self.app,'reboot_onu',side_effect=send) as run,patch.object(self.app,'read_reboot_state',return_value=fresh) as read,patch.object(self.app.time,'sleep'):
            self.app.reboot_worker(job,target,data,'admin')
            run.assert_called_once(); read.assert_called_once()
        result=await self.client.get(url,auth=auth)
        self.assertIn('Перереєстрацію ONU підтверджено',result.text)
        self.assertIn('0.00:00:15',result.text)
        self.assertNotIn('content="5"',result.text)
    async def test_multi_chart_page(self):
        self.app.CFG['mikrotiks'][0]['traffic_ports']=['sfp1','sfp2']
        self.app.CFG['mikrotiks'].append(dict(name='CORE2',host='192.0.2.2',traffic_ports=['sfp1']))
        keys=[json.dumps(['CORE1','sfp1'],separators=(',',':')),json.dumps(['CORE2','sfp1'],separators=(',',':'))]
        now=int(time.time())
        self.app.store_traffic('CORE1','192.0.2.1',[('sfp1',now-60,1e9,2e8)])
        self.app.store_traffic('CORE2','192.0.2.2',[('sfp1',now-60,2e9,3e8)])
        result=await self.client.get('/traffic',params=[('charts',k) for k in keys]+[('span','1h')],auth=('view','test'))
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.text.count('aria-label="RX TX traffic"'),2)
        self.assertIn('RX peak 1.00 Gbps',result.text);self.assertIn('RX peak 2.00 Gbps',result.text)
        self.assertIn('charts=',result.text)
    async def test_abills_config_admin_only(self):
        auth=('admin','test');headers={'Origin':'http://test'}
        page=await self.client.get('/billing',auth=auth)
        token=re.search(r'name="csrf" value="([a-f0-9]+)"',page.text)[1]
        data=dict(csrf=token,mode='abills',host='192.168.100.6',port='3306',database='abills',user='fiber_noc',password='db_secret_123',interval='300',nas_map='3=CORE1')
        denied=await self.client.post('/billing/config',auth=('view','test'),data=data,headers=headers)
        self.assertEqual(denied.status_code,403)
        good=await self.client.post('/billing/config',auth=auth,data=data,headers=headers)
        self.assertEqual(good.status_code,303)
        self.assertEqual(self.app.CFG['billing']['nas_map'],{'3':'CORE1'})
        self.assertEqual(json.loads(Path('config.json').read_text())['billing']['host'],'192.168.100.6')
        admin_page=await self.client.get('/billing',auth=auth)
        self.assertNotIn('db_secret_123',admin_page.text)
        view=await self.client.get('/billing',auth=('view','test'))
        self.assertNotIn('action="/billing/config"',view.text)
        self.assertEqual((await self.client.post('/billing/sync',auth=('view','test'),data={'csrf':token},headers=headers)).status_code,403)
