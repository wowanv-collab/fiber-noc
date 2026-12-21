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
    async def test_viewer_permissions(self):
        self.assertEqual((await self.client.get('/mikrotiks',auth=('view','test'))).status_code,403)
        self.assertEqual((await self.client.get('/subscribers',auth=('view','test'))).status_code,200)
        self.assertNotIn('href="/mikrotiks"',(await self.client.get('/',auth=('view','test'))).text)
