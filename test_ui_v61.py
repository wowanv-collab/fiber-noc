import unittest, tempfile, sys, os, types, json, time
from pathlib import Path
from unittest.mock import patch
import httpx

class UI61(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.cwd=os.getcwd(); os.chdir(self.tmp.name)
        cfg={'web':{'user':'admin','password':'test','users':[{'user':'view','password':'test','role':'viewer'}]},'olts':[dict(name='OLT-01',host='192.0.2.10')],'mikrotiks':[dict(name='CORE1',host='192.0.2.1',user='read',password='test')]}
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
    async def test_viewer_permissions(self):
        self.assertEqual((await self.client.get('/mikrotiks',auth=('view','test'))).status_code,403)
        self.assertEqual((await self.client.get('/subscribers',auth=('view','test'))).status_code,200)
        self.assertNotIn('href="/mikrotiks"',(await self.client.get('/',auth=('view','test'))).text)
