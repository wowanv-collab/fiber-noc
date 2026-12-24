import unittest, tempfile, os, sys, types, json, re
from pathlib import Path
from unittest.mock import patch
import httpx
from test_trunks import CONFIG
import cli

class TrunkUI(unittest.IsolatedAsyncioTestCase):
    async def test_admin_flow(self):
        cwd=os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            prev=sys.modules.pop('app',None)
            try:
                Path('config.json').write_text(json.dumps({'web':{'user':'admin','password':'test','users':[{'user':'view','password':'test','role':'viewer'}]},'olts':[dict(name='OLT',host='192.0.2.1',user='read',password='test',allow_trunk3000=True)]}))
                with patch.dict(sys.modules,{'librouteros':types.SimpleNamespace(connect=lambda **kw: None)}):
                    import app
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url='http://test') as client:
                        a=('admin','test'); v=('view','test'); h={'Origin':'http://test'}
                        for path in ('/olts/trunks','/olts/trunks/inspect','/olts/trunks/preview','/olts/trunks/apply'):
                            r=await (client.get(path+'?olt=OLT',auth=v) if path.endswith('trunks') else client.post(path,auth=v,data={'olt':'OLT'},headers=h))
                            self.assertEqual(r.status_code,403)
                        p=await client.get('/olts/trunks?olt=OLT',auth=a)
                        self.assertEqual(p.status_code,200)
                        token=re.search(r'name="csrf" value="([a-f0-9]+)"',p.text)[1]
                        data={'olt':'OLT','csrf':token,'ports':['epon0/1','gigaethernet0/5']}
                        def inspect(olt,names=None):
                            return ('present',cli.trunk_inventory(CONFIG)[1]) if names is None else (*cli.trunk_plan(CONFIG,names,olt),'present')
                        with patch.object(app,'inspect_trunks',side_effect=inspect),patch.object(app,'add_trunk_vlan3000',return_value='Verified') as apply:
                            r=await client.post('/olts/trunks/inspect',auth=a,data=data,headers=h)
                            self.assertIn('name="ports" value="epon0/1"',r.text)
                            self.assertNotIn('name="ports" value="gigaethernet0/7"',r.text)
                            r=await client.post('/olts/trunks/preview',auth=a,data=data,headers=h)
                            self.assertIn(cli.TRUNK_ADD,r.text)
                            digest=re.search(r'name=digest type=hidden [^>]*value="([a-f0-9]{64})"',r.text)[1]
                            self.assertFalse(apply.called)
                            self.assertEqual((await client.post('/olts/trunks/apply',auth=a,headers=h,data={**data,'digest':digest})).status_code,400)
                            self.assertEqual((await client.post('/olts/trunks/apply',auth=a,headers=h,data={**data,'digest':digest,'confirm':'yes','csrf':'bad'})).status_code,403)
                            r=await client.post('/olts/trunks/apply',auth=a,data={**data,'digest':digest,'confirm':'yes'},headers=h)
                            self.assertIn('Verified',r.text)
                            self.assertEqual(apply.call_count,1)
                        missing=CONFIG.replace('2000,3000','2000')
                        def missing_inspect(olt,names=None):
                            return ('missing',cli.trunk_inventory(missing)[1]) if names is None else (*cli.trunk_plan(missing,names,olt,'missing'),'missing')
                        with patch.object(app,'inspect_trunks',side_effect=missing_inspect),patch.object(app,'add_trunk_vlan3000',return_value='Verified') as apply:
                            r=await client.post('/olts/trunks/inspect',auth=a,data=data,headers=h)
                            self.assertIn('Створити лише VLAN 3000',r.text)
                            self.assertIn('name="ports" value="epon0/1"',r.text)
                            r=await client.post('/olts/trunks/preview',auth=a,data=data,headers=h)
                            self.assertIn('vlan 3000\n'+cli.TRUNK_ADD,r.text)
                            r=await client.post('/olts/trunks/preview',auth=a,data={**data,'create_only':'yes'},headers=h)
                            self.assertIn('<pre>vlan 3000</pre>',r.text)
                            self.assertNotIn('name=ports type=hidden',r.text)
                            self.assertFalse(apply.called)
            finally:
                sys.modules.pop('app',None)
                if prev: sys.modules['app']=prev
                os.chdir(cwd)
