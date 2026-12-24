import unittest,tempfile,os,sys,types,json,re,time
from pathlib import Path
from unittest.mock import patch
import httpx
from test_migration import MAC,NAME

class MigrationUI(unittest.IsolatedAsyncioTestCase):
    async def test_flow_and_role(self):
        cwd=os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp);old=sys.modules.pop('app',None)
            try:
                Path('config.json').write_text(json.dumps({'web':{'user':'admin','password':'test','users':[{'user':'view','password':'test','role':'viewer'}]},'olts':[dict(name='OLT',host='192.0.2.1',user='read',password='test',allow_vlan3000=True)]}))
                with patch.dict(sys.modules,{'librouteros':types.SimpleNamespace(connect=lambda **kw: None)}):
                    import app
                    with app.closing(app.db()) as c,c:
                        c.execute('INSERT INTO onu(olt,name,mac,online,ips,seen) VALUES(?,?,?,?,?,?)',('OLT',NAME,MAC,1,'192.0.2.10',int(time.time())))
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url='http://test') as client:
                        a=('admin','test');v=('view','test');h={'Origin':'http://test'}
                        self.assertEqual((await client.get('/migration',auth=v)).status_code,403)
                        for path in ('discover','preview','apply','save'):
                            self.assertEqual((await client.post('/migration/'+path,auth=v,headers=h,data={'x':'x'})).status_code,403)
                        p=await client.get('/migration',auth=a)
                        self.assertIn('Public IP Migration',p.text)
                        token=re.search(r'name="csrf" value="([a-f0-9]+)"',p.text)[1]
                        data={'macs':MAC,'csrf':token}
                        r=await client.post('/migration/discover',auth=a,headers=h,data=data)
                        self.assertIn('name="macs" value="'+MAC+'"',r.text)
                        with patch.object(app.migration,'preview',side_effect=lambda olt,items:[dict(t,before=71) for t in items]),patch.object(app.MIGRATION_POOL,'submit') as submit:
                            r=await client.post('/migration/preview',auth=a,headers=h,data=data)
                            id=re.search(r'name=id type=hidden [^>]*value="([a-f0-9]{32})"',r.text)[1]
                            self.assertFalse(submit.called)
                            post={'id':id,'csrf':token}
                            self.assertEqual((await client.post('/migration/apply',auth=a,headers=h,data=post)).status_code,400)
                            r=await client.post('/migration/apply',auth=a,headers=h,data=dict(post,confirm='yes'))
                            self.assertEqual(r.status_code,303)
                            await client.post('/migration/apply',auth=a,headers=h,data=dict(post,confirm='yes'))
                            self.assertEqual(submit.call_count,1)
                            state,_,plan=app.migration_job(id,'admin')
                            self.assertEqual(state,'running')
                            plan['OLT']['hash']='fake';plan['OLT']['flash']='ready'
                            app.migration_update(id,plan,'verified')
                            with patch.object(app.migration,'save_flash',return_value='acknowledged') as save:
                                save_post={'id':id,'csrf':token,'olt':'OLT'}
                                self.assertEqual((await client.post('/migration/save',auth=a,headers=h,data=save_post)).status_code,400)
                                self.assertFalse(save.called)
                                self.assertEqual((await client.post('/migration/save',auth=a,headers=h,data=dict(save_post,confirm='yes'))).status_code,303)
                                await client.post('/migration/save',auth=a,headers=h,data=dict(save_post,confirm='yes'))
                                self.assertEqual(save.call_count,1)
            finally:
                sys.modules.pop('app',None)
                if old: sys.modules['app']=old
                os.chdir(cwd)
