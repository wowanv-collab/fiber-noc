import unittest, base64, re
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
import httpx
import security

class SecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        security.FAILURES.clear()
        self.cfg={'web':{'user':'admin','password':'admin-test','users':[{'user':'view','role':'viewer','password':'view-test'},{'user':'tech','role':'technician','password':'tech-test'}]}}
        app=FastAPI()
        @app.middleware('http')
        async def middleware(request,call_next): return await security.protect(request,call_next,self.cfg)
        @app.get('/')
        async def home(): return HTMLResponse(security.add_csrf('<form method=post action="/polling"></form>'))
        @app.get('/olts')
        async def settings(): return Response('settings')
        @app.get('/diagnostics')
        async def diag(): return Response('diag')
        @app.post('/polling')
        async def save(request:Request):
            from urllib.parse import parse_qs
            token=parse_qs((await request.body()).decode()).get('csrf',[''])[0]
            return Response(status_code=200 if token==security.csrf_token() else 403)
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test')
    async def asyncTearDown(self): await self.client.aclose()
    async def test_auth_headers(self):
        self.assertEqual((await self.client.get('/')).status_code,401)
        r=await self.client.get('/',auth=('admin','admin-test')); self.assertEqual(r.status_code,200); self.assertEqual(r.headers['x-frame-options'],'DENY'); self.assertEqual(r.headers['cache-control'],'no-store')
    async def test_roles(self):
        self.assertEqual((await self.client.get('/olts',auth=('view','view-test'))).status_code,403)
        self.assertEqual((await self.client.get('/diagnostics',auth=('tech','tech-test'))).status_code,200)
        self.assertEqual((await self.client.get('/diagnostics',auth=('view','view-test'))).status_code,403)
        self.assertEqual((await self.client.post('/polling',auth=('tech','tech-test'),data={'csrf':'x'})).status_code,403)
    async def test_csrf_origin(self):
        auth=('admin','admin-test'); token=re.search('name="csrf" value="([a-f0-9]+)"',(await self.client.get('/',auth=auth)).text)[1]
        self.assertEqual((await self.client.post('/polling',auth=auth,data={'csrf':token},headers={'Origin':'http://evil'})).status_code,403)
        self.assertEqual((await self.client.post('/polling',auth=auth,data={'csrf':token},headers={'Origin':'http://test'})).status_code,200)
    async def test_rate_limit(self):
        for i in range(8): self.assertEqual((await self.client.get('/',auth=('admin','wrong'))).status_code,401)
        self.assertEqual((await self.client.get('/',auth=('admin','admin-test'))).status_code,429)
    async def test_https_required(self):
        self.cfg['security']={'require_https':True}; self.assertEqual((await self.client.get('/',auth=('admin','admin-test'))).status_code,403)
    def test_hash_and_network(self):
        h=security.hash_password('test password'); self.assertTrue(security.verify('test password',{'password_hash':h})); self.assertFalse(security.verify('bad',{'password_hash':h}))
        cfg={'security':{'device_networks':['10.0.0.0/24']}}; self.assertTrue(security.allowed_device('10.0.0.1',cfg)); self.assertFalse(security.allowed_device('8.8.8.8',cfg)); self.assertFalse(security.allowed_device('example.com',cfg))
