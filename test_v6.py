import os, tempfile, time, unittest
from pathlib import Path
import billing
class BillingTest(unittest.TestCase):
    def test_match_and_ambiguity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.csv'
            p.write_text('id,name,nas,ip,mac\n1,Client,CORE1,192.0.2.41,02:00:00:00:00:04\n2,Other,CORE2,192.0.2.41,02:00:00:00:00:04\n')
            idx,_=billing.load(p)
            now=int(time.time())
            c=dict(nas='CORE1',ip='192.0.2.41',mac='020000000004',valid=True,match='MAC+VLAN',source_seen=now,fdb_seen=now)
            self.assertEqual(billing.match([c],idx,now-1)[0]['id'],'1')
            self.assertIsNone(billing.match([c],idx,now+1)[0])
            self.assertIsNone(billing.match([dict(c,ip='192.0.2.42')],idx,now-1)[0])
            self.assertIsNone(billing.match([c,dict(c,nas='CORE2')],idx,now-1)[0])
            self.assertIsNone(billing.match([dict(c,match='MAC only')],idx,now-1)[0])


class ABillsTest(unittest.TestCase):
    def setUp(self):
        self.raw=dict(id=1,ip='192.168.45.41',mac='F4:F2:6D:B2:2B:A7',nas_id=3,name='Тест',city='Тестове',address_street='Шевченка',address_build='24',address_flat='2',contract='10452',dhcp_disabled=0)
        self.now=int(time.time())
        self.client=dict(ip=self.raw['ip'],mac='f4f26db22ba7',nas='CORE1',valid=True,match='MAC+VLAN',source_seen=self.now,fdb_seen=self.now)
    def test_pair_nas_and_conflicts(self):
        idx=billing.ABillsIndex([self.raw])
        r,status=billing.match([self.client],idx,self.now-1)
        self.assertEqual(r['id'],'1')
        self.assertEqual(r['city'],'Тестове')
        self.assertEqual(r['address'],'Тестове, Шевченка 24, кв. 2')
        self.assertIn('IP+MAC',status)
        self.assertIn('VLAN не підтверджено',billing.match([dict(self.client,match='MAC only')],idx,self.now-1)[1])
        self.assertIsNone(billing.match([dict(self.client,ip='192.168.45.99')],idx,self.now-1)[0])
        self.assertIsNone(billing.match([self.client],idx,self.now+1)[0])
        duplicated=[self.raw,dict(self.raw,id=2,nas_id=4)]
        self.assertIsNone(billing.match([self.client],billing.ABillsIndex(duplicated),self.now-1)[0])
        self.assertEqual(billing.match([self.client],billing.ABillsIndex(duplicated,{'3':'CORE1','4':'CORE2'}),self.now-1)[0]['id'],'1')
        self.assertIsNone(billing.match([dict(self.client,nas='CORE3')],billing.ABillsIndex(duplicated,{'3':'CORE1','4':'CORE2'}),self.now-1)[0])
    def test_query_fixed_readonly_columns(self):
        import sys,types
        from unittest.mock import Mock,MagicMock,patch
        conn=MagicMock(); cur=conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value=[self.raw]
        fake=types.SimpleNamespace(connect=Mock(return_value=conn),cursors=types.SimpleNamespace(DictCursor=object()))
        cfg=dict(host='192.168.100.6',database='abills',user='reader',password='secret')
        with patch.dict(sys.modules,{'pymysql':fake}):
            idx=billing.query_abills(cfg)
        self.assertEqual(len(idx.ids),1)
        self.assertTrue(fake.connect.call_args.kwargs['ssl_disabled'])
        cur.execute.assert_called_once_with(billing.ABILLS_SQL)
        self.assertIn('INET_NTOA(h.ip)',billing.ABILLS_SQL)
        self.assertIn('JOIN users_pi AS p ON p.uid = h.uid',billing.ABILLS_SQL)
        self.assertNotIn('passport',billing.ABILLS_SQL.lower())
        conn.close.assert_called_once()
        with patch.dict(sys.modules,{'pymysql':fake}):
            billing.query_abills(dict(cfg,tls=True))
        import ssl
        options=fake.connect.call_args.kwargs
        self.assertNotIn('ssl_disabled',options)
        self.assertEqual(options['ssl'].verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(options['ssl'].check_hostname)
    def test_cache_signature_and_expiry(self):
        from unittest.mock import patch
        cfg=dict(mode='abills',host='192.168.100.6',database='abills',user='reader',password='secret')
        idx=billing.ABillsIndex([self.raw])
        with patch.object(billing.time,'time',return_value=1000):
            self.assertTrue(billing.refresh_abills(cfg,lambda _:idx))
            self.assertIs(billing.load(cfg={'billing':cfg})[0],idx)
            self.assertEqual(len(billing.load(cfg={'billing':dict(cfg,password='different')})[0].ids),0)
        with patch.object(billing.time,'time',return_value=1700):
            self.assertEqual(len(billing.load(cfg={'billing':cfg})[0].ids),0)
