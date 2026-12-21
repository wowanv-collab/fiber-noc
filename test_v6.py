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
