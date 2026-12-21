import os,sys,json,tempfile,time,unittest,types
from unittest.mock import patch
from scheduler import settings, Scheduler

class Scale(unittest.TestCase):
 def test_settings(self):
  self.assertEqual(settings({'polling':{'status':1,'telnet_workers':99}})['status'],30)
  self.assertEqual(settings({'polling':{'telnet_workers':99}})['telnet_workers'],2)
 def test_scheduler_no_overlap_and_backoff(self):
  import threading
  clock=[0]; event=threading.Event(); hits=[]
  s=Scheduler(1,lambda:clock[0])
  def job(): hits.append(1); event.wait(2); return False
  j=[('olt1',60,job),('olt2',60,job)]
  try:
   s.tick(j); clock[0]=120; s.tick(j); s.tick(j)
   self.assertEqual(len(s.running),1)
   event.set(); next(iter(s.running.values()))[0].result(timeout=3)
   s.tick(j); self.assertEqual(len(s.running),1); self.assertEqual(sum(s.failures.values()),1)
   failed=next(k for k,v in s.failures.items() if v); self.assertGreaterEqual(s.due[failed],180)
  finally: event.set(); s.pool.shutdown()
 def test_5000_migration_pagination_cache_history(self):
  # Test real DB + rendering, fake only external RouterOS dependency (no network).
  import sqlite3
  with tempfile.TemporaryDirectory() as d:
   cwd=os.getcwd(); os.chdir(d)
   try:
    cfg={'web':{'user':'admin','password':'test'},'olts':[{'name':f'OLT{i}'} for i in range(10)],'mikrotik':{'host':'test','name':'NAS1'}}
    with open('config.json','w') as f: json.dump(cfg,f)
    c=sqlite3.connect('onu.db'); c.executescript('CREATE TABLE onu(olt TEXT,name TEXT,mac TEXT,online INT,rx REAL,ips TEXT,seen INT,PRIMARY KEY(olt,name)); CREATE TABLE history(olt TEXT,name TEXT,ts INT,rx REAL); INSERT INTO history VALUES("OLT0","EPON0/1:1",1,-20);');c.commit();c.close()
    with patch.dict(sys.modules,{'librouteros':types.SimpleNamespace(connect=lambda **kw:None)}):
     import app
     app.CFG=cfg; app.DB_READY=False
     start=time.monotonic(); now=int(time.time())
     app.NAS_CACHE['NAS1','dhcp']=[dict(mac='020000000004',ip='192.0.2.41',vlan=45,nas='NAS1',source='dhcp',valid=True,hostname='Router',rate='',last_seen='',age='',expires='',source_seen=now)]
     for o in cfg['olts']:
      rows=[dict(onu=f'EPON0/{j//64+1}:{j%64+1}',mac=f'{j:012x}',online=True,rx=-20.5) for j in range(500)]
      app.update_olt(o,rows,{'fdb':{'EPON0/1:1':[dict(mac='020000000004',vlan=45)]}},signal=True)
      app.update_olt(o,rows,signal=False)
     with app.closing(app.db()) as c:
      self.assertEqual(c.execute('SELECT COUNT(*) FROM onu').fetchone()[0],5000)
      self.assertEqual(c.execute('SELECT COUNT(*) FROM history').fetchone()[0],5001)
      self.assertIn('192.0.2.41',c.execute('SELECT ips FROM onu WHERE olt="OLT0" AND name="EPON0/1:1"').fetchone()[0])
      self.assertEqual(c.execute('PRAGMA journal_mode').fetchone()[0],'wal')
     page=app.index().body.decode(); self.assertEqual(page.count('href="/onu?'),100); self.assertIn('5000',page)
     self.assertEqual(app.index(pn=50).body.decode().count('href="/onu?'),100)
     page=app.index(page_size=500,pn=2).body.decode()
     self.assertEqual(page.count('href="/onu?'),500)
     self.assertIn('Сторінка 2 / 10',page)
     self.assertIn('page_size=500',page)
     self.assertEqual(app.index(page_size=9999).body.decode().count('href="/onu?'),100)
     self.assertIn('192.0.2.41',app.onu('OLT0','EPON0/1:1').body.decode())
     print('5000 simulated ONUs, migration + two updates + UI:',round(time.monotonic()-start,2),'sec')
   finally: os.chdir(cwd)
if __name__=='__main__': unittest.main()
