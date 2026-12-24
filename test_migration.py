import unittest,time
from unittest.mock import patch
from contextlib import contextmanager
import migration,cli
from test_trunks import CONFIG

OLT={'host':'test','name':'OLT','allow_vlan3000':True}
MAC='020000000001';ROUTER='020000000002';NAME='EPON0/1:1'
CFG=CONFIG.replace('1,71-79,2000\n','1,71-79,2000,3000\n').replace('vlan-allowed 71\n','vlan-allowed 71,3000\n')
ITEM=dict(olt='OLT',name=NAME,mac=MAC,inputs=[ROUTER])
class Migration(unittest.TestCase):
    def test_parse_and_resolve(self):
        self.assertEqual(migration.parse_list('192.0.2.1 02:00:00:00:00:02\n0200.0000.0002'),[ROUTER])
        now=time.time()
        rows=[dict(olt='OLT',name=NAME,mac=MAC,online=1,seen=now,ips='')]
        fdb=[dict(olt='OLT',name=NAME,mac=ROUTER,seen=now)]
        resolved=migration.resolve([MAC,ROUTER],rows,fdb,now,180,600)
        self.assertEqual([r['kind'] for r in resolved],['ONU','client'])
        self.assertEqual(len(migration.targets(resolved)),1)
        fdb.append(dict(olt='Other',name=NAME,mac=ROUTER,seen=now))
        self.assertEqual(migration.resolve([ROUTER],rows,fdb,now,180,600)[0]['status'],'ambiguous')
        self.assertEqual(migration.resolve([MAC],rows,[],now+1000,180,600)[0]['status'],'offline/stale')
        for invalid in ('no mac','FF:FF:FF:FF:FF:FF','01:00:00:00:00:00'):
            with self.assertRaises(ValueError): migration.parse_list(invalid)
    def test_batch(self):
        for outcome in ('ok','unverified','ambiguous','backup_fail','flash_bad_hash','flash_ok'):
            with self.subTest(outcome=outcome):
                calls=[]; events=[]; vid=71
                @contextmanager
                def fake(olt,operation=None):
                    def run(cmd):
                        nonlocal vid
                        calls.append(cmd)
                        if cmd=='show running-config': return CFG
                        if cmd=='show vlan id 3000': return 'VLAN Status Name Ports\n3000 Static VLAN3000\nOLT#'
                        if cmd.startswith('show epon active-onu'): return NAME+' 0200.0000.0001 auto-configured ctc-oam-oper 100 100\nOLT#'
                        if cmd=='show mac address-table':
                            return '71 0200.0000.0002 DYNAMIC epon0/1:1\n'+('71 0200.0000.0002 DYNAMIC epon0/2:1\n' if outcome=='ambiguous' else '')
                        if cmd.startswith('show epon interface'): return 'VLAN mode : tag\nVLAN ID : '+str(vid)+'\nOLT#'
                        if cmd=='config': return 'OLT_config#'
                        if cmd.startswith('interface '): return 'OLT_config_epon0/1:1#'
                        if cmd==cli.vlan_command(olt):
                            if outcome!='unverified': vid=3000
                        if cmd=='write all': return 'OK!\nOLT#'
                        return 'OLT#'
                    yield run
                def backup(raw):
                    calls.append('BACKUP')
                    if outcome=='backup_fail': raise OSError()
                    return 'backup.cfg'
                with patch('cli.session',fake),patch('cli.known_firmware'):
                    if outcome.startswith('flash'):
                        vid=3000
                        if outcome=='flash_bad_hash':
                            with self.assertRaises(ValueError): migration.save_flash(OLT,[ITEM],'bad',backup)
                            self.assertNotIn('write all',calls)
                        else: self.assertIn('acknowledged',migration.save_flash(OLT,[ITEM],migration.config_hash(CFG),backup))
                    elif outcome=='ok':
                        plan=migration.preview(OLT,[ITEM])
                        self.assertEqual(plan[0]['before'],71)
                        self.assertNotIn(cli.vlan_command(OLT),calls)
                        migration.apply(OLT,plan,backup,lambda *event:events.append(event))
                        self.assertIn(('verified',NAME),events)
                        self.assertLess(calls.index('BACKUP'),calls.index(cli.vlan_command(OLT)))
                    else:
                        with self.assertRaises((ValueError,OSError)): migration.apply(OLT,[dict(ITEM,before=71)],backup,lambda *event:events.append(event))
                        self.assertNotIn(('verified',NAME),events)
                        if outcome in ('ambiguous','backup_fail'): self.assertNotIn(cli.vlan_command(OLT),calls)
    def test_config_fallback_priority(self):
        name='EPON0/8:5'
        raw='interface EPON0/8:5\n  epon onu port 1 ctc vlan mode tag 44 priority 0\n epon sla upstream pir 1000000 cir 15000\n epon sla downstream pir 1000000 cir 15000\n!\n'
        self.assertEqual(cli.configured_uni_vlan(raw,name),44)
        self.assertIsNone(cli.configured_uni_vlan(raw,'EPON0/8:50'))
        self.assertIsNone(cli.configured_uni_vlan(raw.replace('port 1','port 2'),name))
        self.assertIsNone(cli.configured_uni_vlan(raw.replace('priority 0','priority 9'),name))
        self.assertIsNone(cli.configured_uni_vlan(raw.replace(' epon sla upstream',' epon onu all-port ctc vlan mode tag 99\n epon sla upstream'),name))
        self.assertEqual(cli.vlan_command(OLT),'epon onu port 1 ctc vlan mode tag 3000')
        self.assertEqual(cli.read_uni_vlan(lambda cmd:'VLAN mode : tag\nVLAN ID : 44 priority 0',name),('tag',44,'CTC'))
        self.assertEqual(cli.read_uni_vlan(lambda cmd:'OLT#',name,raw=raw),('tag',44,'running-config'))
        self.assertEqual(cli.read_uni_vlan(lambda cmd:'VLAN mode : transparent',name,raw=raw),('transparent',None,'CTC'))
        self.assertEqual(cli.read_uni_vlan(lambda cmd:'VLAN mode : tag\nVLAN ID : 45',name,raw=raw),('tag',45,'CTC'))
        self.assertEqual(cli.read_uni_vlan(lambda cmd:'VLAN mode : tag\nVLAN ID : nonsense',name,raw=raw), (None,None,'unreadable'))
        self.assertTrue(cli.allowed_show('show running-config interface epon0/8:5'))
        self.assertFalse(cli.allowed_show('show running-config interface epon0/8:5; reload'))

    def test_batch_config_readback(self):
        for outcome in ('ok','unchanged'):
            calls=[];events=[];vid=44
            # Remove preexisting logical interface example, so exact block is unique.
            import re
            cfg=re.sub(r'(?im)^interface EPON0/1:1\n[\s\S]*?(?=^!$)','',CFG)
            def config(): return cfg+'\ninterface EPON0/1:1\n epon onu port 1 ctc vlan mode tag '+str(vid)+' priority 0\n!\n'
            @contextmanager
            def fake(olt,operation=None):
                def run(cmd):
                    nonlocal vid
                    calls.append(cmd)
                    if cmd.startswith('show running-config'): return config()
                    if cmd=='show vlan id 3000': return 'VLAN Status Name Ports\n3000 Static VLAN3000\nOLT#'
                    if cmd.startswith('show epon active-onu'): return NAME+' 0200.0000.0001 auto-configured ctc-oam-oper 100 100\nOLT#'
                    if cmd=='show mac address-table': return '44 0200.0000.0002 DYNAMIC epon0/1:1\n'
                    if cmd.startswith('show epon interface'): return 'OLT#'
                    if cmd=='config': return 'OLT_config#'
                    if cmd.startswith('interface '): return 'OLT_config_epon0/1:1#'
                    if cmd==cli.vlan_command(olt) and outcome=='ok': vid=3000
                    if cmd=='write all': return 'OK!\nOLT#'
                    return 'OLT#'
                yield run
            with patch('cli.session',fake),patch('cli.known_firmware'):
                plan=migration.preview(OLT,[ITEM])
                self.assertEqual((plan[0]['before'],plan[0]['before_source']),(44,'running-config'))
                if outcome=='ok':
                    digest=migration.apply(OLT,plan,lambda raw:'backup.cfg',lambda *e:events.append(e))
                    self.assertIn(('verified-config',NAME),events)
                    self.assertIn('acknowledged',migration.save_flash(OLT,plan,digest,lambda raw:'backup.cfg'))
                else:
                    with self.assertRaisesRegex(ValueError,'read-back failed'):
                        migration.apply(OLT,plan,lambda raw:'backup.cfg',lambda *e:events.append(e))
                    self.assertNotIn(('verified-config',NAME),events)
                    self.assertNotIn('write all',calls)

    def test_allowlist(self):
        op=('migration3000',(NAME,),1)
        self.assertTrue(cli.allowed_action(OLT,op,cli.vlan_command(OLT)))
        for cmd in ('write all','reload','interface epon0/1:2','epon onu port 2 ctc vlan mode tag 3000'):
            self.assertFalse(cli.allowed_action(OLT,op,cmd))
        self.assertTrue(cli.allowed_action(OLT,('migration-save',(),0),'write all'))
        self.assertFalse(cli.allowed_action({},('migration-save',(),0),'write all'))
if __name__=='__main__': unittest.main()
