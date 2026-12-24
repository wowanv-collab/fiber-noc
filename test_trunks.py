import unittest
from contextlib import contextmanager
from unittest.mock import patch
import cli

OLT=dict(host='test',port=23,allow_trunk3000=True)
CONFIG="""hostname OLT
vlan 1,71-79,2000,3000
!
interface GigaEthernet0/5
 switchport trunk vlan-allowed 1,71-79,2000
 switchport mode trunk
!
interface TGigaEthernet0/1
 switchport trunk vlan-allowed 1,71-79,2000
 switchport mode trunk
!
interface EPON0/1
 switchport trunk vlan-allowed 71
 switchport mode trunk
!
interface EPON0/1:1
 switchport mode trunk
 switchport trunk vlan-allowed 71
!
interface GigaEthernet0/6
 switchport mode dot1q-tunnel-uplink
!
interface GigaEthernet0/7
 shutdown
 switchport trunk vlan-allowed 71
 switchport mode trunk
!
"""
PORTS=['gigaethernet0/5','epon0/1']
class Trunks(unittest.TestCase):
    def test_inventory(self):
        exists,rows=cli.trunk_inventory(CONFIG)
        self.assertTrue(exists)
        self.assertEqual(rows['gigaethernet0/5']['vlans'],[1,*range(71,80),2000])
        self.assertNotIn('epon0/1:1',rows)
        self.assertEqual(rows['gigaethernet0/7']['reason'],'shutdown')
        self.assertEqual(rows['gigaethernet0/6']['reason'],'not trunk')
        self.assertIn('tgigaethernet0/1',rows)
        for val in ['all','1,3000x','4095','71-1','1,,2']:
            self.assertIsNone(cli.vlan_set(val))
    def test_guard(self):
        for port in ('gigaethernet0/6','gigaethernet0/7','epon0/1:1','epon0/2'):
            with self.assertRaises(ValueError): cli.trunk_plan(CONFIG,[port],OLT)
        with self.assertRaisesRegex(ValueError,'not explicitly defined'):
            cli.trunk_plan(CONFIG.replace('2000,3000','2000'),PORTS,OLT)
        op=('trunk3000',tuple(PORTS),0)
        self.assertTrue(cli.allowed_action(OLT,op,cli.TRUNK_ADD))
        for cmd in ['switchport trunk vlan-allowed 3000','switchport trunk vlan-allowed remove 71','interface epon0/1:1','write','reload','interface gigaethernet0/6']:
            self.assertFalse(cli.allowed_action(OLT,op,cmd))
        self.assertFalse(cli.allowed_action({},op,cli.TRUNK_ADD))
    def test_prompt(self):
        self.assertTrue(cli.trunk_prompt('OLT_config_g0/5#','gigaethernet0/5'))
        self.assertTrue(cli.trunk_prompt('OLT_config_tg0/1#','tgigaethernet0/1'))
        self.assertTrue(cli.trunk_prompt('OLT_config_epon0/1#','epon0/1'))
        for reply in ['OLT_config_epon0/1:1#','OLT_config_epon0/10#','OLT_config#','OLT_config_tg0/5#']:
            self.assertFalse(cli.trunk_prompt(reply,'gigaethernet0/5'))
    def test_writes(self):
        for outcome in ('ok','stale','bad_prompt','overwritten','backup_failed','already'):
            with self.subTest(outcome=outcome):
                calls=[]
                cfg=CONFIG
                if outcome=='already':
                    cfg=cfg.replace('1,71-79,2000\n','1,71-79,2000,3000\n').replace('vlan-allowed 71\n','vlan-allowed 71,3000\n')
                _,digest=cli.trunk_plan(cfg,PORTS,OLT)
                @contextmanager
                def fake(olt,operation=None):
                    def run(cmd):
                        calls.append(cmd)
                        if cmd=='show running-config':
                            if outcome=='stale': return cfg.replace('vlan-allowed 71\n','vlan-allowed 72\n')
                            if cli.TRUNK_ADD in calls:
                                return cfg.replace('1,71-79,2000\n','3000\n' if outcome=='overwritten' else '1,71-79,2000,3000\n').replace('vlan-allowed 71\n','vlan-allowed 71,3000\n')
                            return cfg
                        if cmd=='config': return 'OLT_config#'
                        if cmd.startswith('interface '): return 'OLT_config#' if outcome=='bad_prompt' else 'OLT_config_'+cmd.split()[1]+'#'
                        return 'OLT#'
                    yield run
                def backup(raw):
                    calls.append('BACKUP')
                    if outcome=='backup_failed': raise OSError()
                    self.assertIn('interface EPON0/1',raw)
                    return 'backup.cfg'
                with patch('cli.session',fake),patch('cli.known_firmware'):
                    if outcome in ('ok','already'):
                        result=cli.add_trunk_vlan3000(OLT,PORTS,digest,backup)
                        self.assertIn('Verified' if outcome=='ok' else 'already',result)
                    else:
                        with self.assertRaises((ValueError,OSError)): cli.add_trunk_vlan3000(OLT,PORTS,digest,backup)
                if outcome in ('ok','overwritten'):
                    self.assertEqual(calls.count(cli.TRUNK_ADD),2)
                    self.assertLess(calls.index('BACKUP'),calls.index(cli.TRUNK_ADD))
                else: self.assertNotIn(cli.TRUNK_ADD,calls)
if __name__=='__main__': unittest.main()
