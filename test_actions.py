import unittest
from contextlib import contextmanager
from unittest.mock import patch
import cli

NAME='EPON0/1:1'; MAC='020000000003'
OLT=dict(host='192.168.20.12',allow_reboot=True,allow_vlan3000=True)
ACTIVE='EPON0/1:1 0200.0000.0003 auto-configured ctc-oam-oper 100 100\nOLT#'
CONFIG='hostname OLT\n!\ninterface EPON0/1\n switchport trunk vlan-allowed 71,3000\n switchport mode trunk\n!\n'
class Actions(unittest.TestCase):
    def test_trunk_guard(self):
        self.assertTrue(cli.pon_allows_vlan3000(CONFIG,NAME))
        self.assertFalse(cli.pon_allows_vlan3000(CONFIG.replace('71,3000','71'),NAME))
        self.assertFalse(cli.pon_allows_vlan3000(CONFIG,'EPON0/2:1'))
    def test_allowlist(self):
        self.assertFalse(cli.allowed_action(OLT,('vlan3000',NAME,2),'epon onu port 2 ctc vlan mode tag 3000'))
        self.assertFalse(cli.allowed_action(OLT,('reboot',NAME,0),'reload'))
        self.assertFalse(cli.allowed_action({},('reboot',NAME,0),'epon reboot onu interface epon0/1:1'))
        self.assertTrue(cli.allowed_action(OLT,('vlan3000',NAME,1),'epon onu port 1 ctc vlan mode tag 3000'))
    def test_vlan_guard_and_verified_write(self):
        for allowed in (False,True):
            sent=[]
            @contextmanager
            def fake(olt,operation=None):
                def run(cmd):
                    sent.append(cmd)
                    if cmd.startswith('show epon active-onu'): return ACTIVE
                    if cmd=='show running-config': return CONFIG if allowed else CONFIG.replace('71,3000','71')
                    if 'ctc vlan' in cmd and cmd.startswith('show'):
                        return 'VLAN mode : tag\nDefault VLAN ID : '+('3000' if any(c.startswith('epon onu port') for c in sent) else '71')
                    if cmd=='config': return 'OLT_config#'
                    if cmd.startswith('interface '): return 'OLT_config_epon0/1:1#'
                    return 'OLT#'
                yield run
            with patch('cli.session',fake),patch('cli.known_firmware'):
                if allowed: self.assertIn('verified',cli.set_vlan3000(OLT,NAME,MAC,1))
                else:
                    with self.assertRaisesRegex(ValueError,'not explicitly allowed'): cli.set_vlan3000(OLT,NAME,MAC,1)
            self.assertEqual(sum(c.startswith('epon onu port') for c in sent),int(allowed))
    def test_vlan_readback_variants(self):
        for label in ('Default VLAN ID','VLAN ID'):
            raw=f'Interface       : EPON0/10:3\r\nUNI             : 1\r\nVLAN mode       : tag\r\n{label}         : 3000\r\nTPID            : 0x8100\r\n'
            self.assertEqual(cli.vlan_state(raw),('tag',3000))
        self.assertEqual(cli.vlan_state('VLAN mode: transparent'),('transparent',None))
        for extra in ('VLAN ID: 71','VLAN ID: 3000abc','VLAN ID: 4095','VLAN mode: transparent'):
            self.assertIsNone(cli.vlan_state('VLAN mode: tag\nDefault VLAN ID: 3000\n'+extra)[0])
    def test_vlan_new_firmware_already_configured_and_verified_write(self):
        for initial in (3000,71):
            sent=[]
            @contextmanager
            def fake(olt,operation=None):
                def run(cmd):
                    sent.append(cmd)
                    if cmd.startswith('show epon active-onu'): return ACTIVE
                    if cmd=='show running-config': return CONFIG
                    if cmd.startswith('show') and 'ctc vlan' in cmd:
                        vid=3000 if any(c.startswith('epon onu port') for c in sent) else initial
                        return f'Interface : {NAME}\nUNI : 1\nVLAN mode : tag\nVLAN ID : {vid}\nTPID : 0x8100'
                    if cmd=='config': return 'OLT_config#'
                    if cmd.startswith('interface '): return 'OLT_config_epon0/1:1#'
                    return 'OLT#'
                yield run
            with patch('cli.session',fake),patch('cli.known_firmware'):
                result=cli.set_vlan3000(dict(OLT,vlan_tag_pvid=False),NAME,MAC,1)
                self.assertIn('already configured' if initial==3000 else 'verified',result)
            self.assertEqual(sum(c.startswith('epon onu port') for c in sent),int(initial!=3000))
            self.assertNotIn('epon onu port 1 ctc vlan mode tag pvid 3000',sent)

    def test_reboot_checks_mac(self):
        sent=[]
        @contextmanager
        def fake(olt,operation=None):
            def run(cmd):
                sent.append(cmd)
                return ACTIVE if cmd.startswith('show') else 'OLT#'
            yield run
        with patch('cli.session',fake),patch('cli.known_firmware'):
            with self.assertRaisesRegex(ValueError,'MAC mismatch'): cli.reboot_onu(OLT,NAME,'020000000099')
            self.assertFalse(any(c.startswith('epon reboot') for c in sent))
            self.assertIn('sent',cli.reboot_onu(OLT,NAME,MAC))
    def test_reboot_timeout_no_retry_and_confirmation(self):
        sent=[]
        @contextmanager
        def fake(olt,operation=None):
            def run(cmd):
                sent.append(cmd)
                if cmd.startswith('show'):
                    return ACTIVE.replace('100 100','100 100 1970.01.22.11:42:49 1970.01.22.10:03:54 power-off 1.00:00:00')
                raise TimeoutError('no prompt')
            yield run
        with patch('cli.session',fake),patch('cli.known_firmware'):
            result=cli.reboot_onu(OLT,NAME,MAC)
        self.assertFalse(result['ack'])
        self.assertEqual(sum(c.startswith('epon reboot') for c in sent),1)
        old=result['previous']; self.assertEqual(old['uptime'],'1.00:00:00')
        self.assertTrue(cli.reboot_confirmed(old,dict(old,uptime='0.00:00:35'),40))
        self.assertFalse(cli.reboot_confirmed(old,dict(old,uptime='1.00:00:40'),40))
        self.assertFalse(cli.reboot_confirmed(old,dict(old,uptime='0.00:00:35',mac='020000000004'),40))
        self.assertFalse(cli.reboot_confirmed(old,dict(old,uptime='0.00:09:00'),40))
        self.assertFalse(cli.reboot_confirmed(old,dict(old,uptime=None),40))
    def test_reboot_send_timeout_is_15_seconds(self):
        import sys, types
        from unittest.mock import Mock
        conn=Mock()
        with patch.dict(sys.modules,{'netmiko':types.SimpleNamespace(ConnectHandler=lambda **kw:conn)}),patch('cli.complete_login'),patch('cli.enter_enable'),patch('cli.exchange',return_value='OLT#') as ex:
            with cli.session(dict(OLT,user='u',password='p'),operation=('reboot',NAME,0)) as run:
                run('show version')
                run('epon reboot onu interface epon0/1:1')
            self.assertEqual([call.kwargs['timeout'] for call in ex.call_args_list],[30,30,15])
if __name__=='__main__':unittest.main()

