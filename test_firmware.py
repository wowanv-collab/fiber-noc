import unittest
from contextlib import contextmanager
from unittest.mock import patch
import cli

FDB='Vlan Mac Address Type Ports\n145 88bd.0925.0c4b DYNAMIC EPON0/1:1\nOLT#'
ACTIVE='EPON0/1:1 a094.6a9c.3f80 auto-configured ctc-oam-oper 3278 2085 1970.01.22.11:42:49 1970.01.22.10:03:54 wire-down\n 0.06:35:52\nOLT#'
INFO='EPON0/1:1 HWTC TelS a094.6a9c.3f80 N/A static auto-configured N/A\nOLT#'
OPTICS='epon0/1 23.6 3.3 22.0 5.2\nepon0/1:1 -24.6\nOLT#'

def version(p):
    return f'OLT#show ver\nBDCOM(tm) {p.model} Software, Version {p.version} Build {p.build}\nOLT#'

class FirmwareTests(unittest.TestCase):
    def setUp(self):
        cli.IDENTITY_CACHE.clear(); cli.COMMAND_CACHE.clear()
    def test_twelve_ips_and_seven_builds(self):
        self.assertEqual(len(cli.EXPECTED),12)
        self.assertEqual(len(set(cli.EXPECTED.values())),7)
        for host,p in cli.EXPECTED.items():
            with self.subTest(host=host):
                sent=[]
                olt=dict(name=host,host=host,port=23)
                @contextmanager
                def session(o):
                    def run(cmd):
                        sent.append(cmd)
                        self.assertTrue(cli.allowed_show(cmd))
                        return {'show version':version(p),'show mac address-table':FDB,
                            'show epon active-onu':ACTIVE,'show epon onu-information':INFO,
                            'show epon optical-transceiver-diagnosis':OPTICS}[cmd]
                    yield run
                self.assertIn('expected, not verified',cli.profile_summary(olt))
                with patch('cli.session',session):
                    data,errors=cli.collect(olt)
                    again,errors2=cli.collect(olt,['fdb'])
                self.assertFalse(errors); self.assertFalse(errors2)
                self.assertEqual(len(data),4)
                self.assertEqual(data['fdb']['EPON0/1:1'][0]['vlan'],145)
                self.assertEqual(data['active']['EPON0/1:1']['distance'],3278)
                self.assertEqual(data['optics'][1]['EPON0/1:1'],-24.6)
                self.assertEqual(sent.count('show version'),1)
                self.assertEqual(cli.profile_summary(olt),p.label)
    def test_real_identity_overrides_expected(self):
        olt=dict(host='192.168.20.12',port=23)
        p=cli.Profile('P3608B','10.1.0F',999999)
        self.assertEqual(cli.detect_profile(olt,lambda cmd:version(p)),p)
        self.assertIn('generic / unverified build',cli.profile_summary(olt))
        self.assertIn('expected',cli.profile_summary(olt))
    def test_fdb_fallback_cached(self):
        olt=dict(host='192.168.20.45'); p=cli.EXPECTED[olt['host']]
        sent=[]
        def run(cmd):
            sent.append(cmd)
            if cmd.endswith('brief'): return FDB
            raise cli.CommandRejected('unsupported')
        cli.read_table(olt,run,p,'fdb')
        cli.read_table(olt,run,p,'fdb')
        self.assertEqual(sent,['show mac address-table','show mac address-table brief','show mac address-table brief'])
    def test_optics_fallback_observed_ports_only(self):
        olt=dict(host='192.168.20.240'); p=cli.EXPECTED[olt['host']]
        sent=[]
        def run(cmd):
            sent.append(cmd)
            if cmd.endswith('epon0/1'): return OPTICS
            raise cli.CommandRejected('unsupported')
        _,parsed=cli.read_table(olt,run,p,'optics',{'EPON0/1','garbage'})
        self.assertEqual(parsed[1]['EPON0/1:1'],-24.6)
        self.assertEqual(len(sent),2)
    def test_timeout_does_not_retry_alternate(self):
        olt=dict(host='192.168.20.12'); sent=[]
        def run(cmd): sent.append(cmd); raise TimeoutError()
        with self.assertRaises(TimeoutError):
            cli.read_table(olt,run,cli.EXPECTED[olt['host']],'fdb')
        self.assertEqual(len(sent),1)
    def test_readonly_allowlist(self):
        for cmd in ('configure terminal','write','reload','show version; reload','show epon interface epon0/1:1\nreboot'):
            self.assertFalse(cli.allowed_show(cmd))
    def test_pager_and_split_prompt(self):
        class Conn:
            TELNET_RETURN='\r\n'
            def __init__(self):
                self.sent=[]; self.chunks=iter(['show version\r\nfirst\r\n--More--','\r\nsecond\r\nOLT','#'])
            def write_channel(self,value): self.sent.append(value)
            def read_channel(self): return next(self.chunks,'')
        conn=Conn()
        data=cli.exchange(conn,'show version',sleep=lambda x:None)
        self.assertEqual(conn.sent,['show version\r\n',' '])
        self.assertIn('first',data); self.assertIn('second',data)
        self.assertTrue(cli.privileged(data))
    def test_no_fake_results(self):
        with self.assertRaises(ValueError):
            cli.read_table(dict(host='192.168.20.12'),lambda cmd:'OLT#',cli.GENERIC,'info')
    def test_legacy_info_without_vendor_model(self):
        raw=("Intf Name MAC Address Description Bind Type Status Distance(m)\nRTT(TQ)\n"
             "EPON0/1:1 00e0.0fa7.0150 N/A static deregistered N/A\n N/A\n"
             "E0/1:2 0025.5e1a.dbe6 N/A static auto_configured 52\n 2407\n"
             "EPON 0/1:3 0200.0000.0003 Customer dynamic registered N/A N/A\nOLT#")
        records=cli.parse_info(raw)
        self.assertEqual(len(records),3)
        self.assertFalse(records['EPON0/1:1']['online'])
        self.assertTrue(records['EPON0/1:2']['online'])
        self.assertEqual(records['EPON0/1:2']['distance'],52)
        self.assertEqual(records['EPON0/1:2']['rtt'],2407)
        self.assertIsNone(records['EPON0/1:3']['online'])
    def test_fdb_short_interface(self):
        self.assertIn('EPON0/1:1',cli.parse_fdb('145 0200.0000.0003 DYNAMIC E0/1:1'))
    def test_snmp_error_redacts_community(self):
        import snmp, subprocess
        with patch('snmp.subprocess.run',return_value=type('R',(),{'returncode':1,'stderr':'Timeout: secret123'})()):
            with self.assertRaisesRegex(snmp.SnmpError,'SNMP rx: Timeout: \[hidden\]'):
                snmp.walk({'community':'secret123','host':'192.0.2.1'},'rx')
        self.assertEqual(snmp.snmp_error(subprocess.TimeoutExpired(['-c','secret123'],45)),'SNMP command timed out')
    def test_original_p3310b(self):
        p=cli.parse_version('BDCOM(tm) P3310B Software, Version 10.1.0B Build 63244')
        self.assertEqual(p,cli.PROFILES['P3310B','10.1.0B',63244])

if __name__=='__main__': unittest.main()
