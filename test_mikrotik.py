import unittest
from mikrotik import read_arp, record, api_error, ARP_FIELDS

class TrapError(Exception): pass

class FakeAPI:
    def __init__(self,error=None,legacy_error=None):
        self.calls=[]; self.error=error; self.legacy_error=legacy_error
    def path(self,*parts):
        if parts!=('ip','arp'): raise AssertionError(parts)
        return self
    def __call__(self,command,**kw):
        self.calls.append((command,kw))
        if self.error: raise self.error
        return iter([dict(address='192.0.2.1',interface='vlan145',**{'mac-address':'50:D2:F5:B9:42:A6'})])
    def __iter__(self):
        self.calls.append(('legacy',{}))
        if self.legacy_error: raise self.legacy_error
        return iter([dict(address='192.0.2.2',interface='vlan145',**{'mac-address':'50:D2:F5:B9:42:A6'})])

class ARPTests(unittest.TestCase):
    def test_limited_print(self):
        api=FakeAPI()
        rows=read_arp(api)
        self.assertEqual(api.calls,[('print',{'.proplist':ARP_FIELDS})])
        r=record(rows[0],'arp','NAS6')
        self.assertEqual(r['vlan'],145); self.assertEqual(r['ip'],'192.0.2.1')
    def test_fallback_on_trap(self):
        api=FakeAPI(TrapError('invalid argument'))
        self.assertEqual(read_arp(api)[0]['address'],'192.0.2.2')
        self.assertEqual(len(api.calls),2)
    def test_permission_and_network_do_not_retry(self):
        for error in (TrapError('not enough permissions'),TimeoutError()):
            api=FakeAPI(error)
            with self.assertRaises(type(error)): read_arp(api)
            self.assertEqual(len(api.calls),1)
    def test_rejected_fallback_keeps_error(self):
        api=FakeAPI(TrapError('invalid argument'),TrapError('failure: invalid value'))
        with self.assertRaisesRegex(TrapError,'invalid value'): read_arp(api)
    def test_safe_diagnostic_and_invalid_record(self):
        self.assertEqual(api_error(TrapError('failure\nsecret123'),{'password':'secret123'}),'TrapError: failure [hidden]')
        self.assertEqual(api_error(TimeoutError('secret')),'TimeoutError')
        row=record({'address':'192.0.2.1','mac-address':'50:D2:F5:B9:42:A6','disabled':True},'arp','NAS')
        self.assertFalse(row['valid'])
if __name__=='__main__':unittest.main()
