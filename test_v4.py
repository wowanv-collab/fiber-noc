import unittest
from cli import parse_fdb,parse_active,parse_info,parse_optics
from mikrotik import record,match_clients
from bdcom_onu import parse_signal
class Tests(unittest.TestCase):
 def test_fdb(self):
  d=parse_fdb('Vlan Mac Address Type Ports\nAll 0200.0000.0001 STATIC CPU\n60 0200.0000.0002 DYNAMIC g0/1\n1 0200.0000.0003 DYNAMIC epon0/1:1\n145 0200.0000.0004 DYNAMIC epon0/1:1\n')
  self.assertEqual(len(d['EPON0/1:1']),2);self.assertEqual(d['EPON0/1:1'][1]['vlan'],145)
 def test_active(self):
  d=parse_active('EPON0/1:1 0200.0000.0003 auto-configured ctc-oam-oper 3278 2085 1970.01.22.11:42:49 1970.01.22.10:03:54 wire-down       \n  0.06:35:52\nEPON0/1:8 0200.0000.0005 auto-configured ctc-oam-oper 200 161 1970.01.06.06:03:43 1970.01.06.06:03:09 power-off\n 16.12:14:58')
  self.assertEqual(d['EPON0/1:1']['distance'],3278);self.assertEqual(d['EPON0/1:8']['uptime'],'16.12:14:58')
 def test_info(self):
  d=parse_info('EPON0/1:1 HWTC TelS 0200.0000.0003 N/A static auto-configured N/A\nEPON0/1:5 ---- ---- 0200.0000.0006 N/A static deregistered unknow\n');self.assertTrue(d['EPON0/1:1']['online']);self.assertFalse(d['EPON0/1:5']['online'])
 def test_optics(self):
  p,r=parse_optics('epon0/1 23.6 3.3 21.6 5.2\nepon0/3 24.1 3.3 29.6 6.6\n interface RxPower(dBm)\nepon0/1:1 -24.6\nepon0/1:2 -24.1\n');self.assertEqual(p['EPON0/1']['tx'],5.2);self.assertEqual(r['EPON0/1:1'],-24.6)
 def test_detail(self):
  self.assertEqual(parse_signal('received power(DBm): -21.4\ntransmitted power(DBm): 2.1')['rx_dbm'],-21.4)
 def test_dhcp(self):
  r=record({'address':'192.0.2.41','active-mac-address':'02:00:00:00:00:07','active-server':'vlan45','status':'bound','host-name':'TL-WR841N','rate-limit':'20480k/102400k','last-seen':'3m30s'},'dhcp','NAS1')
  self.assertEqual(r['vlan'],45); self.assertEqual(match_clients([{'mac':r['mac'],'vlan':45}],{r['mac']:[r]})[0]['ip'],'192.0.2.41');self.assertEqual(match_clients([{'mac':r['mac'],'vlan':143}],{r['mac']:[r]}),[])
 def test_arp(self):
  r=record({'address':'198.51.100.70','mac-address':'02:00:00:00:00:08','interface':'vlan143','invalid':True},'arp','NAS2');self.assertFalse(r['valid']); self.assertEqual(r['vlan'],143)
if __name__=='__main__': unittest.main()
