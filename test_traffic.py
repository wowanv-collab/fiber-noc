import unittest
from unittest.mock import Mock
from mikrotik import read_interfaces, traffic_sample, traffic_ports, TRAFFIC_FIELDS

class TrafficTests(unittest.TestCase):
    def test_one_table_read(self):
        api=Mock()
        api.path.return_value.return_value=[{'.id':'*1','name':'sfp1','running':True,'rx-byte':'123','tx-byte':456}]
        rows=read_interfaces(api,True)
        api.path.assert_called_once_with('interface')
        api.path.return_value.assert_called_once_with('print',stats='',**{'.proplist':TRAFFIC_FIELDS})
        self.assertEqual(rows['sfp1']['rx'],'123')
        self.assertTrue(rows['sfp1']['running'])
    def test_deltas_resets_and_missing(self):
        row=dict(id='*1',running=True,rx=100,tx=200)
        base,rate=traffic_sample(None,row,100,60)
        self.assertIsNone(rate)
        new=dict(row,rx=7500000100,tx=1500000200)
        nextbase,rate=traffic_sample(base,new,160,60)
        self.assertEqual(rate,(1000000000,200000000))
        for change,t in [(dict(new,rx=0),220),(dict(new,id='*2'),220),(new,500),(dict(new,running=False),220),(dict(new,rx=None),220)]:
            self.assertIsNone(traffic_sample(nextbase,change,t,60)[1])
    def test_selection_bounds(self):
        self.assertEqual(traffic_ports(['sfp1','sfp1','bad\n','vlan3000']),['sfp1','vlan3000'])
        self.assertEqual(len(traffic_ports([str(i) for i in range(25)])),20)
