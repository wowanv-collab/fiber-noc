"""Bounded, staggered polling; no overlapping job for a device."""
import time, hashlib
from concurrent.futures import ThreadPoolExecutor
DEFAULTS=dict(status=60,inventory=900,signal=120,fdb=300,optics=300,active=900,info=3600,dhcp=120,arp=180,ppp=300,traffic=60,history=300,telnet_workers=2,snmp_workers=3,nas_workers=2)
MINIMUM=dict(status=30,inventory=300,signal=60,fdb=120,optics=120,active=300,info=600,dhcp=60,arp=60,ppp=60,traffic=60,history=60,telnet_workers=1,snmp_workers=1,nas_workers=1)
def settings(cfg):
    out={}
    for k,d in DEFAULTS.items():
        try: v=int(cfg.get('polling',{}).get(k,d))
        except (ValueError,TypeError): v=d
        out[k]=max(MINIMUM[k],min(v, {'telnet_workers':2,'snmp_workers':4,'nas_workers':2}.get(k,86400)))
    return out

class Scheduler:
    def __init__(self, workers, clock=time.monotonic):
        self.pool=ThreadPoolExecutor(max_workers=workers); self.workers=workers; self.clock=clock
        self.due={}; self.running={}; self.failures={}; self.state={}
    def tick(self, jobs):
        # jobs: (device key, interval, callback). Callback returns truthy on success.
        now=self.clock(); keys={k for k,_,_ in jobs}
        for k,(future,interval) in list(self.running.items()):
            if not future.done(): continue
            try: ok=bool(future.result())
            except Exception: ok=False
            n=0 if ok else self.failures.get(k,0)+1
            self.failures[k]=n; self.due[k]=now+(interval if ok else max(interval,min(600,30*2**min(n,5))))
            self.state[k]={'ok':ok,'finished':time.time(),'failures':n}
            del self.running[k]
        for k,interval,_ in jobs:
            if k not in self.due:
                self.due[k]=now+int(hashlib.sha256(k.encode()).hexdigest()[:8],16)%min(interval,120)
        for k in list(self.due):
            if k not in keys and k not in self.running: self.due.pop(k,None)
        for k,interval,fn in sorted(jobs,key=lambda j:self.due[j[0]]):
            if len(self.running)>=self.workers: break
            if k not in self.running and self.due[k]<=now:
                self.running[k]=(self.pool.submit(fn),interval)
