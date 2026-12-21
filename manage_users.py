"""Offline user administration: run with service stopped; passwords never in argv."""
import argparse, getpass, json, os, tempfile
from security import hash_password, accounts
p=argparse.ArgumentParser(); p.add_argument('user'); p.add_argument('--role',choices=['admin','technician','viewer'],default='viewer'); p.add_argument('--config',default='data/config.json'); a=p.parse_args()
with open(a.config,encoding='utf8') as f: cfg=json.load(f)
w=cfg['web']; pw=getpass.getpass('New password (at least 14 characters): ')
if len(pw)<14 or pw!=getpass.getpass('Repeat password: '): raise SystemExit('Password too short or mismatch')
h=hash_password(pw)
if a.user==w['user']:
    w.pop('password',None); w['password_hash']=h
else:
    w['users']=[x for x in w.get('users',[]) if x['user']!=a.user]+[dict(user=a.user,role=a.role,password_hash=h)]
accounts(cfg)
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(a.config)))
try:
    with os.fdopen(fd,'w',encoding='utf8') as f: json.dump(cfg,f,ensure_ascii=False,indent=2); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,a.config)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
print('Saved. Restart service.')
