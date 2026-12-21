#!/usr/bin/python3
"""Apply one validated Strike data artifact without reloading the firewall."""
import datetime,fcntl,hashlib,ipaddress,json,os,pathlib,subprocess,sys,tempfile
sys.path.insert(0,'/usr/local/lib/strike-rkn')
from guard_common import validate
os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
ROOT=pathlib.Path('/etc/strike-rkn')
SETS={4:'strike-rkn-v4',6:'strike-rkn-v6'}
NEXT={4:'strike-rkn-v4-next',6:'strike-rkn-v6-next'}
def run(args,text=None,check=True):
 p=subprocess.run(args,input=text,text=True,capture_output=True,timeout=45)
 if check and p.returncode:raise RuntimeError('command_'+args[0]+'_exit_'+str(p.returncode))
 return p
def atomic(path,text):
 fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
 try:
  os.fchmod(fd,0o600)
  with os.fdopen(fd,'w')as f:f.write(text);f.flush();os.fsync(f.fileno())
  os.replace(name,path)
  fd=os.open(path.parent,os.O_DIRECTORY)
  try:os.fsync(fd)
  finally:os.close(fd)
 finally:
  if os.path.exists(name):os.unlink(name)
def entries(name):
 p=run(['ipset','save',name]);return sorted(str(ipaddress.ip_network(l.split()[2],strict=True))for l in p.stdout.splitlines()if l.startswith('add '))
def count(name):return len(entries(name))
def apply(data,boot=False):
 state=ROOT/'artifact.json';previous=json.loads(state.read_text())if state.exists()else None
 validate(data,None if boot else previous)
 def cleanup_candidates():
  for name in NEXT.values():run(['ipset','destroy',name],check=False)
 try:
  for f in (4,6):
   run(['ipset','destroy',NEXT[f]],check=False)
   fam='inet'if f==4 else'inet6'
   text=f'create {NEXT[f]} hash:net family {fam} hashsize 1024 maxelem 65536\n'+''.join(f'add {NEXT[f]} {n}\n'for n in data['lists'][str(f)])
   run(['ipset','restore'],text)
   if count(NEXT[f])!=len(data['lists'][str(f)]):raise RuntimeError('candidate_count')
 except Exception:
  cleanup_candidates();raise
 oldfiles={p:p.read_bytes()if p.exists()else None for p in [state,ROOT/'ipset.conf',ROOT/'status.json']};swapped=[];created=[]
 try:
  for f in (4,6):
   if run(['ipset','list',SETS[f]],check=False).returncode:
    run(['ipset','create',SETS[f],'hash:net','family','inet'if f==4 else'inet6','hashsize','1024','maxelem','65536']);created.append(f)
   run(['ipset','swap',SETS[f],NEXT[f]]);swapped.append(f)
  text=''
  for f in (4,6):
   text+=f'create {SETS[f]} hash:net family '+('inet'if f==4 else'inet6')+' hashsize 1024 maxelem 65536\n'
   text+=''.join(f'add {SETS[f]} {n}\n'for n in data['lists'][str(f)])
  atomic(ROOT/'ipset.conf',text)
  atomic(state,json.dumps(data,sort_keys=True,indent=2)+'\n')
  atomic(ROOT/'status.json',json.dumps({'last_success_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'artifact_id':data['artifact_id'],'revision':data['source']['revision'],'counts':{str(f):count(SETS[f])for f in (4,6)}})+'\n')
  verified=verify(data)
 except Exception:
  for f in reversed(swapped):run(['ipset','swap',SETS[f],NEXT[f]])
  for p,body in oldfiles.items():
   if body is None:p.unlink(missing_ok=True)
   else:atomic(p,body.decode())
  raise
 finally:
  for name in NEXT.values():run(['ipset','destroy',name],check=False)
 return verified

def verify(data=None):
 data=data or json.loads((ROOT/'artifact.json').read_text());validate(data)
 for f in (4,6):
  if entries(SETS[f])!=sorted(data['lists'][str(f)]):raise RuntimeError('live_set_identity')
 return {'artifact_id':data['artifact_id'],'revision':data['source']['revision'],'counts':{str(f):count(SETS[f])for f in (4,6)}}
if __name__=='__main__':
 try:
  ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
  with open('/run/lock/strike-rkn.lock','a')as lock:
   fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
   mode=sys.argv[1]
   if mode=='verify':result=verify()
   elif mode=='restore':result=apply(json.loads((ROOT/'artifact.json').read_text()),boot=True)
   elif mode=='refresh':
    raw=sys.stdin.buffer.read(20*1024*1024+1)
    if len(raw)>20*1024*1024:raise ValueError('artifact_size')
    result=apply(json.loads(raw))
   else:raise ValueError('mode')
  print(json.dumps({'ok':True,**result}))
 except Exception as e:
  print(json.dumps({'ok':False,'error_class':type(e).__name__,'reason':str(e)}));sys.exit(1)
