#!/usr/bin/python3
"""One controller, one validated data artifact, eight Strike nodes."""
import datetime,fcntl,hashlib,json,os,pathlib,subprocess,sys,tempfile
from build_artifact import artifact
from guard_common import validate
ROOT=pathlib.Path(__file__).resolve().parent
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=12','-o','ControlMaster=no','-o','ControlPath=none']
def invoke(args,text=None,timeout=120):
 p=subprocess.run(args,input=text,text=True,capture_output=True,timeout=timeout)
 if p.returncode:raise RuntimeError('step_failed_'+args[0])
 return p.stdout
def save(name,value):
 fd,tmp=tempfile.mkstemp(dir=ROOT,prefix='.'+name)
 try:
  os.fchmod(fd,0o600)
  with os.fdopen(fd,'w')as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
  os.replace(tmp,ROOT/name)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def panel(targets):
 data=json.loads(invoke(['remna-api','-p','strike-vpn','get','/api/nodes']))['response'];expected={t['uuid']:t for t in targets}
 if {n['uuid']for n in data}!=set(expected):raise RuntimeError('inventory_membership_changed')
 for n in data:
  t=expected[n['uuid']]
  if n['name']!=t['node']or n['address']!=t['address']or n['isDisabled']or not n['isConnected']:raise RuntimeError('inventory_or_health_changed')
  public=[i['rawInbound']for i in n['configProfile']['activeInbounds']];tcp=sorted(set([80,443]+[i['port']for i in public if i.get('streamSettings',{}).get('security')=='reality']));udp=sorted(set(i['port']for i in public if i['protocol']=='hysteria'))
  if tcp!=t['policy']['tcp']or udp!=t['policy']['udp']:raise RuntimeError('listener_inventory_changed')
def probes(targets):
 code='TARGETS='+repr(targets)+'\n'+(ROOT/'probe_checker.py').read_text()
 # JSON data is embedded as a Python literal, never in a shell command.
 return json.loads(invoke(SSH+['strike-main-server','python3 -'],code,timeout=240))
def remote_verify(t):
 result=json.loads(invoke(SSH+[t['alias'],'python3 -'],(ROOT/'verify_node.py').read_text(),timeout=90))
 if not result['ok']or result['failed_units'].strip():raise RuntimeError('node_health')
 if result['policy']!=t['policy']:raise RuntimeError('node_policy_drift')
 expected={'/usr/local/libexec/strike-rkn-apply':'node_apply.py','/usr/local/lib/strike-rkn/guard_common.py':'guard_common.py'}
 for remote,local in expected.items():
  if result['script_hashes'][remote]!=hashlib.sha256((ROOT/local).read_bytes()).hexdigest():raise RuntimeError('node_code_drift')
 return result
def main():
 os.environ['PATH']='/home/hermes/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
 with open(ROOT/'refresh.lock','a')as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  manifest=json.loads((ROOT/'manifest.json').read_text());targets=manifest['targets']
  for file,sha in manifest['files'].items():
   if hashlib.sha256((ROOT/file).read_bytes()).hexdigest()!=sha:raise RuntimeError('controller_code_drift')
  previous=json.loads((ROOT/'artifact.json').read_text());validate(previous);panel(targets)
  candidate=artifact(previous['protected'],previous)
  # Finish all source validation before the first SSH write.
  before={t['node']:remote_verify(t)for t in targets}
  if any(v['artifact_id']!=previous['artifact_id']for v in before.values()):raise RuntimeError('fleet_artifact_drift')
  before_probe=probes(targets);done=[];reports=[]
  try:
   for t in targets:
    done.append(t)
    result=json.loads(invoke(SSH+[t['alias'],'python3 /usr/local/libexec/strike-rkn-apply refresh'],json.dumps(candidate)))
    after=remote_verify(t)
    if not result['ok']or after['artifact_id']!=candidate['artifact_id']or after['containers']!=before[t['node']]['containers']:raise RuntimeError('node_postcheck')
    reports.append({'node':t['node'],'artifact_id':after['artifact_id'],'counts':after['counts']})
   panel(targets);after_probe=probes(targets)
  except Exception:
   rollback_errors=[]
   for t in reversed(done):
    try:invoke(SSH+[t['alias'],'python3 /usr/local/libexec/strike-rkn-apply refresh'],json.dumps(previous))
    except Exception:rollback_errors.append(t['node'])
   save('rollback-status.json',{'failed_nodes':rollback_errors,'target_artifact_id':previous['artifact_id']})
   raise
  save('artifact.json',candidate)
  report={'ok':True,'last_checked_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'revision':candidate['source']['revision'],'artifact_id':candidate['artifact_id'],'nodes':reports,'checker_routes':after_probe['route_count'],'source_counts':{f:len(v)for f,v in candidate['lists'].items()},'code_self_update':False}
  save('refresh-status.json',report);print(json.dumps(report))
if __name__=='__main__':
 try:main()
 except Exception as e:
  result={'ok':False,'failed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'error_class':type(e).__name__}
  save('refresh-failure.json',result);print(json.dumps(result));sys.exit(1)
