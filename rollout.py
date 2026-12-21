#!/usr/bin/python3
"""Serial first deployment, with independent SSH and transport gates."""
import datetime,hashlib,json,pathlib,shlex,socket,subprocess,sys
from controller import SSH,invoke,panel,probes,remote_verify
ROOT=pathlib.Path(__file__).parent

def deploy(node):
 targets=json.loads((ROOT/'targets.json').read_text());t=next(t for t in targets if t['node']==node);pre=next(r for r in json.loads((ROOT/'nodes-preflight.json').read_text())if r['node']==node)
 panel(targets)
 # The installer is our own reviewed code; upstream executable code is never copied.
 stage='/root/vpn-ops-stage/strike-rkn-install.py'
 write='import pathlib,sys;p=pathlib.Path('+repr(stage)+');p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(sys.stdin.buffer.read());p.chmod(0o700)'
 invoke(SSH+[t['alias'],'python3 -c '+shlex.quote(write)],(ROOT/'install_node.py').read_text())
 installed=False;result=None
 try:
  result=json.loads(invoke(SSH+[t['alias'],'python3 '+stage],(ROOT/(node+'-payload.json')).read_text(),timeout=300));assert result['installed'];installed=True
  # This is a genuinely new SSH connection, not a retained control socket.
  assert invoke(SSH+[t['alias'],'printf GUARD_FRESH_SSH_OK']).strip()=='GUARD_FRESH_SSH_OK'
  invoke(SSH+[t['alias'],'systemctl stop strike-rkn-install-rollback.timer; systemctl is-active strike-rkn-install-rollback.timer >/dev/null && exit 1; exit 0'])
  verify=remote_verify(t)
  if verify['artifact_id']!=result['artifact_id']:raise RuntimeError('artifact_mismatch')
  if verify['containers']!=pre['containers']:raise RuntimeError('container_lifecycle_changed')
  for f,h in verify['file_hashes'].items():
   if hashlib.sha256(pre['before_files'][f].encode()).hexdigest()!=h:raise RuntimeError('foreign_ufw_file_changed')
  proof=json.loads(invoke(SSH+[t['alias'],'python3 -'],(ROOT/'proof_node.py').read_text(),timeout=90));assert proof['ok']
  cover=[]
  for check in t['tls_checks']:
   domain,port,connect_ip=check['domain'],check['port'],check['ip']
   code='import subprocess,json;p=subprocess.run('+repr(['curl','-fsS','--connect-timeout','5','--max-time','12','--resolve',f'{domain}:{port}:'+connect_ip,f'https://{domain}:{port}/','-o','/dev/null','-w','%{http_code}'])+',capture_output=True,text=True);print(json.dumps({"rc":p.returncode,"http":p.stdout}))'
   p=json.loads(invoke(SSH+[t['alias'],'python3 -'],code,timeout=25));assert p=={'rc':0,'http':'200'};cover.append({'port':port,'http':200})
  transports=probes([t]);assert transports['ok'];panel(targets)
  # Verify the exact production set again after the controlled test elements were removed.
  final=remote_verify(t)
  status=invoke(SSH+[t['alias'],"systemctl is-active strike-rkn-install-rollback.timer || true"]).strip();assert status in ['inactive','unknown']
  report={'ok':True,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'node':node,'backup':result['backup'],'fresh_ssh':True,'rollback_timer_cancelled':True,'initial_verify':verify,'controlled_proof':proof,'cover':cover,'transports':transports,'final_verify':final}
  p=ROOT/(node+'-installed.json');p.write_text(json.dumps(report,indent=2));p.chmod(0o600)
  print(json.dumps({'node':node,'installed':True,'counts':final['counts'],'controlled_drop_and_kernel_log':proof['ok'],'cover':cover,'tunnel_routes':transports['route_count'],'containers_unchanged':True,'backup':result['backup']}),flush=True)
 except Exception:
  if installed:
   invoke(SSH+[t['alias'],'python3 '+result['backup']+'/rollback.py rollback'],timeout=120)
  raise
if __name__=='__main__':deploy(sys.argv[1])
