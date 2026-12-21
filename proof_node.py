#!/usr/bin/python3
"""Controlled TEST-NET ingress proof, immediately undoing all test state."""
import datetime,ipaddress,json,os,pathlib,re,subprocess,time
os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
def run(args,check=True):
 p=subprocess.run(args,capture_output=True,text=True,timeout=25)
 if check and p.returncode:raise RuntimeError('command_'+args[0]+'_exit_'+str(p.returncode))
 return p
ns='strike-rkn-proof';host='srkn-proof-h';peer='srkn-proof-n';results={};started=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC');added=[]
if ns in run(['ip','netns','list']).stdout or host in run(['ip','-o','link']).stdout:raise RuntimeError('test_name_conflict')
try:
 run(['ip','netns','add',ns]);run(['ip','link','add',host,'type','veth','peer','name',peer]);run(['ip','link','set',peer,'netns',ns]);run(['ip','link','set',host,'up']);run(['ip','netns','exec',ns,'ip','link','set','lo','up']);run(['ip','netns','exec',ns,'ip','link','set',peer,'up'])
 for family,addr_h,addr_n,netmask,tool,flag in [(4,'192.0.2.253','192.0.2.254','30','iptables','-4'),(6,'2001:db8:5354::1','2001:db8:5354::2','64','ip6tables','-6')]:
  before=run([tool,'-nvxL','STRIKE-RKN']).stdout
  if family==6:
   run(['sysctl','-w',f'net.ipv6.conf.{host}.disable_ipv6=0']);run(['ip','netns','exec',ns,'sysctl','-w',f'net.ipv6.conf.{peer}.disable_ipv6=0'])
  run(['ip',flag,'addr','add',addr_h+'/'+netmask,'dev',host]);run(['ip','netns','exec',ns,'ip',flag,'addr','add',addr_n+'/'+netmask,'dev',peer]);time.sleep(2 if family==6 else .1)
  entry=addr_n+('/32'if family==4 else'/128');name='strike-rkn-v'+str(family);run(['ipset','add',name,entry]);added.append((name,entry))
  url='http://'+(addr_h if family==4 else'['+addr_h+']')+':80/'
  p=run(['ip','netns','exec',ns,'curl',flag,'--noproxy','*','--connect-timeout','2','--max-time','3','-sS','-o','/dev/null',url],check=False)
  after=run([tool,'-nvxL','STRIKE-RKN']).stdout
  def dropped(text):return sum(int(line.split()[0])for line in text.splitlines()if len(line.split())>2 and line.split()[2]=='DROP')
  assert p.returncode==28 and dropped(after)>dropped(before),'drop_proof'
  results[str(family)]={'timeout_proves_drop':True,'drop_packets_delta':dropped(after)-dropped(before)}
  if json.loads(pathlib.Path('/etc/strike-rkn/policy.json').read_text())['udp']:
   packet='import socket;s=socket.socket(socket.AF_INET'+('6'if family==6 else'')+',socket.SOCK_DGRAM);s.sendto(b"strike-guard-proof",('+repr(addr_h)+',443))'
   run(['ip','netns','exec',ns,'python3','-c',packet]);time.sleep(.2)
   udp_after=run([tool,'-nvxL','STRIKE-RKN']).stdout
   assert dropped(udp_after)>dropped(after),'udp_drop_proof'
   results[str(family)]['udp_drop_packets_delta']=dropped(udp_after)-dropped(after)
  run(['ipset','del',name,entry]);added.remove((name,entry))
 time.sleep(1)
 text=run(['journalctl','-k','--since',started,'--no-pager','-o','cat','--grep','STRIKE-RKN[46] DROP']).stdout
 for f,source in [(4,'192.0.2.254'),(6,'2001:db8:5354::2')]:
  rows=[line for line in text.splitlines()if f'STRIKE-RKN{f} DROP 'in line and any(ipaddress.ip_address(value)==ipaddress.ip_address(source)for value in re.findall(r'\bSRC=(\S+)',line))]
  assert rows,'kernel_log_proof';results[str(f)]['kernel_event_observed']=True
  if 'udp_drop_packets_delta'in results[str(f)]:
   assert any('PROTO=UDP'in line and'DPT=443'in line for line in rows),'udp_kernel_log_proof'
   results[str(f)]['udp_kernel_event_observed']=True
finally:
 for name,entry in added:run(['ipset','del',name,entry],check=False)
 run(['ip','link','del',host],check=False);run(['ip','netns','del',ns],check=False)
check=json.loads(run(['python3','/usr/local/libexec/strike-rkn-apply','verify']).stdout)
assert ns not in run(['ip','netns','list']).stdout and host not in run(['ip','-o','link']).stdout
print(json.dumps({'ok':True,'families':results,'test_state_removed':True,'original_artifact_restored':check['ok']}))
