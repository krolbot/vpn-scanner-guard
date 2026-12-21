"""Data-only scanner-list validation shared by controller and nodes."""
import base64, hashlib, ipaddress, json, re
REPOSITORY='C24Be/AS_Network_List'
PATHS={4:'blacklists/blacklist-v4.txt',6:'blacklists/blacklist-v6.txt'}
MAX_DOWNLOAD=8*1024*1024
MAX_ENTRIES=65536
MIN_COUNT={4:100,6:1}
MIN_PREFIX={4:8,6:16}
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def parse_list(body,family):
 if len(body)>MAX_DOWNLOAD:raise ValueError('source_size')
 values=[]
 for line in body.decode('utf-8-sig').splitlines():
  line=line.split('#',1)[0].strip()
  if not line:continue
  n=ipaddress.ip_network(line,strict=True)
  if n.version!=family or n.prefixlen<MIN_PREFIX[family] or not n.is_global:raise ValueError('source_network')
  values.append(n)
  if len(values)>MAX_ENTRIES:raise ValueError('source_count')
 values=sorted(ipaddress.collapse_addresses(values),key=lambda n:(int(n.network_address),n.prefixlen))
 if not MIN_COUNT[family]<=len(values)<=MAX_ENTRIES:raise ValueError('normalized_count')
 return [str(n)for n in values]
def reject_overlap(lists,protected):
 ps=[ipaddress.ip_network(x,strict=True)for x in protected]
 if not ps:raise ValueError('empty_protected_inventory')
 for family in (4,6):
  for value in lists[str(family)]:
   n=ipaddress.ip_network(value)
   if any(n.version==p.version and n.overlaps(p)for p in ps):raise ValueError('protected_overlap')
def validate(data,previous=None):
 if set(data)!= {'format','source','lists','protected','protected_hash','artifact_id'} or data['format']!=1:raise ValueError('artifact_schema')
 source=data['source']
 if source['repository']!=REPOSITORY or not re.fullmatch('[0-9a-f]{40}',source['revision']):raise ValueError('source_identity')
 for family in (4,6):
  key=str(family);meta=source['files'][key]
  if meta['path']!=PATHS[family]or not re.fullmatch('[0-9a-f]{64}',meta['sha256']):raise ValueError('source_path_or_hash')
  raw=base64.b64decode(meta['body_b64'],validate=True)
  if hashlib.sha256(raw).hexdigest()!=meta['sha256']:raise ValueError('source_content_hash')
  normalized=parse_list(raw,family)
  if normalized!=data['lists'][key]or meta['count']!=len(normalized):raise ValueError('normalized_identity')
  if previous:
   if previous['protected_hash']!=data['protected_hash']:raise ValueError('protected_inventory_change')
   old=len(previous['lists'][key]);new=len(normalized)
   if not old/2<=new<=old*2:raise ValueError('source_delta_ipv'+key)
 if digest(data['protected'])!=data['protected_hash']:raise ValueError('protected_hash')
 reject_overlap(data['lists'],data['protected'])
 without={k:v for k,v in data.items()if k!='artifact_id'}
 if digest(without)!=data['artifact_id']:raise ValueError('artifact_hash')
 return data
