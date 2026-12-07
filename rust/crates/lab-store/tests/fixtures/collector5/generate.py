"""Synthetic Python/Rust conformance packets. No owner-local/live metadata."""
import base64,copy,json,sys,time
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[6]
sys.path.insert(0,str(ROOT/'tests'))
import test_fixed_tiny_collector_v4 as c
import test_fixed_tiny_worker_resources_v1 as f
HERE=Path(__file__).resolve().parent
base=json.loads((HERE.parent/'collector4/generated-packet.json').read_bytes())
manager=json.loads(base64.b64decode(base['response']['originals']['worker_service_original']['body_base64']))['manager_first']

def make(missing=False,optional_admin=False):
 with ExitStack() as stack:
  f.mocked(stack,missing_kernel=missing)
  if optional_admin:
   rows={unit:f.values(unit,100+i) for i,unit in enumerate(f.r.ROLES.values())}
   rows[f.r.ROLES['administrative_competitor']].update(ActiveState='inactive',SubState='dead',MainPID='0',ExecMainPID='0',ControlGroup='')
   stack.enter_context(patch.object(f.r,'_run',side_effect=[(0,f.properties(rows)),(0,f.properties(rows))]))
  stack.enter_context(patch.object(f.shared,'_manager',return_value=manager))
  stack.enter_context(patch.object(f.r,'_engine_socket',return_value=c.old.stamp(123,0,0o140660)))
  def proc(row,root,stack,end):
   raw=f.process_raw(int(row['MainPID']),row['ControlGroup']);identity=f.r.parse_process(raw,int(row['MainPID']),row['ControlGroup'])
   identity.update(invocation_id=row['InvocationID'],executable=c.old.stamp(789,128),namespaces={k:{'device':8,'inode':99+i} for i,k in enumerate(f.r.NAMESPACES)})
   return {'first':raw,'identity':identity}
  stack.enter_context(patch.object(f.r,'_process',side_effect=proc))
  host={'raw':{'meminfo':f.meminfo(),'online':b'0-3\n','boot_id':(base['response']['boot_id']+'\n').encode()},'memory':f.r.parse_meminfo(f.meminfo()),'online_cpu_ids':[0,1,2,3],'boot_id':base['response']['boot_id']}
  stack.enter_context(patch.object(f.r,'_host',side_effect=[host,copy.deepcopy(host)]))
  out=f.r.inspect(time.monotonic()+5)
 report=copy.deepcopy(out.projection);report.update(started_monotonic_ns=2,completed_monotonic_ns=3)
 packet=copy.deepcopy(base);r=packet['response'];r.update(schema_version=5,profile='fixed_tiny_preactivation_response_v5')
 packet['client'].update(schema_version=5,profile='fixed_tiny_collector_client_v5')
 with c.runtime() as(runtime,_,_):
  runtime.publish_pair(r['originals'],('host_resources_original','host_resources_inspection'),out.private_original,report)
  r['findings']['host_resources']=runtime.legacy.finding('unavailable' if missing else 'matched','host_resources_partial' if missing else 'host_resources_observed','host_resources_original','host_resources_inspection')
  runtime.contract.resource_pair(out.private_original,report,(r['started_monotonic_ns'],r['completed_monotonic_ns']))
 return packet
for name,missing,optional in [('observed',False,False),('partial',True,False),('optional-admin-stopped',False,True)]:
 packet=make(missing,optional);(HERE/(name+'.json')).write_bytes(c.p.canonical(packet))
print('Generated three synthetic conformance packets; no live calls.')
