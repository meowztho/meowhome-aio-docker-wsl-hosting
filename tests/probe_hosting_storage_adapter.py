"""Disposable real-kernel test of the internal storage adapter; no provisioning.

Requires WSL root and an explicit Docker Desktop endpoint. Uses existing images,
one bounded scratch filesystem, labelled test containers/volume, and fixed helper
operations. Never reads or changes private MeowHome data.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from tests.probe_customer_block_volume import command, IMAGE
from assets.tools.hosting import HostingStore, ConflictError
from assets.tools.hosting_storage import StorageAdapter, StorageSpec

LABEL = "io.meowhome.storage-adapter-probe"
HELPER = """
import json,pathlib,sys
sys.path.insert(0,'/provider')
from hosting_storage import StorageAdapter,StorageSpec,StorageError,StorageBusyError
operation=sys.argv[1]
if operation not in {'inspect','attach','detach','layout'}: raise SystemExit(2)
try:
    spec=StorageSpec(**json.loads(sys.argv[2]))
    adapter=StorageAdapter(pathlib.Path('/storage'),timeout=1)
    result=(adapter.initialize_layout(spec,int(sys.argv[3]),int(sys.argv[3]),pathlib.Path('/customer'))
            if operation=='layout' else getattr(adapter,operation)(spec))
    print(json.dumps({'ok':True,'result':result}))
except (StorageError,ValueError) as exc:
    print(json.dumps({'ok':False,'error':str(exc),'busy':isinstance(exc,StorageBusyError)}))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if (os.geteuid() or os.environ.get('DOCKER_CONTEXT')
            or not os.environ.get('DOCKER_HOST','').startswith('unix:///mnt/wsl/docker-desktop/')):
        raise SystemExit('Explicit Docker Desktop socket and WSL root required')
    def docker(*parts, **kwargs): return command('docker', *parts, **kwargs)
    info = json.loads(docker('info','--format','{{json .}}').stdout)
    if info['ID'] != args.engine_id or info['Name'] != 'docker-desktop':
        raise SystemExit('Engine mismatch')
    image = docker('image','inspect',IMAGE,'--format','{{.Id}}').stdout.strip()
    if shutil.disk_usage('/var/tmp').free < 256*1024**2:
        raise SystemExit('Insufficient probe space')
    name = 'meowhome-storage-adapter-' + uuid.uuid4().hex[:10]
    base = Path(tempfile.mkdtemp(prefix=name+'-',dir='/var/tmp'))
    data, code = base/'data', base/'code'
    data.mkdir(mode=0o700); code.mkdir(mode=0o700)
    module = Path(__file__).resolve().parents[1]/'assets/tools/hosting_storage.py'
    shutil.copyfile(module, code/'hosting_storage.py')
    store = HostingStore(base/'state/hosting.sqlite')
    store.initialize()
    customer = store.create_customer('Disposable storage customer')
    reserved = store.prepare_customer_storage(customer['id'],64*1024**2,1024,name,1)
    spec = {'resource_id':reserved['storage_id'],'filesystem_uuid':reserved['filesystem_uuid'],
            'size_bytes':reserved['size_bytes'],'inode_limit':reserved['inode_limit']}
    backing = data/(spec['resource_id']+'.ext4')
    containers = set(); volume = None
    receipt = {'scope':'Internal storage-adapter kernel test; no customer provisioning or production acceptance',
               'name':name,'base':str(base),'engine_id':args.engine_id,'image':image,'checks':[],
               'adapter_sha256':hashlib.sha256(module.read_bytes()).hexdigest(),
               'hosting_sha256':hashlib.sha256((module.parent/'hosting.py').read_bytes()).hexdigest(),
               'image_preparation_location':'WSL host root; loop operations use restricted helper containers',
               'probe_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'cleanup_errors':[]}
    def snapshot():
        return sorted(docker('ps','-a','--filter','label=com.docker.compose.project=meowhome',
                             '--format','{{.ID}} {{.Names}} {{.State}}').stdout.splitlines())
    before = snapshot()
    def record(check, passed, **evidence):
        entry = {'name':check,'passed':bool(passed),**evidence}
        receipt['checks'].append(entry); print(json.dumps(entry),flush=True)
        if not passed: raise AssertionError(check)
    def remove_container(container):
        row = json.loads(docker('inspect',container).stdout)[0]
        if row['Config'].get('Labels',{}).get(LABEL) != name:
            raise RuntimeError('Refusing foreign container removal')
        docker('rm','-f',container); containers.remove(container)
    def invoke(operation, expected_spec=None, uid=23001):
        container = name+'-helper-'+uuid.uuid4().hex[:6]
        containers.add(container)
        layout_args = (['--cap-add','CHOWN','--cap-add','FOWNER','--cap-add','FSETID','--cap-add','DAC_READ_SEARCH',
                        '--mount','type=volume,src='+volume+',dst=/customer'] if operation=='layout' else [])
        result = docker('run','--name',container,'--label',LABEL+'='+name,
                        '--network','none','--read-only','--cap-drop','ALL','--cap-add','SYS_ADMIN',
                        '--cap-add','MKNOD','--device','/dev/loop-control:/dev/loop-control:rw',
                        '--device-cgroup-rule','b 7:* rwm','--security-opt','no-new-privileges',
                        '--memory','64m','--cpus','.5','--pids-limit','32',
                        '--mount','type=bind,src='+str(data)+',dst=/storage',
                        '--mount','type=bind,src='+str(code)+',dst=/provider,readonly',
                        *layout_args,image,'python3','-B','-c',HELPER,operation,json.dumps(expected_spec or spec),str(uid))
        remove_container(container)
        return json.loads(result.stdout)
    try:
        repeated_spec = HostingStore(store.path).prepare_customer_storage(customer['id'],64*1024**2,1024,name,1)
        record('registry_retry_keeps_storage_identity',repeated_spec==reserved)
        try:
            store.set_customer_status(customer['id'],'active',1)
            refused=False
        except ConflictError:
            refused=True
        record('storage_definition_does_not_activate_customer',refused and store.list_customers()[0]['status']=='suspended')
        adapter = StorageAdapter(data)
        storage_spec = StorageSpec(**spec)
        adapter.prepare(storage_spec)
        record('image_preallocated_before_use',backing.stat().st_blocks*512>=spec['size_bytes'],
               allocated_bytes=backing.stat().st_blocks*512)
        before_retry = hashlib.sha256(backing.read_bytes()).hexdigest()
        adapter.prepare(storage_spec)
        record('prepared_image_retry_preserves_bytes',hashlib.sha256(backing.read_bytes()).hexdigest()==before_retry)
        # A completed but unpublished staging image models the durable boundary
        # after mkfs and before link. The provider must check it before resuming.
        stage = data/('.'+spec['resource_id']+'.preparing')
        backing.rename(stage)
        adapter.prepare(storage_spec)
        record('complete_staging_recovery_preserves_bytes',not stage.exists() and
               hashlib.sha256(backing.read_bytes()).hexdigest()==before_retry)
        inspected = invoke('inspect')
        record('geometry_and_uuid', inspected['ok'] and inspected['result']['inode_count']==1024, response=inspected)
        wrong = invoke('attach',{**spec,'filesystem_uuid':str(uuid.uuid4())})
        record('foreign_uuid_refused', not wrong['ok'] and not command('losetup','-j',str(backing)).stdout.strip())
        attached = invoke('attach')
        record('attach', attached['ok'], response=attached)
        device = attached['result']
        repeated = invoke('attach')
        mappings = command('losetup','-j',str(backing)).stdout.splitlines()
        record('new_helper_reuses_exact_mapping', repeated['ok'] and repeated['result']==device and len(mappings)==1,
               mapping_count=len(mappings), response=repeated)
        volume = name+'-data'
        docker('volume','create','--label',LABEL+'='+name,'--driver','local',
               '--opt','type=ext4','--opt','device='+device,'--opt','o=nosuid,nodev,noexec',volume)
        layout = invoke('layout')
        record('verified_layout_initialization',layout['ok'] and layout['result']['ready'],response=layout)
        initializer = name+'-layout'; containers.add(initializer)
        initialized = docker('run','--name',initializer,'--label',LABEL+'='+name,'--network','none',
               '--read-only','--cap-drop','ALL','--user','23001:23001',
               '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
               '--mount','type=volume,src='+volume+',dst=/data',image,'python3','-c',
               """import os,pathlib,json
for name in ('web','db'):
    p=pathlib.Path('/data')/name
    (p/'marker').write_text(name)
paths=('web','db','run','run/fpm','run/sql','logs','logs/web','logs/php','logs/db','logs/ftp','ftp-etc','.meowhome-layout.json','.meowhome-ready')
result={}
for name in paths:
    s=(pathlib.Path('/data')/name).stat()
    result[name]=[s.st_uid,s.st_gid,oct(s.st_mode & 0o7777)]
print(json.dumps(result))
""")
        expected_layout = {path:[23001,23001,'0o2770'] for path in
                           ('web','db','run/fpm','run/sql','logs/web','logs/php','logs/db')}
        expected_layout.update({'run':[0,0,'0o755'],'logs':[0,0,'0o755'],'logs/ftp':[0,0,'0o750'],
                                'ftp-etc':[0,0,'0o700'],'.meowhome-layout.json':[0,0,'0o600'],
                                '.meowhome-ready':[0,0,'0o400']})
        observed_layout = json.loads(initialized.stdout)
        record('layout_ownership_modes',observed_layout==expected_layout,observed=observed_layout)
        remove_container(initializer)
        record('ready_layout_retry_validates_without_repair',invoke('layout')==layout)
        wrong_identity = invoke('layout',uid=23002)
        record('layout_rebind_refused',not wrong_identity['ok'],response=wrong_identity)
        compose_path = base/'subpaths.json'
        compose_path.write_text(json.dumps({'services':{'web':{
            'image':image,'network_mode':'none','user':'23001:23001','read_only':True,
            'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],
            'mem_limit':'64m','pids_limit':32,'restart':'no',
            'labels':{LABEL:name},'volumes':[{'type':'volume','source':'data','target':'/data',
                                          'volume':{'subpath':'web','nocopy':True}}]}},
            'volumes':{'data':{'external':True,'name':volume}}}))
        subconsumer = name+'-subpath'; containers.add(subconsumer)
        subresult = docker('compose','-p',name,'-f',str(compose_path),'run','--no-deps','-T',
                           '--name',subconsumer,'web','python3','-c',"""import json,os,pathlib
p=pathlib.Path('/data')
(p/'own').write_text('web-write')
(p/'escape').symlink_to('../db/marker')
denied=False
try: (p/'escape').read_text()
except OSError: denied=True
print(json.dumps({'marker':(p/'marker').read_text(),'write':(p/'own').read_text(),
                  'db_path_absent':not pathlib.Path('/db/marker').exists(),'symlink_denied':denied,
                  'device':os.stat(p).st_dev,'uid':os.stat(p/'own').st_uid}))
""")
        subread = json.loads(subresult.stdout)
        record('compose_volume_subpath_limits_view',subread['marker']=='web' and
               subread['write']=='web-write' and subread['db_path_absent'] and
               subread['symlink_denied'] and subread['uid']==23001,response=subread)
        remove_container(subconsumer)
        consumer = name+'-consumer'; containers.add(consumer)
        docker('run','-d','--name',consumer,'--label',LABEL+'='+name,'--network','none',
               '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','64m',
               '--pids-limit','32','--mount','type=volume,src='+volume+',dst=/data',image,
               'python3','-c',"import pathlib,time; pathlib.Path('/data/marker').write_text('retained'); time.sleep(300)")
        marker = docker('exec',consumer,'python3','-c',"""import pathlib,time
p=pathlib.Path('/data/marker'); deadline=time.monotonic()+5
while time.monotonic()<deadline:
    if p.exists() and p.read_text()=='retained': break
    time.sleep(.02)
print(p.read_text())
""").stdout.strip()
        record('consumer_reads_writes',marker=='retained')
        dbread = json.loads(docker('exec','--user','23001:23001',consumer,'python3','-c',
            "import json,os,pathlib; print(json.dumps({'db':pathlib.Path('/data/db/marker').read_text(),"
            "'web':pathlib.Path('/data/web/own').read_text(),'device':os.stat('/data/db').st_dev}))").stdout)
        record('subdirectories_share_quota_filesystem_without_cross_write',
               dbread['db']=='db' and dbread['web']=='web-write' and dbread['device']==subread['device'],response=dbread)
        pending = invoke('detach')
        record('busy_not_reported_released',not pending['ok'] and backing.exists(),response=pending)
        repeated_busy = invoke('detach')
        record('busy_retry_is_explicit',not repeated_busy['ok'] and repeated_busy['busy'],response=repeated_busy)
        marker = docker('exec',consumer,'python3','-c',"import pathlib; print(pathlib.Path('/data/marker').read_text())").stdout.strip()
        record('busy_data_retained',marker=='retained')
        remove_container(consumer)
        row = json.loads(docker('volume','inspect',volume).stdout)[0]
        assert row.get('Labels',{}).get(LABEL)==name
        docker('volume','rm',volume);volume=None
        released = invoke('detach')
        record('detach_after_consumer_release',released['ok'] and not command('losetup','-j',str(backing)).stdout.strip(),response=released)
        record('repeat_detach_noop',invoke('detach')['ok'])
    except Exception as exc:
        receipt['error']=str(exc)
    finally:
        for container in list(containers):
            try: remove_container(container)
            except Exception as exc: receipt['cleanup_errors'].append(str(exc))
        if volume:
            try:
                row=json.loads(docker('volume','inspect',volume).stdout)[0]
                if row.get('Labels',{}).get(LABEL)!=name: raise RuntimeError('Foreign volume')
                docker('volume','rm',volume);volume=None
            except Exception as exc: receipt['cleanup_errors'].append(str(exc))
        # Independent fixture cleanup if the adapter fails. Only this exact owned
        # backing inode is eligible; no Desktop-private mounts are changed.
        if not containers and not volume and backing.exists():
            for row in command('losetup','-j',str(backing)).stdout.splitlines():
                try: command('losetup','-d',row.split(':',1)[0])
                except Exception as exc: receipt['cleanup_errors'].append(str(exc))
            if command('losetup','-j',str(backing)).stdout.strip():
                receipt['cleanup_errors'].append('Backing file still attached')
            elif not receipt['cleanup_errors']: backing.unlink()
        receipt['live_containers_unchanged']=snapshot()==before
        receipt['passed']=not receipt.get('error') and not receipt['cleanup_errors'] and receipt['live_containers_unchanged']
        args.output.write_text(json.dumps(receipt,indent=2)+'\n')
        (base/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
        print(json.dumps({'passed':receipt['passed'],'output':str(args.output),'cleanup_errors':receipt['cleanup_errors']}))
    return 0 if receipt['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
