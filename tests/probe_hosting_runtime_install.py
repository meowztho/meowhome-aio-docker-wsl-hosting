"""Disposable installed runtime-prepare CLI integration; no application startup.

Requires explicitly pinned Docker Desktop and WSL root. Installs only into a fresh
private scratch directory and builds only its disposable storage helper image.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import uuid

SOURCES = {role: 'meowhome-'+image+':2.9.6-private-stable' for role, image in
           (('web','web'),('php','php'),('db','mariadb'),('ftp','ftp'),('observer','ui'))}
LABEL = 'io.meowhome.runtime-install-probe'
LAYOUT = '''import json,os,pathlib,stat,sys
p=pathlib.Path('/customer');out={}
for name in ('web','db','run','run/fpm','run/sql','logs','logs/web','logs/php','logs/db','logs/ftp','ftp-etc','.meowhome-layout.json','.meowhome-ready','web/'+sys.argv[1]):
 s=(p/name).stat();out[name]=[s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)]
print(json.dumps({'metadata':out,'marker':json.loads((p/'.meowhome-layout.json').read_text()),'ready':(p/'.meowhome-ready').read_text()}))
'''


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id',required=True)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    if (os.geteuid()!=0 or os.environ.get('DOCKER_CONTEXT') or
        not os.environ.get('DOCKER_HOST','').startswith('unix:///mnt/wsl/docker-desktop/')):
        raise SystemExit('WSL root and explicit Docker Desktop endpoint required')
    source=Path(__file__).resolve().parents[1]
    project_name='mh-runtime-install-'+uuid.uuid4().hex[:12]
    env=dict(os.environ,COMPOSE_PROJECT_NAME=project_name,SUDO_UID='1001',SUDO_GID='1001')
    def run(argv,check=True,**kwargs):
        result=subprocess.run(argv,env=env,text=True,capture_output=True,timeout=2000,**kwargs)
        if check and result.returncode: raise RuntimeError('Fixture command refused')
        return result
    def docker(*parts): return run(['docker',*parts]).stdout
    info=json.loads(docker('info','--format','{{json .}}'))
    if info.get('ID')!=args.engine_id or info.get('Name')!='docker-desktop':
        raise SystemExit('Engine mismatch')
    if shutil.disk_usage('/var/tmp').free<1024**3: raise SystemExit('Insufficient scratch space')
    images={role:docker('image','inspect',tag,'--format','{{.Id}}').strip() for role,tag in SOURCES.items()}
    project=Path(tempfile.mkdtemp(prefix=project_name+'-',dir='/var/tmp'));project.chmod(0o700)
    def snapshot():
        ids=docker('ps','-aq','--filter','label=com.docker.compose.project=meowhome').split()
        return [json.loads(docker('inspect','--format',
            '{"id":{{json .Id}},"name":{{json .Name}},"state":{{json .State.Status}},'
            '"image":{{json .Image}},"mounts":{{json .Mounts}},"started":{{json .State.StartedAt}}}',i)) for i in sorted(ids)]
    before=snapshot()
    receipt={'scope':__doc__,'project':str(project),'project_name':project_name,
        'engine':{'ID':info['ID'],'Name':info['Name']},'private_before':before,
        'images':{r:{'source':SOURCES[r],'id':v} for r,v in images.items()},
        'checks':[],'cleanup_errors':[],'retained_private_fixture':True,'source_sha256':{}}
    for name in ('init-meowhome.sh','assets/root/docker-compose.yml','assets/tools/meowhome.py',
        'assets/tools/hosting.py','assets/tools/hosting_storage.py','assets/tools/hosting_provision.py',
        'assets/tools/hosting_runtime.py','assets/tools/hosting_runtime_files.py',
        'assets/tools/hosting_preflight.py','meowhome-storage/Dockerfile','meowhome-storage/helper.py',
        'tests/probe_hosting_runtime_install.py'):
        receipt['source_sha256'][name]=hashlib.sha256((source/name).read_bytes()).hexdigest()
    phase='install';definition=None;volume=None;observer=None;backing=None;guard_spec=None;stopped_reference=None
    def record(name,passed,**evidence):
        row={'name':name,'passed':bool(passed),**evidence};receipt['checks'].append(row)
        print(json.dumps(row),flush=True)
        if not passed: raise RuntimeError('Fixture check failed')
    cli=['python3',str(project/'tools/meowhome.py'),'--project',str(project),'hosting']
    def invoke(*parts):return json.loads(run(cli+list(parts)).stdout)
    def storage_helper(operation,spec):
        raw=run(['docker','compose','-f',str(project/'docker-compose.yml'),
            '--project-directory',str(project),'run','--rm','--no-deps','-T','storage',operation],
            input=json.dumps(spec)).stdout
        response=json.loads(raw.rstrip().splitlines()[-1])
        if response.get('ok') is not True:raise RuntimeError('Installed fixture helper refused')
        return response['result']
    def volume_record():return json.loads(docker('volume','inspect',volume))[0]
    def remove_owned_volume():
        row=volume_record()
        expected={'io.meowhome.storage':definition['storage_id'],
                  'io.meowhome.project':hashlib.sha256(str(project).encode()).hexdigest()}
        if (row.get('Labels')!=expected or row.get('Driver')!='local' or
            docker('ps','-aq','--filter','volume='+volume).strip()):
            raise RuntimeError('Fixture volume identity or references differ')
        docker('volume','rm',volume)
    def web_marker(write=False):
        nonlocal observer
        observer=project_name+'-web-marker'
        code=("import pathlib,sys;(pathlib.Path('/web')/sys.argv[1]/'recovery-marker').write_text('synthetic-runtime-recovery')" if write else
              "import pathlib,sys;print((pathlib.Path('/web')/sys.argv[1]/'recovery-marker').read_text())")
        result=docker('run','--pull','never','--name',observer,'--label',LABEL+'='+project_name,
            '--network','none','--read-only','--cap-drop','ALL','--user',f'{uid}:{uid}',
            '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
            '--mount','type=volume,src='+volume+',dst=/web,volume-subpath=web'+('' if write else ',readonly'),
            images['observer'],'python3','-c',code,site['id'])
        docker('rm',observer);observer=None
        return result.strip()
    def fingerprint(paths):
        # Hashes include fixture secrets only in memory; receipt gets equality only.
        out={}
        for root in paths:
            if not root.exists():continue
            for path in [root,*sorted(root.rglob('*'))] if root.is_dir() else [root]:
                s=path.lstat()
                out[str(path.relative_to(project))]=(s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),
                    s.st_ino,s.st_mtime_ns,hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
        return out
    try:
        # Fresh installer credentials are discarded; no output is exposed.
        run(['bash',str(source/'init-meowhome.sh'),str(project)])
        project.chmod(0o700)
        initial_env=(project/'.env').read_text()
        values={'MEOWHOME_HOST_PROJECT_DIR':str(project),'MEOWHOME_HOSTING_MODE':'multi',
                'MEOWHOME_ENGINE_ID':args.engine_id,'MEOWHOME_CUSTOMER_DOMAINS_ENABLED':'1',
                'MEOWHOME_CUSTOMER_UID_MIN':'23000','MEOWHOME_CUSTOMER_UID_MAX':'23099',
                'PUID':'1001','PGID':'1001'}
        values.update({'MEOWHOME_CUSTOMER_'+r.upper()+'_IMAGE':images[r] for r in ('web','php','db','ftp')})
        def write_env():
            preserved=[line for line in initial_env.splitlines() if line.partition('=')[0] not in values]
            (project/'.env').write_text('\n'.join(preserved)+'\n'+''.join(k+'='+v+'\n' for k,v in values.items()))
            (project/'.env').chmod(0o600)
        write_env()
        (project/'apache/vhosts').mkdir(parents=True,exist_ok=True)
        # Fresh installer may seed example vhosts; delete only those in this fixture.
        for path in (project/'apache/vhosts').iterdir():
            if path.is_file():path.unlink()
        invoke('init','--json')
        customer=invoke('create','Runtime install fixture','--json')
        definition=invoke('storage-reserve',customer['id'],'--size-mib','64','--inodes','1024',
            '--request-id',project_name+'-storage','--revision','1','--json')
        site=invoke('site-create',customer['id'],'a.runtime.test','--json')
        prepare=['runtime-prepare',customer['id'],'--request-id',project_name+'-runtime','--revision','1','--json']
        phase='wrong_engine'
        values['MEOWHOME_ENGINE_ID']='wrong-engine-runtime-fixture';write_env()
        refused=run(cli+prepare,check=False)
        record('wrong_engine_before_physical_or_identity',refused.returncode!=0 and
            not (project/'.hosting-storage').exists() and not (project/'.hosting-runtime').exists() and
            run(cli+['runtime',customer['id'],'--json'],check=False).returncode!=0)
        values['MEOWHOME_ENGINE_ID']=args.engine_id;write_env()
        phase='first_prepare'
        first=invoke(*prepare)
        identity=invoke('runtime',customer['id'],'--json');uid=identity['uid']
        record('CLI_reserves_isolated_v2',identity.get('profile_id')=='isolated-v2' and identity['gid']==uid)
        volume='meowhome-'+definition['storage_id']
        backing=project/'.hosting-storage'/(definition['storage_id']+'.ext4')
        record('prepared_suspended_without_services',first.get('prepared') is True and
            first.get('services_started') is False and first.get('customer_status')=='suspended' and
            first.get('storage_id')==definition['storage_id'] and first.get('volume')==volume and
            invoke('list','--json')==[customer],result=first)
        config=project/'.hosting-runtime'/customer['id']
        metadata={}
        for path in [project/'.hosting-runtime',config,config/'secrets',*sorted(p for p in config.rglob('*') if p.is_file())]:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            try:s=os.fstat(fd)
            finally:os.close(fd)
            secret=path.parent==config/'secrets'
            expected_mode=0o700 if path.is_dir() else (0o400 if secret else (0o644 if path.suffix=='.conf' else 0o600))
            expected_uid=uid if secret else 0
            metadata[str(path.relative_to(config.parent))]=[s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)]
            record('protected_metadata_'+path.name,s.st_uid==expected_uid and s.st_gid==expected_uid and
                stat.S_IMODE(s.st_mode)==expected_mode and (path.is_dir() or s.st_nlink==1))
        receipt['configuration_metadata']=metadata
        observer=project_name+'-layout-observer'
        raw=docker('run','--pull','never','--name',observer,'--label',LABEL+'='+project_name,
            '--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
            '--mount','type=volume,src='+volume+',dst=/customer,readonly',images['observer'],
            'python3','-c',LAYOUT,site['id'])
        observed=json.loads(raw)
        expected={name:[uid,uid,0o2770] for name in ('db','run/fpm','run/sql','logs/web','logs/php','logs/db')}
        expected.update({'web':[0,0,0o755],'web/'+site['id']:[0,uid,0o2770],'run':[0,0,0o755],'logs':[0,0,0o755],'logs/ftp':[0,0,0o750],
            'ftp-etc':[0,0,0o700],'.meowhome-layout.json':[0,0,0o600],'.meowhome-ready':[0,0,0o400]})
        record('actual_layout_ownership_modes',observed['metadata']==expected,observed=observed)
        record('actual_layout_identity_and_ready',observed['marker']=={
            'resource_id':definition['storage_id'],'filesystem_uuid':definition['filesystem_uuid'],
            'uid':uid,'gid':uid,'profile':'isolated-v2'} and observed['ready']=='')
        docker('rm',observer);observer=None
        def immutable():return fingerprint([config,project/'.hosting-storage'])
        initial_config=fingerprint([config])
        backing_identity=(backing.stat().st_dev,backing.stat().st_ino,backing.stat().st_size)
        phase='retry'
        second=invoke(*prepare)
        record('retry_preserves_all_files_and_secrets',first==second and fingerprint([config])==initial_config and
            (backing.stat().st_dev,backing.stat().st_ino,backing.stat().st_size)==backing_identity and
            invoke('storage',customer['id'],'--json')==definition and invoke('runtime',customer['id'],'--json')==identity)
        initial=immutable()
        phase='reserved_uid_collision'
        values['PUID']=str(uid);write_env()
        refused=run(cli+prepare,check=False)
        record('reserved_uid_collision_refused_unchanged',refused.returncode!=0 and immutable()==initial)
        values['PUID']='1001';write_env()
        phase='published_config_drift'
        path=config/'compose.json';original=path.read_bytes()
        try:
            path.write_bytes(b'{malformed fixture json\n');drift=immutable()
            refused=run(cli+prepare,check=False)
            record('malformed_published_config_refused_unchanged',refused.returncode!=0 and immutable()==drift)
        finally:
            # Restore only the exact fixture file contents that this probe modified.
            path.write_bytes(original)
        record('restored_fixture_retry',invoke(*prepare)==first)
        phase='recover_existing'
        spec={'resource_id':definition['storage_id'],'filesystem_uuid':definition['filesystem_uuid'],
              'size_bytes':definition['size_bytes'],'inode_limit':definition['inode_limit']}
        web_marker(write=True)
        phase='protected_site_root'
        observer=project_name+'-site-boundary'
        attack_code="""import errno,json,pathlib,sys
root=pathlib.Path('/web');site=root/sys.argv[1];out={}
try:
 site.rename(root/'renamed-site');out['rename_denied']=False
 (root/'renamed-site').rename(site)
except OSError as e:out['rename_denied']=e.errno in (errno.EACCES,errno.EPERM)
try:
 (root/'top-symlink').symlink_to(sys.argv[1]);out['top_symlink_denied']=False
 (root/'top-symlink').unlink()
except OSError as e:out['top_symlink_denied']=e.errno in (errno.EACCES,errno.EPERM)
(site/'own-write').write_text('own-site-write')
out['own_write']=(site/'own-write').read_text()=='own-site-write'
out['recovery_marker']=(site/'recovery-marker').read_text()
print(json.dumps(out))
"""
        attack=json.loads(docker('run','--pull','never','--name',observer,'--label',LABEL+'='+project_name,
            '--network','none','--read-only','--cap-drop','ALL','--user',f'{uid}:{uid}',
            '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
            '--mount','type=volume,src='+volume+',dst=/web,volume-subpath=web',images['observer'],
            'python3','-c',attack_code,site['id']))
        docker('rm',observer);observer=None
        record('customer_cannot_replace_registered_site_root',attack=={
            'rename_denied':True,'top_symlink_denied':True,'own_write':True,
            'recovery_marker':'synthetic-runtime-recovery'},observed=attack,uid=uid,gid=uid)
        phase='recover_existing'
        recovery_config=fingerprint([config])
        original_volume=volume_record()
        recovered=invoke('runtime-recover',customer['id'],'--json')
        record('existing_volume_recovery_stays_inactive',recovered.get('recovered') is True and
            recovered.get('services_started') is False and recovered.get('customer_status')=='suspended' and
            volume_record()==original_volume and fingerprint([config])==recovery_config and
            web_marker()=='synthetic-runtime-recovery')
        phase='recover_stopped_reference'
        stopped_reference=project_name+'-stopped-reference'
        docker('create','--name',stopped_reference,'--label',LABEL+'='+project_name,
            '--label','com.docker.compose.project='+project_name,'--network','none','--read-only',
            '--cap-drop','ALL','--mount','type=volume,src='+volume+',dst=/customer,readonly',
            images['observer'],'python3','-c','pass')
        refused=run(cli+['runtime-recover',customer['id'],'--json'],check=False)
        record('stopped_reference_blocks_recovery_without_volume_change',refused.returncode!=0 and
            volume_record()==original_volume and fingerprint([config])==recovery_config)
        docker('rm',stopped_reference);stopped_reference=None
        phase='changed_loop_fixture'
        old_device=original_volume['Options']['device']
        remove_owned_volume()
        storage_helper('detach',spec)
        guard_spec={'resource_id':uuid.uuid4().hex,'filesystem_uuid':str(uuid.uuid4()),
                    'size_bytes':64*1024**2,'inode_limit':1024}
        # Use the installed provider to prepare only this random fixture guard.
        run(['python3','-c',
            "import json,pathlib,sys;sys.path.insert(0,sys.argv[1]);from hosting_storage import StorageAdapter,StorageSpec;StorageAdapter(pathlib.Path(sys.argv[2])).prepare(StorageSpec(**json.loads(sys.argv[3])))",
            str(project/'tools'),str(project/'.hosting-storage'),json.dumps(guard_spec)])
        guard_device=storage_helper('attach',guard_spec)
        record('guard_claims_previous_loop',guard_device==old_device,old_device=old_device,guard_device=guard_device)
        new_device=storage_helper('attach',spec)
        record('customer_attaches_different_loop',new_device!=old_device,new_device=new_device)
        # This stale metadata points to the guard. Never mount it before recovery.
        command=['volume','create','--driver','local']
        for key,value in original_volume['Labels'].items():command+=['--label',key+'='+value]
        for key,value in original_volume['Options'].items():command+=['--opt',key+'='+value]
        docker(*command,volume)
        stale_volume=volume_record()
        guard_path=project/'.hosting-storage'/(guard_spec['resource_id']+'.ext4')
        guard_hash=hashlib.sha256(guard_path.read_bytes()).hexdigest()
        phase='prepare_stale_volume_refused'
        refused=run(cli+prepare,check=False)
        record('normal_prepare_refuses_stale_volume',refused.returncode!=0 and
            volume_record()==stale_volume and fingerprint([config])==recovery_config and
            hashlib.sha256(guard_path.read_bytes()).hexdigest()==guard_hash)
        phase='recover_changed_loop'
        recovered=invoke('runtime-recover',customer['id'],'--json')
        fixed=volume_record()
        expected_options={**original_volume['Options'],'device':new_device}
        record('recovery_rebinds_only_verified_customer_device',recovered.get('recovered') is True and
            fixed['Labels']==original_volume['Labels'] and fixed['Options']==expected_options and
            fixed['Driver']=='local' and fingerprint([config])==recovery_config and
            hashlib.sha256(guard_path.read_bytes()).hexdigest()==guard_hash and
            web_marker()=='synthetic-runtime-recovery' and invoke('list','--json')==[customer],
            old_device=old_device,new_device=new_device)
        phase='recover_repeat'
        repeated=invoke('runtime-recover',customer['id'],'--json')
        record('recovery_retry_stable',repeated==recovered and volume_record()==fixed and
            fingerprint([config])==recovery_config and web_marker()=='synthetic-runtime-recovery' and
            hashlib.sha256(guard_path.read_bytes()).hexdigest()==guard_hash)
        record('no_application_containers_started',not docker('ps','-aq','--filter',
            'label=com.docker.compose.project='+project_name).strip())
        receipt['helper_image_id']=docker('image','inspect',project_name+'-storage','--format','{{.Id}}').strip()
    except Exception as exc:
        receipt['error']={'phase':phase,'type':type(exc).__name__,'message':'Installed runtime fixture failed'}
    finally:
        phase='cleanup'
        try:
            if stopped_reference:
                row=json.loads(docker('inspect',stopped_reference))[0]
                labels=row['Config'].get('Labels') or {}
                if labels.get(LABEL)!=project_name or labels.get('com.docker.compose.project')!=project_name:
                    raise RuntimeError('Foreign stopped fixture reference')
                docker('rm','-f',stopped_reference)
            if observer:
                row=json.loads(docker('inspect',observer))[0]
                if (row['Config'].get('Labels') or {}).get(LABEL)!=project_name:raise RuntimeError('Foreign observer')
                docker('rm','-f',observer)
            for container in docker('ps','-aq','--filter','label=com.docker.compose.project='+project_name).split():
                row=json.loads(docker('inspect',container))[0];labels=row['Config'].get('Labels') or {}
                if labels.get('com.docker.compose.project')!=project_name or labels.get('com.docker.compose.service')!='storage':
                    raise RuntimeError('Foreign fixture container')
                docker('rm','-f',container)
            if definition:
                volume='meowhome-'+definition['storage_id']
                existing=run(['docker','volume','inspect',volume],check=False)
                if existing.returncode==0:
                    row=json.loads(existing.stdout)[0]
                    expected={'io.meowhome.storage':definition['storage_id'],
                              'io.meowhome.project':hashlib.sha256(str(project).encode()).hexdigest()}
                    if row.get('Labels')!=expected or docker('ps','-aq','--filter','volume='+volume).strip():
                        raise RuntimeError('Volume identity or references differ')
                    docker('volume','rm',volume)
                backing=project/'.hosting-storage'/(definition['storage_id']+'.ext4')
                if backing.exists():
                    spec={'resource_id':definition['storage_id'],'filesystem_uuid':definition['filesystem_uuid'],
                          'size_bytes':definition['size_bytes'],'inode_limit':definition['inode_limit']}
                    raw=run(['docker','compose','-f',str(project/'docker-compose.yml'),
                        '--project-directory',str(project),'run','--rm','--no-deps','-T','storage','detach'],
                        input=json.dumps(spec)).stdout
                    if not json.loads(raw.rstrip().splitlines()[-1]).get('ok'):raise RuntimeError('Detach refused')
                    if run(['losetup','-j',str(backing)]).stdout.strip():raise RuntimeError('Backing still referenced')
                    backing.unlink()
            if guard_spec:
                guard_path=project/'.hosting-storage'/(guard_spec['resource_id']+'.ext4')
                if guard_path.exists():
                    storage_helper('detach',guard_spec)
                    if run(['losetup','-j',str(guard_path)]).stdout.strip():raise RuntimeError('Guard still referenced')
                    guard_path.unlink()
            image=project_name+'-storage'
            if run(['docker','image','inspect',image],check=False).returncode==0:docker('image','rm',image)
        except Exception as exc:
            receipt['cleanup_errors'].append({'phase':phase,'type':type(exc).__name__,'message':'Fixture cleanup incomplete'})
        try:
            receipt['private_after']=snapshot();receipt['private_unchanged']=receipt['private_after']==before
        except Exception:receipt['private_unchanged']=False
        receipt['passed']=not receipt.get('error') and not receipt['cleanup_errors'] and receipt['private_unchanged']
        text=json.dumps(receipt,indent=2)+'\n';args.output.write_text(text);(project/'runtime-install-receipt.json').write_text(text)
        print(json.dumps({'passed':receipt['passed'],'output':str(args.output),'cleanup_errors':receipt['cleanup_errors']}))
    return 0 if receipt['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
