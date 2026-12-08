"""Disposable systemd mount/Compose lifecycle proof, not a production adapter.

Run as WSL root with explicit Desktop DOCKER_HOST and --engine-id. Only uniquely
named /run/systemd/system units and two 64 MiB synthetic filesystems are used.
No units are enabled, no host/WSL restart or existing-service mutation occurs.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

from probe_customer_platform import Probe, command, LABEL, PYTHON_IMAGE


RUNTIME = r"""
import http.server,json,os,sys
expected=json.loads(sys.argv[1])
s=os.statvfs('/data')
if s.f_blocks*s.f_frsize!=expected['bytes'] or s.f_files!=expected['inodes']:
    print('BOUNDED_FILESYSTEM_REQUIRED',flush=True); raise SystemExit(78)
if open('/data/marker').read()!=expected['marker']:
    print('WRONG_DATA_IDENTITY',flush=True); raise SystemExit(78)
with open('/data/starts','a') as stream: stream.write('start\n')
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(open('/data/marker','rb').read())
    def log_message(self,*args): pass
http.server.HTTPServer(('127.0.0.1',8080),Handler).serve_forever()
"""


def compose_args(spec):
    return ['docker','compose','--project-name',spec['name'],'--file',spec['compose']]


def registered_views(spec):
    paths=[Path(p) for p in json.loads(Path(spec['views']).read_text())]
    base=Path(spec['spec_file']).parent
    for path in paths:
        if path.parent!=base or not path.name.startswith(spec['name']+'-view-') or path.is_symlink():
            raise RuntimeError('Unexpected registered test view')
    return paths


def worker(spec_path, action):
    """Test-only unit entry point; no installed command/API or customer inputs."""
    spec=json.loads(spec_path.read_text())
    result_path=Path(spec['worker_result']+'.'+action)
    try:
        info=json.loads(command('docker','info','--format','{{json .}}').stdout)
        if info['ID']!=spec['engine_id'] or info['Name']!='docker-desktop':
            raise RuntimeError('Unexpected Docker engine')
        if action=='start':
            image=Path(spec['image'])
            if image.is_symlink() or image.stat().st_size!=64*1024**2:
                raise RuntimeError('Unexpected backing image')
            mounts=json.loads(command('findmnt','--json','--mountpoint',spec['mount'],
                                     '-o','TARGET,SOURCE,FSTYPE,OPTIONS,UUID').stdout)['filesystems']
            if len(mounts)!=1:
                raise RuntimeError('Exact data mount required')
            mount=mounts[0]
            loops=json.loads(command('losetup','--json','--list','--output','NAME,BACK-FILE').stdout)['loopdevices']
            if (mount['target']!=spec['mount'] or mount['fstype']!='ext4'
                    or mount['uuid']!=spec['uuid']
                    or not {'rw','nosuid','nodev','noexec'}<=set(mount['options'].split(','))
                    or not any(x['name']==mount['source'] and x['back-file']==str(image) for x in loops)):
                raise RuntimeError('Wrong data filesystem identity or mount options')
            stats=os.statvfs(spec['mount'])
            if stats.f_blocks*stats.f_frsize!=spec['bytes'] or stats.f_files!=spec['inodes']:
                raise RuntimeError('Unexpected filesystem boundary')
            # A fresh host bind path avoids reusing a stale Desktop export.
            # Register before mounting so interruption cannot hide this resource.
            views=registered_views(spec)
            view=Path(tempfile.mkdtemp(prefix=spec['name']+'-view-',dir=spec_path.parent))
            registry=Path(spec['views']); temporary=registry.with_suffix('.tmp')
            temporary.write_text(json.dumps([str(p) for p in views+[view]]))
            temporary.replace(registry)
            command('mount','--bind',spec['mount'],str(view))
            config=json.loads(Path(spec['compose']).read_text())
            config['services']['runtime']['volumes'][0]['source']=str(view)
            Path(spec['compose']).write_text(json.dumps(config))
            args=compose_args(spec)+['up','--force-recreate','--no-build','--pull','never',
                                    '--abort-on-container-exit','--exit-code-from','runtime']
        else:
            command(*compose_args(spec),'down','--timeout','5')
            for view in registered_views(spec):
                if not view.is_mount(): continue
                actual=command('findmnt','-rn','--mountpoint',str(view),'-o','UUID').stdout.strip()
                if actual!=spec['uuid']: raise RuntimeError('Wrong test view filesystem')
                command('umount',str(view))
            result_path.write_text(json.dumps({'action':action,'validated':True})+'\n')
            return 0
        result_path.write_text(json.dumps({'action':action,'validated':True})+'\n')
        os.execvp(args[0],args)
    except Exception as exc:
        result_path.write_text(json.dumps({'action':action,'validated':False,'error':str(exc)})+'\n')
        print(str(exc),file=sys.stderr)
        return 78


class LifecycleProbe(Probe):
    def __init__(self, engine_id):
        super().__init__(engine_id)
        self.units={}
        self.specs={}

    def preflight(self):
        super().preflight()
        if Path('/proc/1/comm').read_text().strip()!='systemd':
            raise RuntimeError('This experiment requires systemd as WSL PID 1')
        if os.readlink('/proc/self/ns/mnt')!=os.readlink('/proc/1/ns/mnt'):
            raise RuntimeError('Probe and systemd must share the mount namespace')
        self.results['scope']='B0 isolated systemd/Compose ordering and failure recovery; no boot or production acceptance'
        self.results['observations']['source_hashes']={
            path.name:hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (Path(__file__),Path(__file__).with_name('probe_customer_platform.py'))}
        self.results['observations']['systemd_version']=command('systemctl','--version').stdout.splitlines()[0]
        self.results['observations']['compose_version']=self.docker('compose','version','--short')

    def unit(self, name, body):
        path=Path('/run/systemd/system')/name
        # Register before writing; never replace an existing host unit.
        with path.open('x') as stream:
            self.units[name]=body
            stream.write(body)

    def fixture(self, suffix, uid):
        data=self.storage(suffix,uid)
        # These are sequential formatting observations; loop numbers can be
        # reused before systemd activates both mounts concurrently.
        observations=self.results['observations']
        observations[suffix+'_format_mount']=observations.pop(suffix+'_mount')
        image=self.base/(suffix+'.ext4')
        name=self.name+'-'+suffix
        stats=os.statvfs(data)
        spec={'name':name,'container':name+'-runtime','engine_id':self.engine_id,
              'image':str(image),'mount':str(data),
              'uuid':command('blkid','-s','UUID','-o','value',str(image)).stdout.strip(),
              'bytes':stats.f_blocks*stats.f_frsize,'inodes':stats.f_files,
              'marker':self.name+':'+suffix,'compose':str(self.base/(suffix+'.compose.json')),
              'worker_result':str(self.base/(suffix+'.worker.json')),
              'views':str(self.base/(suffix+'.views.json'))}
        Path(spec['views']).write_text('[]')
        self.containers.append(spec['container'])
        config={'services':{'runtime':{
            'image':PYTHON_IMAGE,'container_name':spec['container'],
            'labels':{LABEL:self.name},'network_mode':'none','user':f'{uid}:{uid}',
            'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges'],
            'mem_limit':'96m','memswap_limit':'96m','cpus':.25,'pids_limit':32,
            'restart':'no','stop_grace_period':'3s',
            'logging':{'driver':'local','options':{'max-size':'1m','max-file':'2'}},
            'volumes':[{'type':'bind','source':str(data),'target':'/data','bind':{'create_host_path':False}}],
            'entrypoint':['python','-c',RUNTIME,json.dumps({k:spec[k] for k in ('bytes','inodes','marker')})]}}}
        Path(spec['compose']).write_text(json.dumps(config))
        spec['spec_file']=str(self.base/(suffix+'.json'))
        mount_unit=command('systemd-escape','--path','--suffix=mount',str(data)).stdout.strip()
        service=name+'.service'
        spec.update(mount_unit=mount_unit,service=service)
        Path(spec['spec_file']).write_text(json.dumps(spec)); Path(spec['spec_file']).chmod(0o600)
        self.specs[suffix]=spec
        command('umount',str(data))
        self.unit(mount_unit,f'''[Unit]
Description=MeowHome disposable B0 mount {self.name}
[Mount]
What={image}
Where={data}
Type=ext4
Options=loop,nosuid,nodev,noexec
DirectoryMode=0700
TimeoutSec=15
''')
        self.unit(service,f'''[Unit]
Description=MeowHome disposable B0 Compose {self.name}
BindsTo={mount_unit}
After={mount_unit}
StartLimitIntervalSec=0
[Service]
Type=simple
Environment=DOCKER_HOST={os.environ['DOCKER_HOST']}
ExecStart=/usr/bin/python3 {Path(__file__).resolve()} --worker {spec['spec_file']} start
ExecStop=/usr/bin/python3 {Path(__file__).resolve()} --worker {spec['spec_file']} stop
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100
''')
        return spec

    def state(self, spec):
        p=command('docker','inspect',spec['container'],check=False)
        return json.loads(p.stdout)[0] if p.returncode==0 else None

    def healthy(self, spec, *, previous_id=None):
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            info=self.state(spec)
            if info and info['State']['Running'] and (not previous_id or info['Id']!=previous_id):
                p=self.py(spec['container'],
                          "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080',timeout=1).read().decode())",
                          check=False,timeout=5)
                if p.returncode==0 and p.stdout.strip()==spec['marker']:
                    return info
            time.sleep(.2)
        logs=command('journalctl','-u',spec['service'],'-n','15','--no-pager').stdout
        raise RuntimeError('Test service not ready: '+spec['service']+'\n'+logs)

    def start(self,spec):
        command('systemctl','start',spec['service'],timeout=30)
        return self.healthy(spec)

    def stop_mount(self,spec):
        command('systemctl','stop',spec['mount_unit'],timeout=40)
        self.record(spec['name']+'_stop_unmount_order',self.state(spec) is None
                    and not Path(spec['mount']).is_mount())
        self.release_exported_mounts(Path(spec['image']))

    def rejected_view(self,spec,name,**evidence):
        command(*compose_args(spec),'up','-d','--force-recreate','--no-build','--pull','never')
        deadline=time.monotonic()+10
        info=None
        while time.monotonic()<deadline:
            info=self.state(spec)
            if info and not info['State']['Running']: break
            time.sleep(.1)
        logs=self.docker('logs',spec['container'])
        self.record(name,info is not None and info['State']['ExitCode']==78
                    and 'BOUNDED_FILESYSTEM_REQUIRED' in logs,**evidence)
        command(*compose_args(spec),'down','--timeout','5')

    def execute(self):
        self.preflight()
        a,b=self.fixture('a',23001),self.fixture('b',23002)
        command('systemctl','daemon-reload')
        self.record('both_initially_unmounted',not Path(a['mount']).is_mount() and not Path(b['mount']).is_mount())
        first_a,first_b=self.start(a),self.start(b)
        self.record('mount_before_application',Path(a['mount']).is_mount() and Path(b['mount']).is_mount(),
                    a_uuid=a['uuid'],b_uuid=b['uuid'],bytes=a['bytes'],inodes=a['inodes'],
                    simultaneous_mounts=[json.loads(command('findmnt','--json','--mountpoint',s['mount'],
                                                            '-o','TARGET,SOURCE,FSTYPE,UUID').stdout)['filesystems'][0]
                                         for s in (a,b)])
        self.record('docker_restart_disabled',all(i['HostConfig']['RestartPolicy']['Name']=='no' for i in (first_a,first_b)))
        second=self.start(a)
        self.record('active_start_is_idempotent',first_a['Id']==second['Id'])

        self.docker('kill','--signal','KILL',a['container'])
        failed_state=self.state(a)
        started=time.monotonic()
        during_b=self.healthy(b)
        self.record('B_serves_while_A_is_down',
                    (failed_state is None or not failed_state['State']['Running']) and during_b['Id']==first_b['Id'],
                    observation_seconds=round(time.monotonic()-started,3))
        recovered=self.healthy(a,previous_id=first_a['Id'])
        self.record('compose_recovers_single_container_failure',recovered['Id']!=first_a['Id']
                    and (Path(a['mount'])/'starts').read_text().splitlines()==['start','start'])
        self.record('B_unchanged_during_A_failure',self.healthy(b)['Id']==first_b['Id'])

        self.stop_mount(a)
        bare=Path(a['mount'])
        before=sorted(p.name for p in bare.iterdir())
        image=Path(a['image']); parked=image.with_suffix('.parked')
        image.rename(parked)
        try:
            p=command('systemctl','start',a['service'],check=False,timeout=30)
            self.record('missing_image_blocks_start',p.returncode!=0 and self.state(a) is None
                        and not bare.is_mount() and sorted(x.name for x in bare.iterdir())==before)
        finally:
            parked.rename(image)
        command('systemctl','reset-failed',a['service'],a['mount_unit'],check=False)

        # Deliberately mount B at A in this synthetic fixture. Equal capacities
        # must not pass the host's filesystem identity validation.
        command('mount','-o','loop,nosuid,nodev,noexec',b['image'],a['mount'])
        rejected=Path(a['worker_result']+'.start')
        rejected.unlink(missing_ok=True)
        command('systemctl','start',a['service'])
        deadline=time.monotonic()+10
        while not rejected.exists() and time.monotonic()<deadline:
            time.sleep(.1)
        result=json.loads(rejected.read_text())
        self.record('wrong_filesystem_blocks_start',not result['validated'] and self.state(a) is None,
                    rejection=result.get('error'))
        command('systemctl','stop',a['service'],a['mount_unit'],timeout=40)
        self.record('B_survives_wrong_mount_rejection',self.healthy(b)['Id']==first_b['Id'])

        # Bypass the host preflight only as an adversarial test: the application
        # guard must also reject the existing unbounded directory in-container.
        assert not bare.is_mount()
        config=json.loads(Path(a['compose']).read_text())
        config['services']['runtime']['volumes'][0]['source']=str(bare)
        Path(a['compose']).write_text(json.dumps(config))
        # Unlike normal loop-backed views this deliberately wrong export is on
        # the host root filesystem; track its exact FSROOT for separate release.
        self.file_exports.append(bare)
        self.rejected_view(a,'container_rejects_unbounded_fallback')
        self.record('underlying_directory_unchanged',sorted(x.name for x in bare.iterdir())==before)

        # Negative control: merely remounting and force-recreating with the old
        # source path still sees Desktop's stale export on this platform.
        command('systemctl','start',a['mount_unit'])
        self.rejected_view(a,'same_path_recreation_retains_stale_view',
                           host_uuid=command('findmnt','-rn','--mountpoint',a['mount'],'-o','UUID').stdout.strip(),
                           expected_uuid=a['uuid'])

        # The stale bare-directory export deliberately remains in place here.
        # A fresh view must serve the actual bounded filesystem despite it.
        self.start(a)
        self.record('remount_recreates_correct_data_view',(bare/'starts').read_text().splitlines()==['start']*3)
        filled=json.loads(self.py(a['container'],"""
import json,os
written=0; failure=None
try:
    with open('/data/fill','wb',buffering=0) as f:
        while written<72*1024**2: written+=f.write(b'x'*1024**2)
except OSError as exc: failure=exc.errno
print(json.dumps({'written':written,'errno':failure}))
""").stdout)
        self.record('limit_survives_service_recovery',filled['errno']==28 and filled['written']<64*1024**2,**filled)
        (bare/'fill').unlink()
        self.record('both_applications_serve_after_recovery',bool(self.healthy(a)) and self.healthy(b)['Id']==first_b['Id'])
        self.record('private_stack_unchanged',self.snapshot()==self.before)

    def cleanup(self):
        # Stop only units whose bytes still match the ones created by this run.
        errors=[]
        for name,body in reversed(list(self.units.items())):
            path=Path('/run/systemd/system')/name
            if not path.exists() or path.read_text()!=body:
                errors.append('Test unit identity changed: '+name); continue
            p=command('systemctl','stop',name,check=False,timeout=40)
            if p.returncode: errors.append('Cannot stop test unit: '+name)
        if errors:
            self.results['cleanup_errors']=errors
            return  # Keep all fixtures while a unit might still use them.
        try:
            for spec in self.specs.values():
                self.mounts.extend(registered_views(spec))
            self.release_file_exports()
            mounts=json.loads(command('findmnt','--json','--list','-o','TARGET,FSROOT').stdout)['filesystems']
            if self.base and any(m['fsroot'].startswith(str(self.base)+'/') for m in mounts):
                raise RuntimeError('Unreleased test directory export; retaining fixtures')
        except Exception as exc:
            self.results['cleanup_errors']=[str(exc)]
            return
        for name in self.units:
            (Path('/run/systemd/system')/name).unlink()
        if self.units:
            command('systemctl','daemon-reload')
            command('systemctl','reset-failed',*self.units,check=False)
        super().cleanup()
        self.results['removed_test_units']=list(self.units)


def main():
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        if sys.argv[3] not in ('start','stop'): raise SystemExit('Invalid worker action')
        return worker(Path(sys.argv[2]),sys.argv[3])
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists() or args.output.is_symlink(): parser.error('Output must be new')
    probe=LifecycleProbe(args.engine_id)
    def interrupted(signum,frame): raise InterruptedError('Signal '+str(signum))
    signal.signal(signal.SIGTERM,interrupted); signal.signal(signal.SIGINT,interrupted)
    try:
        probe.execute(); probe.results['experiment_passed']=True
    except Exception as exc:
        probe.results.update(experiment_passed=False,error=str(exc)); print(str(exc),flush=True)
    finally:
        probe.cleanup()
        args.output.write_text(json.dumps(probe.results,indent=2)+'\n'); args.output.chmod(0o600)
    return 0 if probe.results['experiment_passed'] and not probe.results['cleanup_errors'] else 1


if __name__=='__main__': raise SystemExit(main())
