"""Disposable installed CLI -> rendered A/B Compose integration on pinned WSL root.

Existing private-stable images are fixtures, not new production artifacts. Optional
--ftp exercises isolated fixture FTPS projections; --ftp-refresh adds offline
auth-state replacement and real FTPS checks. --ftp-bundle also exercises the
installed internal publisher with FTP generations before manual fixture startup.
--ftp-installed exercises opt-in CLI preparation, upgrade and recovery with
real suspended definitions and deny-all FTPS services.
--managed-stop adds installed policy-first suspension and scoped Compose shutdown;
initial service startup remains a manual fixture operation.
--managed-start uses installed web-only startup, exact retries, and scoped suspension
through both the CLI and the freshly installed admin dashboard.
--update exercises inactive
installed configuration replacement before manual fixture startup. --control uses
the freshly installed real admin HTTP adapter for the same update scenario.
The default web-only mode exercises the installed pre-start check for A and B.
Public ingress, public TLS,
automatic startup, and production acceptance are outside this probe.
"""
import argparse
import hashlib
import json
import os
import secrets
import select
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid


LABEL = 'io.meowhome.runtime-render-probe'
SOURCES = {'web': 'meowhome-web:2.9.6-private-stable',
           'php': 'meowhome-php:2.9.6-private-stable',
           'db': 'meowhome-mariadb:2.9.6-private-stable',
           'ftp': 'meowhome-ftp:2.9.6-private-stable',
           'helper': 'meowhome-ui:2.9.6-private-stable'}
APPLICATION = r'''<?php
try {
$nonce=$_SERVER['HTTP_X_MEOWHOME_PROBE_NONCE']??'';
if (!preg_match('/\A[0-9a-f]{32}\z/', $nonce)) {http_response_code(400);return;}
$p=new PDO('mysql:unix_socket=/run/sql/mysqld.sock;dbname=app','app',trim(file_get_contents('/run/secrets/db-app')),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$marker=__MARKER__.':'.$nonce;
$p->exec('CREATE TABLE IF NOT EXISTS probe_marker (id INT PRIMARY KEY, value VARCHAR(100))');
$q=$p->prepare('REPLACE INTO probe_marker VALUES (1,?)');
if (!$q->execute([$marker]) || $q->rowCount()<1) {throw new RuntimeException('SQL write failed');}
$o=['marker'=>$p->query('SELECT value FROM probe_marker WHERE id=1')->fetchColumn(),'ddl'=>true,'denied'=>[]];
foreach (['mysql_user'=>'SELECT User FROM mysql.user','global_grant'=>"GRANT ALL PRIVILEGES ON *.* TO 'app'@'localhost'",'file_write'=>"SELECT 'probe' INTO OUTFILE '/tmp/forbidden'"] as $n=>$sql) {
try {$p->exec($sql);$o['denied'][$n]=false;} catch(PDOException $e) {$o['denied'][$n]=in_array($e->errorInfo[1],[1044,1045,1142,1227]);}}
$file=__DIR__.'/own-write';
if (file_put_contents($file,$marker)!==strlen($marker)) {throw new RuntimeException('PHP write failed');}
$o['write']=file_get_contents($file);$o['uid']=fileowner($file);
$o['effective_uid']=posix_geteuid();$o['effective_gid']=posix_getegid();
$o['absent']=[];foreach(['/run/secrets/db-root','/platform.env','/.env','/var/lib/mysql','/var/www/'.__OTHER__] as $path) {$o['absent'][]=!file_exists($path);}
header('Content-Type: application/json');echo json_encode($o);
} catch(Throwable $e) {http_response_code(503);echo '{"error":"application unavailable"}';}
'''
HTTP = '''import json,sys,urllib.request,urllib.error
r=urllib.request.Request('http://'+sys.argv[1]+sys.argv[3],headers={'Host':sys.argv[2],'X-MeowHome-Probe-Nonce':sys.argv[4]})
try:
 with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=2) as response:
  print(json.dumps({'status':response.status,'body':json.loads(response.read())}))
except urllib.error.HTTPError as e: print(json.dumps({'status':e.code}))
except Exception: print(json.dumps({'status':0}))
'''

UPDATED_SITE = r'''<?php
$nonce=$_SERVER['HTTP_X_MEOWHOME_PROBE_NONCE']??'';
if (!preg_match('/\A[0-9a-f]{32}\z/', $nonce)) {http_response_code(400);return;}
$file=__DIR__.'/new-write';
if (file_put_contents($file,$nonce)!==strlen($nonce)) {http_response_code(503);return;}
header('Content-Type: application/json');
echo json_encode(['site_update'=>file_get_contents($file),'uid'=>fileowner($file),
                  'effective_uid'=>posix_geteuid(),'effective_gid'=>posix_getegid()]);
'''


def verified_web_write(response, marker, uid, gid):
    body = response.get('body')
    return (response.get('status') == 200 and isinstance(body, dict)
            and body.get('marker') == marker and body.get('write') == marker
            and body.get('uid') == uid and body.get('ddl') is True
            and body.get('effective_uid') == uid and body.get('effective_gid') == gid
            and body.get('denied') == {'mysql_user': True, 'global_grant': True, 'file_write': True}
            and body.get('absent') == [True] * 5)


TCP = '''import json,socket,sys
out=[]
for ip in json.loads(sys.argv[1]):
 try: s=socket.create_connection((ip,8080),1);s.close();out.append(False)
 except OSError: out.append(True)
print(json.dumps(out))
'''


FTP_CLIENT = r"""import ftplib,io,json,ssl,sys
r=json.loads(sys.stdin.readline());out={}
try:
 context=ssl.create_default_context(cadata=r['ca'])
 f=ftplib.FTP_TLS(context=context,timeout=3);f.connect(r['ip'],21)
 # Connect on the private bridge and verify the certificate's requested DNS name.
 f.host=r['server_name']
 if r['action']=='reject':
  try:f.login(r['name'],r['password']);out={'rejected':False}
  except ftplib.error_perm as e:out={'rejected':str(e).startswith('530')}
 else:
  f.login(r['name'],r['password']);f.prot_p();f.trust_server_pasv_ipv4_address=False
  def read(path):
   b=io.BytesIO();f.retrbinary('RETR '+path,b.write);return b.getvalue()
  if r['action']=='hold':
   print(json.dumps({'ready':True}),flush=True);sys.stdin.readline()
   f.voidcmd('NOOP');out={'session_survived':read('ftp-upload')==r['marker'].encode()}
  elif r['action']=='multi':
   names=set(f.nlst());out={'both_sites':set(r['sites'])<=names,'site_writes':True}
   for site in r['sites']:
    f.storbinary('STOR '+site+'/multi-upload',io.BytesIO(r['marker'].encode()))
    out['site_writes'] &= read(site+'/multi-upload')==r['marker'].encode()
  elif r['action']=='persist':out={'persisted':read('ftp-upload')==r['marker'].encode()}
  elif r['action']=='restricted':
   out={'assigned_data':read('multi-upload')==r['marker'].encode(),'escape_denied':True}
   for path in ('../'+r['other_site']+'/unassigned-marker','/'+r['other_site']+'/unassigned-marker',
                '/var/www/'+r['other_site']+'/unassigned-marker','escape/unassigned-marker'):
    try:read(path);out['escape_denied']=False
    except ftplib.error_perm:pass
  else:
   f.storbinary('STOR ftp-upload',io.BytesIO(r['marker'].encode()))
   out={'upload_download':read('ftp-upload')==r['marker'].encode(),'php_write':read('own-write')==r['web_marker'].encode()}
   f.storbinary('STOR delete-me',io.BytesIO(b'delete'));f.delete('delete-me')
   try:read('delete-me');out['delete']=False
   except ftplib.error_perm:out['delete']=True
   if r.get('other_site'):
    out['escape_denied']=True
    for path in ('../'+r['other_site']+'/unassigned-marker','/'+r['other_site']+'/unassigned-marker',
                 '/var/www/'+r['other_site']+'/unassigned-marker','escape/unassigned-marker'):
     try:read(path);out['escape_denied']=False
     except ftplib.error_perm:pass
 try:f.close()
 except Exception:pass
 print(json.dumps({'available':True,**out}),flush=True)
except Exception:print(json.dumps({'available':False}),flush=True)
"""


def check_ftp(customers,merged,project,manifest,images,containers,docker,record,request,ftp_state,refresh=None):
    """Exercise only fixture projections; never activate canonical customers."""
    for c in customers:
        cid=c['customer']['id'];service='c'+cid+'_ftp'
        name=docker('compose','-p',project,'-f',str(manifest),'ps','-q',service).stdout.strip()
        row=json.loads(docker('inspect',name).stdout)[0]
        c['ftp']=row['Name'].lstrip('/');containers.add(c['ftp'])
        host=row['HostConfig'];mounts={m['Destination']:m for m in row['Mounts']}
        expected=merged['services'][service]
        record(c['tenant']+'_ftp_actual_boundaries',row['Image']==images['ftp'] and host['ReadonlyRootfs'] and
            not host.get('PortBindings') and host['CapDrop']==['ALL'] and
            {cap.removeprefix('CAP_') for cap in host['CapAdd']}==set(expected['cap_add']) and len(row['NetworkSettings']['Networks'])==1,
            actual={'image':row['Image'],'readonly':host['ReadonlyRootfs'],
                    'portbindings':host.get('PortBindings'),'capdrop':host.get('CapDrop'),
                    'capadd':host.get('CapAdd'),'networks':sorted(row['NetworkSettings']['Networks'])})
        volume='meowhome-'+c['storage']['storage_id']
        record(c['tenant']+'_ftp_quota_mount_projection',all(mounts[p]['Type']=='volume' and mounts[p]['Name']==volume
            for p in ('/etc','/var/log')) and all(mounts[p]['Type']=='bind' and not mounts[p]['RW']
            for p in ('/etc/hosts','/etc/hostname','/etc/resolv.conf','/etc/ssl/private/vsftpd.pem')))
        network=next(iter(row['NetworkSettings']['Networks']))
        c['ftp_ip']=row['NetworkSettings']['Networks'][network]['IPAddress']
        observer=project+'-ftp-observer-'+c['tenant'];containers.add(observer);c['ftp_observer']=observer
        docker('run','-d','--pull','never','--name',observer,'--label',LABEL+'='+project,
            '--label','com.docker.compose.project='+project,'--network',network,'--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',images['helper'],
            'python3','-c','import time;time.sleep(600)')
        metadata=json.loads(docker('exec',c['ftp'],'python3','-c',
            "import errno,json,os,pwd;out={};u=pwd.getpwnam('ftp');out['identity']=[u.pw_uid,u.pw_gid];out['same_device']=os.stat('/etc').st_dev==os.stat('/var/log').st_dev\nfor p in ('/forbidden-root-write','/etc/hosts','/etc/hostname','/etc/resolv.conf','/etc/ssl/private/vsftpd.pem'):\n try: fd=os.open(p,os.O_WRONLY|os.O_APPEND|(os.O_CREAT if p.startswith('/forbidden') else 0));os.close(fd);out[p]=False\n except OSError as e:out[p]=e.errno==errno.EROFS\nprint(json.dumps(out))").stdout)
        record(c['tenant']+'_ftp_uid_mapping_readonly_special_files',metadata['identity']==[c['identity']['uid'],c['identity']['gid']] and
            metadata['same_device'] and all(v for k,v in metadata.items() if k not in ('identity','same_device')),observed=metadata)

    def payload(c,account,action='single'):
        return {'ip':c['ftp_ip'],'server_name':c['ftp_server_name'],'ca':c['ftp_ca'],'name':account['name'],'password':account['password'],
            'tenant':c['tenant'],'marker':'ftp-'+c['tenant'],'action':action,'web_marker':c['web_marker'],
            'sites':[x['id'] for x in c['sites']],
            'other_site':c['sites'][1]['id'] if len(c['sites'])>1 else None}
    def client(c,account,action='single'):
        return json.loads(docker('exec','-i',c['ftp_observer'],'python3','-c',FTP_CLIENT,
            input=json.dumps(payload(c,account,action))+'\n').stdout)
    for c in customers:
        deadline=time.monotonic()+30
        while True:
            response=client(c,c['ftp_accounts'][0])
            if response.get('available') or time.monotonic()>=deadline:break
            time.sleep(.5)
        record(c['tenant']+'_FTPS_single_upload_download_delete_PHP_read',response.get('available') and
            response.get('upload_download') and response.get('delete') and response.get('php_write') and
            (c['tenant']!='a' or response.get('escape_denied')),response=response)
        own=json.loads(docker('exec',c['php'],'php','-r',
            "$p='/var/www/'.$argv[1].'/ftp-upload';echo json_encode(['data'=>file_get_contents($p),'uid'=>fileowner($p),'gid'=>filegroup($p)]);",
            c['site']['id']).stdout)
        record(c['tenant']+'_PHP_sees_FTP_upload',own=={'data':'ftp-'+c['tenant'],
            'uid':c['identity']['uid'],'gid':c['identity']['gid']},observed=own)
    a,b=customers
    multi=client(a,a['ftp_accounts'][1],'multi')
    record('A_FTPS_multi_site_view',multi.get('available') and multi.get('both_sites') and multi.get('site_writes'),response=multi)
    disabled=client(a,a['ftp_accounts'][2],'reject')
    foreign=client(a,b['ftp_accounts'][0],'reject')
    record('A_FTPS_disabled_and_foreign_login_rejected',disabled.get('rejected') and foreign.get('rejected'))
    before=json.loads(docker('inspect',b['ftp']).stdout)[0]
    # Hold a genuine B TLS session open while only A's FTP container restarts.
    session=subprocess.Popen(['docker','exec','-i',b['ftp_observer'],'python3','-c',FTP_CLIENT],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        session.stdin.write(json.dumps(payload(b,b['ftp_accounts'][0],'hold'))+'\n');session.stdin.flush()
        readable,_,_=select.select([session.stdout],[],[],10)
        if not readable:raise RuntimeError('B fixture FTPS session readiness timeout')
        ready=json.loads(session.stdout.readline())
        record('B_FTPS_session_ready_before_A_restart',ready=={'ready':True})
        docker('restart',a['ftp'])
        session.stdin.write('continue\n');session.stdin.flush()
        output,_=session.communicate(timeout=15)
        survived=json.loads(output.strip().splitlines()[-1])
        after=json.loads(docker('inspect',b['ftp']).stdout)[0]
        record('A_FTP_restart_preserves_B_session_and_container',survived.get('session_survived') and
            before['Id']==after['Id'] and before['State']['StartedAt']==after['State']['StartedAt'])
    finally:
        if session.poll() is None:session.kill();session.wait(timeout=5)
    deadline=time.monotonic()+20
    while True:
        persisted=client(a,a['ftp_accounts'][0],'persist')
        if persisted.get('persisted') or time.monotonic()>=deadline:break
        time.sleep(.5)
    record('A_FTPS_restart_preserves_credentials_and_data',persisted.get('persisted'))
    passwords=[account['password'] for c in customers for account in c['ftp_accounts']]
    for c in customers:
        log=docker('exec',c['ftp'],'python3','-c',
            "from pathlib import Path;import sys;sys.stdout.write(Path('/var/log/vsftpd.log').read_text())",check=False)
        record(c['tenant']+'_FTP_protocol_log_has_no_plaintext_password',log.returncode==0 and
            not any(password in log.stdout for password in passwords))
    docker('stop',a['ftp'])
    stopped=json.loads(docker('inspect',a['ftp']).stdout)[0]
    record('A_FTP_stopped_before_state_verification',not stopped['State']['Running'])
    verified=ftp_state(a,verify_only=True)
    record('A_FTP_state_readonly_verify_after_entrypoint_and_restart',verified=={
        'ready':True,'image_id':images['ftp'],'uid':a['identity']['uid'],'gid':a['identity']['gid']})
    docker('start',a['ftp'])
    deadline=time.monotonic()+20
    while True:
        persisted=client(a,a['ftp_accounts'][0],'persist')
        if persisted.get('persisted') or time.monotonic()>=deadline:break
        time.sleep(.5)
    record('A_FTPS_data_and_credentials_after_state_verification',persisted.get('persisted'))
    record('FTP_checks_leave_B_HTTP_available',request(b,'b.runtime.test')['write_verified'])
    if refresh is not None:
        revoked=a['ftp_accounts'][3]
        record('A_FTPS_account_can_read_before_revocation',client(a,revoked,'persist').get('persisted'))
        fingerprint = """import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1])
out={}
for name in ('passwd','pam.d/vsftpd_virtual','vsftpd/vsftpd.conf','vsftpd/users.txt','vsftpd/users.db'):
 path=root/name
 out[name]=hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
for path in sorted((root/'vsftpd/users.d').iterdir()):
 out[str(path.relative_to(root))]=hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(out))
"""
        before = json.loads(docker('inspect', b['ftp']).stdout)[0]
        b_config = json.loads(docker('exec',b['ftp'],'python3','-c',fingerprint,'/etc').stdout)
        session=subprocess.Popen(['docker','exec','-i',b['ftp_observer'],'python3','-c',FTP_CLIENT],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            session.stdin.write(json.dumps(payload(b,b['ftp_accounts'][0],'hold'))+'\n');session.stdin.flush()
            readable,_,_=select.select([session.stdout],[],[],10)
            if not readable:raise RuntimeError('B fixture FTPS session readiness timeout')
            record('B_FTPS_session_ready_before_A_refresh',json.loads(session.stdout.readline())=={'ready':True})
            old_single = refresh(a, fingerprint)
            session.stdin.write('continue\n');session.stdin.flush()
            output,_=session.communicate(timeout=15)
            survived=json.loads(output.strip().splitlines()[-1])
            after=json.loads(docker('inspect',b['ftp']).stdout)[0]
            record('A_FTP_refresh_preserves_B_session_and_configuration',survived.get('session_survived') and
                before['Id']==after['Id'] and before['State']['StartedAt']==after['State']['StartedAt'] and
                b_config==json.loads(docker('exec',b['ftp'],'python3','-c',fingerprint,'/etc').stdout))
        finally:
            if session.poll() is None:session.kill();session.wait(timeout=5)
        deadline=time.monotonic()+20
        while True:
            persisted=client(a,a['ftp_accounts'][0],'persist')
            if persisted.get('persisted') or time.monotonic()>=deadline:break
            time.sleep(.5)
        record('A_FTPS_refreshed_password_reads_existing_upload',persisted.get('persisted'))
        record('A_FTPS_refresh_rejects_old_and_disabled_credentials',
            client(a,old_single,'reject').get('rejected') and
            client(a,a['ftp_accounts'][2],'reject').get('rejected'))
        record('A_FTPS_refresh_revokes_previously_enabled_account',client(a,revoked,'reject').get('rejected'))
        restricted=client(a,a['ftp_accounts'][1],'restricted')
        record('A_FTPS_refreshed_site_assignment_blocks_traversal',
            restricted.get('assigned_data') and restricted.get('escape_denied'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id', required=True)
    parser.add_argument('--output', required=True, type=Path)
    options=parser.add_mutually_exclusive_group()
    options.add_argument('--update',action='store_true',help='Exercise inactive installed configuration update before fixture app startup')
    options.add_argument('--control',action='store_true',help='Exercise fixed installed admin HTTP preparation/configuration/update operations')
    options.add_argument('--ftp',action='store_true',help='Add disposable internal FTPS projection checks')
    options.add_argument('--ftp-refresh',action='store_true',help='Add FTPS checks and offline fixture auth refresh')
    options.add_argument('--ftp-bundle',action='store_true',help='Publish strict FTP bundles and replace them after fixture auth refresh')
    options.add_argument('--ftp-installed',action='store_true',help='Exercise opt-in inactive CLI FTP lifecycle and actual deny-all FTPS')
    options.add_argument('--managed-stop',action='store_true',help='Exercise installed managed suspension with separate customer Compose projects')
    options.add_argument('--managed-start',action='store_true',help='Exercise installed web-only startup, exact retries and suspension')
    args = parser.parse_args()
    check_ftp_endpoints = args.ftp_installed and not args.managed_stop
    args.ftp_installed = args.ftp_installed or args.managed_stop
    ftp_refresh=args.ftp_refresh or args.ftp_bundle
    ftp_enabled=args.ftp or ftp_refresh
    check_web = not (args.update or args.control or ftp_enabled or args.ftp_installed)
    if (os.geteuid() != 0 or os.environ.get('DOCKER_CONTEXT') or
            not os.environ.get('DOCKER_HOST', '').startswith('unix:///mnt/wsl/docker-desktop/')):
        raise SystemExit('Explicit Docker Desktop endpoint, unset context, and WSL root required')

    fixture_env=None
    def run(*argv, env=None, check=True, timeout=90, input=None):
        result = subprocess.run(argv, text=True, capture_output=True, env=env or fixture_env, timeout=timeout,input=input)
        if check and result.returncode:
            # Never propagate command arguments, database output, or raw stderr.
            if len(argv)>5 and argv[0]=='python3' and argv[1].endswith('/tools/meowhome.py') and argv[4]=='hosting':
                receipt['failed_hosting_operation']=argv[5]
                if argv[5]=='runtime-start-web':
                    try:
                        failure=json.loads(result.stdout)
                    except ValueError:
                        failure=None
                    if isinstance(failure,dict):
                        if failure.get('failed_phase') in ('preflight','site-layout','create','created-boundaries',
                                'start','running-boundaries','effective-mounts','service-readiness','final-verification'):
                            receipt['failed_phase']=failure['failed_phase']
                        check_name=failure.get('failure_check')
                        if isinstance(check_name,str) and re.fullmatch(
                                r'(web|php|db)\.(process|state|privilege|resource_limits|tmpfs|binds|restart_policy|dns|published_ports|networks)',
                                check_name):
                            receipt['failure_check']=check_name
                        for key in ('stop_pending','services_stopped'):
                            if type(failure.get(key)) is bool:
                                receipt[key]=failure[key]
                elif result.stderr.startswith('Hosting operation refused:') and len(result.stderr)<1024:
                    # The canonical CLI already sanitizes external diagnostics.
                    receipt['hosting_refusal']=result.stderr.strip()
            raise RuntimeError('Fixture command failed')
        return result

    def docker(*argv, **kwargs):
        return run('docker', *argv, **kwargs)

    info = json.loads(docker('info', '--format', '{{json .}}').stdout)
    if info.get('ID') != args.engine_id or info.get('Name') != 'docker-desktop':
        raise SystemExit('Engine mismatch')
    if shutil.disk_usage('/var/tmp').free < 2 * 1024**3:
        raise SystemExit('At least 2 GiB free scratch space required')
    images = {role: docker('image', 'inspect', source, '--format', '{{.Id}}').stdout.strip()
              for role, source in SOURCES.items()}
    project = 'meowhome-render-' + uuid.uuid4().hex[:12]
    base = Path(tempfile.mkdtemp(prefix=project+'-', dir='/var/tmp'))
    base.chmod(0o700)
    fixture_env=dict(os.environ,COMPOSE_PROJECT_NAME=project,SUDO_UID='1001',SUDO_GID='1001')
    data=base/'.hosting-storage'
    root = Path(__file__).resolve().parents[1]
    receipt = {'scope': __doc__, 'project': project, 'base': str(base),
               'engine': {'ID': info['ID'], 'Name': info['Name']},
               'images': {role: {'source': SOURCES[role], 'id': image} for role, image in images.items()},
               'checks': [], 'cleanup_errors': [], 'retained_scratch': True,
               'source_hashes': {p: hashlib.sha256((root/p).read_bytes()).hexdigest() for p in (
                   'assets/tools/hosting.py', 'assets/tools/hosting_storage.py',
                   'assets/tools/hosting_runtime.py','assets/tools/hosting_runtime_files.py',
                   'assets/tools/hosting_preflight.py','assets/tools/hosting_provision.py',
                   'assets/tools/hosting_lifecycle.py',
                   'assets/tools/runtime_engine.py',
                   'assets/tools/meowhome.py','assets/root/docker-compose.yml','init-meowhome.sh',
                   'meowhome-storage/helper.py','meowhome-storage/Dockerfile',
                   'meowhome-control/server.py','meowhome-control/Dockerfile',
                   'tests/probe_hosting_runtime_render.py','assets/tools/ftp/meowftp.py',
                   'assets/tools/ftp/runtime_state.py','assets/tools/ftp/tls.py','assets/ftp/entrypoint.sh') + (
                       ('assets/tools/hosting_activation.py', 'assets/tools/hosting_web_network.py')
                       if check_web else ()) + (
                       ('assets/tools/hosting_web_boundary.py','assets/tools/hosting_web_readiness.py',
                        'assets/tools/hosting_web_mounts.py','assets/tools/hosting_web_health.py',
                        'assets/root/.env.example', 'meowhome-ui/Dockerfile', 'meowhome-ui/app/main.py',
                        'meowhome-ui/app/templates/customer_status.html',
                        'tests/probe_hosting_suspend_http.py') if args.managed_start else ())}}
    containers, volumes, prepared = set(), set(), []
    customer_scopes = {}
    receipt['ftp_enabled']=ftp_enabled
    receipt['ftp_refresh_enabled']=ftp_refresh
    receipt['ftp_bundle_enabled']=args.ftp_bundle
    receipt['ftp_installed_enabled']=args.ftp_installed
    receipt['managed_stop_enabled']=args.managed_stop
    receipt['managed_start_enabled']=args.managed_start
    receipt['update_enabled']=args.update
    receipt['control_enabled']=args.control
    update_enabled=args.update or args.control or args.ftp_installed

    def snapshot():
        ids = docker('ps', '-aq', '--filter', 'label=com.docker.compose.project=meowhome').stdout.split()
        return [json.loads(docker('inspect', '--format',
            '{"id":{{json .Id}},"name":{{json .Name}},"state":{{json .State.Status}},'
            '"image":{{json .Image}},"mounts":{{json .Mounts}},'
            '"started":{{json .State.StartedAt}}}', item).stdout) for item in sorted(ids)]

    def progress(message):
        print(f'probe: {message}', file=sys.stderr, flush=True)

    progress('recording private baseline')
    before = snapshot(); receipt['private_before'] = before

    def record(name, passed, **evidence):
        receipt['checks'].append({'name': name, 'passed': bool(passed), **evidence})
        progress(f'{name}: {"PASS" if passed else "FAIL"}')
        if not passed:
            raise AssertionError(name)

    def owned_remove(container, *, stop=False):
        inspected = docker('inspect', container, check=False)
        if inspected.returncode:
            inventory=docker('ps','-a','--no-trunc','--format','{{.ID}} {{.Names}}').stdout.split()
            if container in inventory:raise RuntimeError('Fixture container inspection failed')
            containers.discard(container);return
        row = json.loads(inspected.stdout)[0]
        labels = row['Config'].get('Labels') or {}
        scope=labels.get('com.docker.compose.project')
        if scope in customer_scopes:
            c=customer_scopes[scope]
            role=labels.get('com.docker.compose.service','').removeprefix(c['prefix']+'_')
            if (role not in ('web','php','db','ftp') or row['Image']!=images[role]
                    or labels.get('com.docker.compose.service')!=c['prefix']+'_'+role
                    or not any(m.get('Name')=='meowhome-'+c['storage']['storage_id'] for m in row['Mounts'])):
                raise RuntimeError('Foreign customer fixture container refused')
        elif labels.get(LABEL) != project or scope != project:
            raise RuntimeError('Foreign fixture container refused')
        if stop:
            docker('stop',container,timeout=20)
        docker('rm', '-f', container); containers.discard(container)

    cli=['python3',str(base/'tools/meowhome.py'),'--project',str(base),'hosting']
    def invoke(*parts, input=None):
        return json.loads(run(*cli,*parts,timeout=2000,input=input).stdout)
    def service_metadata(c):
        ids=docker(*c['compose_command'],'ps','-aq').stdout.split()
        return [json.loads(docker('inspect','--format',
            '{"id":{{json .Id}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}}}',cid).stdout)
            for cid in sorted(ids)]
    def control(operation,body,role='admin',check=True):
        # Tokens travel on stdin only, and neither credentials nor diagnostics enter receipts.
        code="""import json,sys,urllib.request,urllib.error
r=json.load(sys.stdin);headers={'Content-Type':'application/json'}
if r['token']:headers['Authorization']='Bearer '+r['token']
request=urllib.request.Request('http://127.0.0.1:8765/v1/hosting/runtime-'+r['operation'],data=json.dumps(r['body']).encode(),headers=headers)
try:
 with urllib.request.urlopen(request,timeout=1900) as response:print(json.dumps({'status':response.status,'body':json.load(response)}))
except urllib.error.HTTPError as response:print(json.dumps({'status':response.code,'body':json.load(response)}))
"""
        token=((base/'control'/('control.token' if role=='admin' else 'certbot.token')).read_text().strip()
               if role!='missing' else '')
        response=json.loads(docker('exec','-i',project+'-control','python3','-c',code,
            input=json.dumps({'operation':operation,'body':body,'token':token}),timeout=2000).stdout)
        if check:
            if response['status']!=200 or response['body'].get('ok') is not True:
                raise RuntimeError('Installed control operation refused')
            return response['body']['result']
        return response

    def configuration_path(result):
        path=Path(result['configuration'])
        return base/path.relative_to('/meowhome') if args.control and path.is_relative_to('/meowhome') else path
    def helper(operation,spec):
        raw=run('docker','compose','-f',str(base/'docker-compose.yml'),'--project-directory',str(base),
            'run','--rm','--no-deps','-T','storage',operation,input=json.dumps(spec),timeout=2000).stdout
        response=json.loads(raw.rstrip().splitlines()[-1])
        if response.get('ok') is not True:raise RuntimeError('Installed storage helper refused')
        return response['result']

    def ftp_state(c,verify_only=False,*,operation=None,expected=None,refused=False,fingerprint=None):
        name=project+'-ftp-state-'+c['tenant']+'-'+uuid.uuid4().hex[:6];containers.add(name)
        volume='meowhome-'+c['storage']['storage_id']
        readonly=verify_only or operation=='inspect' or fingerprint is not None
        state_mount=('type=volume,src='+volume+
                     ',dst=/state,volume-subpath=ftp-etc'+(',readonly' if readonly else ''))
        payload={'image_id':images['ftp'],'uid':c['identity']['uid'],'gid':c['identity']['gid']}
        if operation:
            payload['operation']=operation
            if operation=='refresh':
                payload.update(auth=c['ftp_auth'],expected_generation_sha256=expected)
        else:
            payload.update(auth=c['ftp_auth'],verify_only=verify_only)
        web_mount=()
        scripts=[]
        for script in ('ftp/runtime_state.py','ftp/meowftp.py','runtime_engine.py'):
            scripts.extend(('--mount','type=bind,src='+str(base/'tools'/script)+',dst=/meowhome-tools/'+script+',readonly'))
        command=('/meowhome-tools/ftp/runtime_state.py',)
        if fingerprint is not None:
            web_mount=('--cap-add','DAC_OVERRIDE','--mount',
                'type=volume,src='+volume+',dst=/web,volume-subpath=web,readonly')
            command=('-c',fingerprint+"""
print(json.dumps({name:hashlib.sha256((Path('/web')/name).read_bytes()).hexdigest()
                  for name in sys.argv[2:]}))
""",'/state/root',c['site']['id']+'/ftp-upload',c['site']['id']+'/multi-upload',
                c['sites'][1]['id']+'/multi-upload',c['sites'][1]['id']+'/unassigned-marker')
        result=docker('run','-i','--pull','never','--name',name,'--label',LABEL+'='+project,
            '--label','com.docker.compose.project='+project,'--network','none','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges','--memory','96m','--pids-limit','32',
            '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=8m',
            *scripts,
            '--mount',state_mount,*web_mount,'--entrypoint','python3',images['ftp'],*command,
            input=json.dumps(payload) if fingerprint is None else None,check=not refused,timeout=20)
        owned_remove(name)
        if refused:
            return result.returncode==1 and not result.stdout.strip()
        if fingerprint is not None:
            return [json.loads(line) for line in result.stdout.splitlines()]
        return json.loads(result.stdout)

    manifest = base/'compose.json'
    try:
        # Installer emits synthetic fresh credentials; never publish its output.
        run('bash',str(root/'init-meowhome.sh'),str(base),timeout=2000)
        base.chmod(0o700)
        initial_env=(base/'.env').read_text()
        values={'MEOWHOME_HOST_PROJECT_DIR':str(base),'MEOWHOME_HOSTING_MODE':'multi',
            'MEOWHOME_ENGINE_ID':args.engine_id,'MEOWHOME_CUSTOMER_DOMAINS_ENABLED':'1',
            'MEOWHOME_CUSTOMER_UID_MIN':'23000','MEOWHOME_CUSTOMER_UID_MAX':'23099',
            'PUID':'1001','PGID':'1001'}
        if args.managed_start or check_ftp_endpoints:
            values.update(PUID="'1001' # WSL operator",PGID="1001 # project group")
        if args.control:
            values['MEOWHOME_DOCKER_SOCKET']=os.environ['DOCKER_HOST'].removeprefix('unix://')
        if args.managed_start:
            values.update(MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB='1024',MEOWHOME_CUSTOMER_RUNTIME_SLOTS='2')
            values['MEOWHOME_CUSTOMER_FTP_ENABLED']='1'
        values.update({'MEOWHOME_CUSTOMER_'+r.upper()+'_IMAGE':images[r] for r in ('web','php','db','ftp')})
        preserved=[line for line in initial_env.splitlines() if line.partition('=')[0] not in values]
        (base/'.env').write_text('\n'.join(preserved)+'\n'+''.join(k+'='+v+'\n' for k,v in values.items()))
        (base/'.env').chmod(0o600)
        (base/'apache/vhosts').mkdir(parents=True,exist_ok=True)
        for path in (base/'apache/vhosts').iterdir():
            if path.is_file():path.unlink()  # only freshly installed fixture examples
        invoke('init','--json')
        if args.ftp_installed:
            tls=base/'letsencrypt/live/localhost';tls.mkdir(parents=True,mode=0o700)
            run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                '-addext','extendedKeyUsage=serverAuth',
                '-keyout',str(tls/'privkey.pem'),'-out',str(tls/'fullchain.pem'))
            (tls/'privkey.pem').chmod(0o600)
            fixture_env['SSL_CERT_FILE']=str(tls/'fullchain.pem')
            installed_ca=(tls/'fullchain.pem').read_text()
            def customer_ftp_settings(enabled):
                settings={'MEOWHOME_CUSTOMER_FTP_ENABLED':str(enabled),
                    'MEOWHOME_CUSTOMER_FTP_HOSTNAME':'localhost',
                    'MEOWHOME_CUSTOMER_FTP_CERT_NAME':'localhost',
                    'MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS':'127.0.0.1'}
                lines=[line for line in (base/'.env').read_text().splitlines()
                       if line.partition('=')[0] not in settings]
                (base/'.env').write_text('\n'.join(lines)+'\n'+''.join(k+'='+v+'\n' for k,v in settings.items()))
        if args.control:
            compose_path=base/'docker-compose.yml'
            text=compose_path.read_text()
            assert text.count('container_name: meowhome_control')==1
            text=text.replace('container_name: meowhome_control',
                'container_name: '+project+'-control\n    labels:\n      '+LABEL+': '+project)
            text=text.replace('  control_net:\n','  control_net:\n    labels:\n      '+LABEL+': '+project+'\n')
            compose_path.write_text(text)
            docker('build','-t',project+'-control',str(base/'meowhome-control'),timeout=2000)
            containers.add(project+'-control')
            docker('compose','-f',str(compose_path),'--project-directory',str(base),
                'up','-d','--no-deps','--no-build','--pull','never','control',timeout=2000)
            row=json.loads(docker('inspect',project+'-control').stdout)[0]
            receipt['control_fixture_image_id']=row['Image']
            labels=row['Config']['Labels'];env=dict(x.split('=',1) for x in row['Config']['Env'] if '=' in x)
            record('control_real_installed_manager_identity',
                labels.get('com.docker.compose.project.config_files')==str(compose_path) and
                labels.get('com.docker.compose.project.working_dir')==str(base) and
                labels.get('com.docker.compose.service')=='control' and
                env.get('MEOWHOME_PROJECT_DIR')=='/meowhome' and
                env.get('MEOWHOME_HOST_PROJECT_DIR')==str(base) and
                any(m['Source']==str(base) and m['Destination']=='/meowhome' and m['RW'] for m in row['Mounts']) and
                any(m['Source']==values['MEOWHOME_DOCKER_SOCKET'] and m['Destination']=='/var/run/docker.sock' for m in row['Mounts']))
            deadline=time.monotonic()+30
            while True:
                try:
                    response=control('config',{'customer_id':'not-a-customer'},role='missing',check=False)
                    break
                except Exception:
                    if time.monotonic()>=deadline:raise
                    time.sleep(.5)
            for operation in ('prepare','recover','update','config'):
                record('control_'+operation+'_missing_auth_401',control(operation,{},role='missing',check=False)['status']==401)
                record('control_'+operation+'_certbot_403',control(operation,{},role='certbot',check=False)['status']==403)
            account_code="""import hashlib,json,pathlib,subprocess,sys
sys.path.insert(0,'/meowhome/tools')
from hosting_preflight import collect_unavailable_ids
from meowhome import read_env
project=pathlib.Path('/meowhome');values=read_env(project/'.env');hashes={}
def runner(command,**kwargs):
 result=subprocess.run(command,**kwargs)
 if command[-1] in ('/host-accounts/passwd','/host-accounts/group'):
  hashes[command[-1].rsplit('/',1)[-1]]=hashlib.sha256(result.stdout).hexdigest()
 return result
images={role:values['MEOWHOME_CUSTOMER_'+role.upper()+'_IMAGE'] for role in ('web','php','db','ftp')}
unavailable=collect_unavailable_ids(project,images,1001,1001,runner=runner,host_project=values['MEOWHOME_HOST_PROJECT_DIR'])
print(json.dumps({'hashes':hashes,'unavailable':sorted(unavailable)}))
"""
            account_proof=json.loads(docker('exec',project+'-control','python3','-c',account_code,timeout=2000).stdout)
            import pwd
            import grp
            host_ids={value for account in pwd.getpwall() for value in (account.pw_uid,account.pw_gid)}
            host_ids.update(group.gr_gid for group in grp.getgrall())
            host_hashes={name:hashlib.sha256((Path('/etc')/name).read_bytes()).hexdigest()
                for name in ('passwd','group')}
            record('control_collision_preflight_observes_actual_WSL_accounts',
                account_proof['hashes']==host_hashes and host_ids<=set(account_proof['unavailable']),
                host_account_sha256=host_hashes,control_host_account_sha256=account_proof['hashes'])
        def assign_endpoint(cid, revision, control_port, passive_min, passive_max):
            return invoke('ftp-endpoint-set',cid,'--revision',str(revision),'--control-port',str(control_port),
                          '--passive-min',str(passive_min),'--passive-max',str(passive_max),'--json')

        def configured_ftp_range(c):
            service=json.loads((c['config']/'compose.json').read_text())['services']['c'+c['customer']['id']+'_ftp']
            env=service['environment']
            return (int(env['FTP_PASV_MIN']),int(env['FTP_PASV_MAX']),service.get('ports',[]))

        customers=[]
        for tenant in ('a','b'):
            customer=invoke('create','Disposable '+tenant,'--json')
            if check_ftp_endpoints:
                cid=customer['id']
                initial=invoke('ftp-endpoint',cid,'--json')
                record(tenant+'_new_customer_has_no_desired_FTPS_ports',initial==dict(
                    customer_id=cid,revision=0,control_port=None,passive_min=None,passive_max=None))
                if tenant=='b':
                    refused=run(*cli,'ftp-endpoint-set',cid,'--revision','0','--control-port','38121',
                                '--passive-min','38020','--passive-max','38022','--json',check=False)
                    record('B_passive_range_overlapping_A_control_is_refused_without_change',
                           refused.returncode==1 and invoke('ftp-endpoint',cid,'--json')==initial)
                control_port,low,high=(38021,38030,38032) if tenant=='a' else (38121,38130,38132)
                assigned=assign_endpoint(cid,0,control_port,low,high)
                record(tenant+'_desired_FTPS_ports_persist_and_retry',assigned==dict(
                    customer_id=cid,revision=1,control_port=control_port,passive_min=low,passive_max=high)
                    and assigned==assign_endpoint(cid,0,control_port,low,high)==invoke('ftp-endpoint',cid,'--json'))
                if tenant=='a':
                    check_ports=('ftp-endpoint-check',cid,'--json')
                    clear=invoke(*check_ports)
                    record('A_assigned_ports_clear_in_Docker_inventory',clear==dict(assigned,docker_tcp_conflicts=[]))
                    name=project+'-reserved-port'
                    containers.add(name)
                    docker('create','--pull','never','--name',name,'--label',LABEL+'='+project,
                           '--label','com.docker.compose.project='+project,
                           '--publish',f'127.0.0.1:{low}:21/tcp',images['helper'],'true')
                    occupied=run(*cli,*check_ports,check=False)
                    record('A_FTPS_check_identifies_port_on_unstarted_container',
                           occupied.returncode==1 and json.loads(occupied.stdout)==dict(assigned,docker_tcp_conflicts=[low]))
                    owned_remove(name)
                    record('A_FTPS_port_clear_after_container_removal',invoke(*check_ports)==clear)
            storage=invoke('storage-reserve',customer['id'],'--size-mib','512','--inodes','4096',
                '--request-id',project+'-'+tenant+'-storage','--revision','1','--json')
            spec=dict(resource_id=storage['storage_id'],filesystem_uuid=storage['filesystem_uuid'],
                      size_bytes=storage['size_bytes'],inode_limit=storage['inode_limit'])
            prepared.append(spec);volumes.add('meowhome-'+storage['storage_id'])
            site=invoke('site-create',customer['id'],tenant+'.runtime.test','--json')
            second_site=(invoke('site-create',customer['id'],'second-a.runtime.test','--json')
                         if ftp_enabled and tenant=='a' else None)
            if args.ftp_installed:
                customer_ftp_settings(1 if check_ftp_endpoints or tenant=='b' else 0)
                dormant_account={'name':tenant+'dormant','password':secrets.token_hex(24)}
                reserve=('ftp-resource-reserve',customer['id'],'--request-id',project+'-'+tenant+'-account','--json')
                resource=invoke(*reserve)
                record(tenant+'_installed_FTP_resource_retry_is_stable',resource==invoke(*reserve))
                rid=resource['id']
                create=['ftp-account-create',rid,dormant_account['name']]
                def create_account(selected_site, *, check=True):
                    return run(*cli,*create,selected_site,'--password-stdin','--json',
                               input=dormant_account['password']+'\n',check=check)
                if tenant=='b':
                    refused=create_account(customers[0]['site']['id'],check=False)
                    record('B_FTP_account_refuses_A_site',refused.returncode==1)
                created=json.loads(create_account(site['id']).stdout)
                account=invoke('ftp-account',rid,'--json')
                record(tenant+'_installed_FTP_account_starts_disabled_and_retries',
                       account==dict(resource_id=rid,username=dormant_account['name'],site_ids=[site['id']],
                                     enabled=False,revision=1)
                       and created==dict(account,created=True)
                       and json.loads(create_account(site['id']).stdout)==dict(account,created=False))
                enabled=invoke('ftp-account-enable',rid,'--revision','1','--json')
                disabled=invoke('ftp-account-disable',rid,'--revision',str(enabled['revision']),'--json')
                stale=run(*cli,'ftp-account-enable',rid,'--revision','1','--json',check=False)
                record(tenant+'_installed_FTP_disable_rejects_stale_enable',stale.returncode==1
                       and disabled==dict(account,revision=3) and invoke('ftp-account',rid,'--json')==disabled)
                enabled=invoke('ftp-account-enable',rid,'--revision','3','--json')
                record(tenant+'_installed_FTP_desired_enable_keeps_customer_suspended',
                       enabled==dict(account,enabled=True,revision=4)
                       and enabled==invoke('ftp-account-enable',rid,'--revision','3','--json')
                       and any(row['id']==customer['id'] and row['status']=='suspended' for row in invoke('list','--json')))
            explicit_web_only=args.managed_start or (check_ftp_endpoints and tenant=='a')
            result=(control('prepare',{'customer_id':customer['id'],'request_id':project+'-'+tenant+'-runtime','revision':1})
                if args.control and tenant=='a' else invoke('runtime-prepare',customer['id'],'--request-id',project+'-'+tenant+'-runtime',
                    '--revision','1',*(['--web-only'] if explicit_web_only else []),'--json'))
            identity=invoke('runtime',customer['id'],'--json')
            record(tenant+'_installed_profile_v2_preparation',identity.get('profile_id')=='isolated-v2' and
                result.get('prepared') is True and result.get('services_started') is False and
                result.get('customer_status')=='suspended' and result.get('storage_id')==storage['storage_id'])
            config=configuration_path(result)
            record(tenant+'_canonical_configuration',config==base/'.hosting-runtime'/customer['id'])
            customers.append(dict(tenant=tenant,customer=customer,identity=identity,storage=storage,
                site=site,config=config,sites=[site]+([second_site] if second_site else []),
                host=tenant+'.runtime.test'))
            if args.ftp_installed:
                customers[-1]['dormant_account']=dormant_account
                record(tenant+'_installed_FTP_opt_in',result.get('ftp_prepared',False)==(tenant=='b') and
                    invoke('runtime-config',customer['id'],'--json')['version']==(1 if tenant=='a' else 2))
        if check_web:
            progress('checking prepared web-only runtimes')
            before_check = invoke('list', '--json')
            revisions = {row['id']: row['revision'] for row in before_check}
            checks = []
            for c in customers:
                customer_id = c['customer']['id']
                revision = revisions[customer_id]
                command = ('runtime-check-web', customer_id, '--revision', str(revision), '--json')
                checked = invoke(*command)
                config = invoke('runtime-config', customer_id, '--json')
                record(c['tenant']+'_installed_web_check_reports_prepared_manifest',
                    checked.get('customer_id') == customer_id and checked.get('expected_revision') == revision and
                    re.fullmatch(r'[0-9a-f]{64}', checked.get('source_sha256', '')) is not None and
                    checked.get('manifest_sha256') == config['manifest_sha256'])
                record(c['tenant']+'_installed_web_check_is_repeatable', invoke(*command) == checked)
                checks.append(checked)
            scopes = {check['compose_project'] for check in checks}
            record('installed_web_check_keeps_A_and_B_suspended_and_idle',
                len(scopes) == 2 and invoke('list', '--json') == before_check and
                all(row['status'] == 'suspended' for row in before_check) and
                all(not docker('ps', '-aq', '--filter', 'label=com.docker.compose.project='+scope).stdout.strip()
                    for scope in scopes))
        if update_enabled:
            receipt['update_scope']='Inactive installed CLI configuration update; fixture apps started manually afterward. No installed activation, FTP, public ingress or boot behavior.'
            if args.ftp_installed:
                receipt['update_scope']='Installed CLI FTP opt-in preparation/upgrade/recovery for suspended customers; manual dormant fixture startup; synthetic locally trusted certificate; no public ingress, activation or boot acceptance.'
            def file_snapshot(path):
                # Credential bytes remain only in memory; never emit this snapshot.
                result={}
                for entry in [path,*sorted(path.rglob('*'))]:
                    st=entry.lstat()
                    result[str(entry.relative_to(path))]=(st.st_uid,st.st_gid,st.st_mode & 0o7777,
                        st.st_ino,st.st_mtime_ns,entry.read_bytes() if entry.is_file() else None)
                return result
            a,b=customers;cid=a['customer']['id']
            old=(control('config',{'customer_id':cid}) if args.control else invoke('runtime-config',cid,'--json'))['manifest_sha256']
            if check_ftp_endpoints:
                b_id=b['customer']['id']
                before_change=file_snapshot(b['config'])
                web_check=invoke('runtime-check-web',cid,'--revision','1','--json')
                refreshed=invoke('runtime-update',cid,'--revision','1','--expected-manifest',old,'--web-only','--json')
                record('A_remains_web_only_while_B_has_FTP',
                       web_check['manifest_sha256']==old and refreshed['updated'] and not refreshed.get('ftp_prepared')
                       and not refreshed['services_started'] and invoke('runtime-config',cid,'--json')['manifest_sha256']==old
                       and file_snapshot(b['config'])==before_change)
                env_file=base/'.env'
                original_env=env_file.read_text()
                collision_env,changes=re.subn(r'^FTP_PORT=21$', 'FTP_PORT=38130', original_env, flags=re.MULTILINE)
                if changes!=1:
                    raise RuntimeError('Private fixture control port is missing or ambiguous')
                b_manifest=invoke('runtime-config',b_id,'--json')['manifest_sha256']
                downgrade=run(*cli,'runtime-update',b_id,'--revision','1','--expected-manifest',b_manifest,
                              '--web-only','--json',check=False,timeout=2000)
                record('B_FTP_bundle_refuses_web_only_downgrade',
                       downgrade.returncode==1 and file_snapshot(b['config'])==before_change)
                try:
                    env_file.write_text(collision_env)
                    conflict=run(*cli,'runtime-update',b_id,'--revision','1','--expected-manifest',b_manifest,
                                 '--json',check=False,timeout=2000)
                    record('B_update_refuses_new_private_control_collision_before_bundle_changes',
                           conflict.returncode==1 and 'overlaps configured private ports' in conflict.stderr
                           and file_snapshot(b['config'])==before_change)
                finally:
                    env_file.write_text(original_env)
                changed=assign_endpoint(b_id,1,38221,38230,38232)
                recovered=invoke('runtime-recover',b_id,'--json')
                record('B_recovery_preserves_published_FTPS_range_after_desired_edit',
                       changed['revision']==2 and recovered.get('recovered') and not recovered['services_started']
                       and configured_ftp_range(b)==(38130,38132,[]) and file_snapshot(b['config'])==before_change)
                cleared=invoke('ftp-endpoint-clear',b_id,'--revision','2','--json')
                record('B_released_desired_FTPS_ports_retain_revision_and_published_bundle',
                       cleared==dict(customer_id=b_id,revision=3,control_port=None,passive_min=None,passive_max=None)
                       and invoke('ftp-endpoint',b_id,'--json')==cleared and file_snapshot(b['config'])==before_change)
                assign_endpoint(b_id,3,38121,38130,38132)
                assign_endpoint(cid,1,38321,38330,38332)
            if args.ftp_installed:
                unchanged=file_snapshot(a['config'])
                recovered=invoke('runtime-recover',cid,'--json')
                record('web_only_recovery_survives_global_FTP_enablement',
                    recovered.get('recovered') and not recovered.get('ftp_prepared',False) and
                    not recovered['services_started'] and file_snapshot(a['config'])==unchanged)
            if args.control:
                recovered=control('recover',{'customer_id':cid})
                record('control_recovery_keeps_apps_inactive',recovered.get('services_started') is False)
            def secret_snapshot():
                result={}
                for name in ('db-root','db-app'):
                    path=a['config']/'secrets'/name;st=path.stat()
                    result[name]=(st.st_uid,st.st_gid,st.st_mode & 0o7777,path.read_bytes())
                return result
            secrets_before=secret_snapshot()
            b_before=file_snapshot(b['config'])
            a['site']=invoke('site-domains',a['site']['id'],'updated-a.runtime.test',
                '--revision',str(a['site']['revision']),'--json')
            new_site=invoke('site-create',cid,'new-a.runtime.test','--json')
            a['sites']=[a['site'],new_site];a['new_site']=new_site;a['host']='updated-a.runtime.test'
            original_prepare=['runtime-prepare',cid,'--request-id',project+'-a-runtime','--revision','1','--json']
            unchanged=file_snapshot(base/'.hosting-runtime')
            refused=run(*cli,*original_prepare,check=False,timeout=2000)
            record('ordinary_prepare_refuses_changed_site_configuration',refused.returncode!=0 and
                file_snapshot(base/'.hosting-runtime')==unchanged)
            stale='0'*64 if old!='0'*64 else '1'*64
            update=['runtime-update',cid,'--revision','1','--expected-manifest',old,'--json']
            def update_refused(digest):
                if args.control:
                    response=control('update',{'customer_id':cid,'revision':1,'expected_manifest':digest},check=False)
                    return response['status']>=400 and response['body'].get('ok') is False
                return run(*cli,'runtime-update',cid,'--revision','1','--expected-manifest',digest,'--json',
                    check=False,timeout=2000).returncode!=0
            record('stale_manifest_update_refused_before_changes',update_refused(stale) and
                file_snapshot(base/'.hosting-runtime')==unchanged)
            def check_stopped_reference(kind,mount,expected_source=None):
                name=project+'-update-ref-'+kind;containers.add(name)
                docker('create','--name',name,'--label',LABEL+'='+project,
                    '--label','com.docker.compose.project='+project,'--network','none','--read-only',
                    '--cap-drop','ALL','--memory','64m','--pids-limit','32','--mount',mount,
                    images['helper'],'python3','-c','pass')
                if expected_source is not None:
                    source=docker('inspect','--format',
                        '{{range .Mounts}}{{if eq .Destination "/test-config"}}{{.Source}}{{end}}{{end}}',name).stdout.strip()
                    record('external_alias_is_preserved_in_Docker_mount_source',source==str(expected_source))
                record(kind+'_stopped_reference_blocks_update',update_refused(old) and
                    file_snapshot(base/'.hosting-runtime')==unchanged)
                owned_remove(name)
            check_stopped_reference('config_bind',
                'type=bind,src='+str(a['config']/'httpd.conf')+',dst=/test-config,readonly')
            check_stopped_reference('volume_only','type=volume,src=meowhome-'+a['storage']['storage_id']+
                ',dst=/web,volume-subpath=web,volume-nocopy')
            if args.managed_stop:
                def inherited_reference(source, suffix):
                    holder=project+'-alias-holder-'+suffix
                    consumer=project+'-alias-consumer-'+suffix
                    for name in (holder,consumer):containers.add(name)
                    common=['--label',LABEL+'='+project,'--label','com.docker.compose.project='+project,
                            '--network','none','--read-only','--cap-drop','ALL','--memory','64m','--pids-limit','32']
                    docker('create','--name',holder,*common,'--mount',
                        'type=bind,src='+str(source)+',dst=/test-config,readonly',images['helper'],'python3','-c','pass')
                    docker('create','--name',consumer,*common,'--volumes-from',holder+':ro',
                        images['helper'],'python3','-c','pass')
                    owned_remove(holder)
                    observed=json.loads(docker('inspect',consumer).stdout)[0]
                    alias=next(m['Source'] for m in observed['Mounts'] if m['Destination']=='/test-config')
                    record(suffix+'_inherited_alias_is_daemon_only',
                        alias.startswith('/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/') and
                        not Path(alias).exists() and not observed['HostConfig'].get('Mounts') and
                        not observed['HostConfig'].get('Binds'))
                    return consumer
                for kind,source in (('file',a['config']/'httpd.conf'),('directory',a['config']),('ancestor',base)):
                    consumer=inherited_reference(source,'update-'+kind)
                    denied=run(*cli,*update,check=False,timeout=2000)
                    record('inherited_'+kind+'_alias_blocks_update',denied.returncode!=0 and
                        denied.stderr.strip()=='Hosting operation refused: Customer runtime is referenced by a container' and
                        file_snapshot(base/'.hosting-runtime')==unchanged)
                    owned_remove(consumer)
                unrelated_alias=inherited_reference(b['config']/'httpd.conf','unrelated-B')
            if args.control:
                alias_root=Path(tempfile.mkdtemp(prefix=project+'-alias-',dir='/var/tmp'))
                alias=alias_root/'bundle'
                try:
                    alias.symlink_to(a['config'],target_is_directory=True)
                    alias_source=alias/'httpd.conf'
                    check_stopped_reference('external_alias',
                        'type=bind,src='+str(alias_source)+',dst=/test-config,readonly',alias_source)
                finally:
                    alias.unlink(missing_ok=True)
                    alias_root.rmdir()
            updated=(control('update',{'customer_id':cid,'revision':1,'expected_manifest':old}) if args.control else invoke(*update))
            fresh=(control('config',{'customer_id':cid}) if args.control else invoke('runtime-config',cid,'--json'))['manifest_sha256']
            record('inactive_configuration_update_preserves_secrets_and_B',updated.get('updated') is True and
                updated.get('services_started') is False and updated.get('customer_status')=='suspended' and
                fresh!=old and secret_snapshot()==secrets_before and
                file_snapshot(b['config'])==b_before)
            if args.managed_stop:
                record('unrelated_B_alias_does_not_block_A_update',
                    docker('inspect',unrelated_alias,check=False).returncode==0)
                owned_remove(unrelated_alias)
            after=file_snapshot(base/'.hosting-runtime')
            repeated=invoke(*update)
            comparable={**updated,'configuration':str(configuration_path(updated))}
            record('identical_old_manifest_update_retry_is_unchanged',repeated==comparable and
                file_snapshot(base/'.hosting-runtime')==after)
            if args.control:
                manager=json.loads(docker('inspect',project+'-control').stdout)[0]
                record('control_manager_survives_update',manager['Id']==row['Id'] and
                    manager['State']['Running'] and manager['State']['StartedAt']==row['State']['StartedAt'])
            prepared_updated=invoke(*original_prepare)
            record('ordinary_prepare_accepts_updated_bundle_without_activation',
                prepared_updated.get('prepared') is True and prepared_updated.get('services_started') is False and
                file_snapshot(base/'.hosting-runtime')==after and file_snapshot(b['config'])==b_before)
            if args.ftp_installed:
                if check_ftp_endpoints:
                    record('A_explicit_FTP_upgrade_uses_latest_desired_range_and_neither_tenant_publishes_ports',
                           configured_ftp_range(a)==(38330,38332,[]) and configured_ftp_range(b)==(38130,38132,[]))
                empty_hash=hashlib.sha256(json.dumps({'users.txt':'','users.d':{}},
                    sort_keys=True,separators=(',',':')).encode()).hexdigest()
                for c in customers:
                    meta=invoke('runtime-config',c['customer']['id'],'--json')
                    current_state=ftp_state(c,operation='inspect')
                    record(c['tenant']+'_installed_FTP_generation_is_deny_all',meta['version']==2 and
                        meta['ftp_state']=={k:current_state[k] for k in ('image_id','auth_sha256','generation_sha256')} and
                        current_state['auth_sha256']==empty_hash)
                    before_recovery=file_snapshot(c['config'])
                    recovered=invoke('runtime-recover',c['customer']['id'],'--json')
                    record(c['tenant']+'_installed_FTP_recovery_preserves_bundle_and_generation',
                        recovered.get('ftp_prepared') and recovered.get('recovered') and
                        not recovered['services_started'] and file_snapshot(c['config'])==before_recovery and
                        ftp_state(c,operation='inspect')==current_state)
        receipt['storage_helper_fixture_image_id']=docker('image','inspect',project+'-storage','--format','{{.Id}}').stdout.strip()
        merged = {section: {} for section in ('services', 'volumes', 'networks')}
        for c in customers:
            cid, uid = c['customer']['id'], c['identity']['uid']
            volume='meowhome-'+c['storage']['storage_id']
            config=c['config']
            # Only the app credential is read, only for fixed SQL readiness, never emitted.
            c['password']=(config/'secrets/db-app').read_text().strip()
            bundle={'compose':json.loads((config/'compose.json').read_text()),
                    'files':{n:(config/n).read_text() for n in ('httpd.conf','fpm.conf')}}
            c['web_bundle']=bundle
            if args.control:
                binds=[m['source'] for service in bundle['compose']['services'].values()
                    for m in service.get('volumes',[]) if isinstance(m,dict) and m.get('type')=='bind']
                record(c['tenant']+'_rendered_bind_paths_use_host_base',bool(binds) and
                    all(Path(p).is_relative_to(base) for p in binds))
            other = next(x['site']['id'] for x in customers if x is not c)
            app = APPLICATION.replace('__MARKER__', json.dumps(c['tenant'])).replace('__OTHER__', json.dumps(other))
            name=project+'-init-'+c['tenant']; containers.add(name)
            docker('run', '--pull','never','--name',name,'--label',LABEL+'='+project,
                '--label','com.docker.compose.project='+project,'--network','none','--read-only',
                '--cap-drop','ALL','--security-opt','no-new-privileges','--user',f'{uid}:{uid}',
                '--memory','64m','--pids-limit','32','--mount',
                f'type=volume,src={volume},dst=/web,volume-subpath=web', images['helper'], 'python3','-c',
                "import pathlib,sys; p=pathlib.Path('/web')/sys.argv[1];assert p.is_dir(); assert (p.stat().st_uid,p.stat().st_gid,p.stat().st_mode & 0o7777)==(0,int(sys.argv[3]),0o2770);(p/'index.php').write_text(sys.argv[2]);(p/'.htaccess').write_text('RewriteEngine On\\nRewriteRule ^rewritten$ index.php [L]\\n')",
                c['site']['id'], app,str(uid))
            owned_remove(name)
            if update_enabled and c.get('new_site'):
                name=project+'-init-updated-site';containers.add(name)
                docker('run','--pull','never','--name',name,'--label',LABEL+'='+project,
                    '--label','com.docker.compose.project='+project,'--network','none','--read-only',
                    '--cap-drop','ALL','--security-opt','no-new-privileges','--user',f'{uid}:{uid}',
                    '--memory','64m','--pids-limit','32','--mount',
                    f'type=volume,src={volume},dst=/web,volume-subpath=web',images['helper'],'python3','-c',
                    "import pathlib,sys;p=pathlib.Path('/web')/sys.argv[1];s=p.stat();assert (s.st_uid,s.st_gid,s.st_mode & 0o7777)==(0,int(sys.argv[3]),0o2770);(p/'index.php').write_text(sys.argv[2])",
                    c['new_site']['id'],UPDATED_SITE,str(uid))
                owned_remove(name)
            for section in merged:
                record(c['tenant']+'_'+section+'_disjoint', not (merged[section].keys() & bundle['compose'][section].keys()))
                merged[section].update(bundle['compose'][section])
            c['prefix']='c'+cid
        if ftp_enabled:
            receipt['ftp_scope']='Installed operator commands on suspended customers, manually started active FTPS fixture projections, private bridge and verified fixture TLS names.'
            for c in customers:
                c['ftp_accounts']=[{'name':c['tenant']+'single','password':secrets.token_hex(24),
                    'site_ids':[c['site']['id']],'enabled':True}]
                if c['tenant']=='a':
                    c['ftp_accounts'] += [
                        {'name':'amulti','password':secrets.token_hex(24),
                         'site_ids':[x['id'] for x in c['sites']],'enabled':True},
                        {'name':'adisabled','password':secrets.token_hex(24),
                         'site_ids':[c['site']['id']],'enabled':False}]
                    if ftp_refresh:
                        c['ftp_accounts'].append({'name':'arevoked','password':secrets.token_hex(24),
                            'site_ids':[c['site']['id']],'enabled':True})
                for account in c['ftp_accounts']:
                    rid=invoke('ftp-resource-reserve',c['customer']['id'],'--request-id',
                               project+'-'+account['name'],'--json')['id']
                    created=invoke('ftp-account-create',rid,account['name'],*account['site_ids'],
                                   '--password-stdin','--json',input=account['password']+'\n')
                    record(account['name']+'_installed_account_created_disabled',
                           created['created'] and not created['enabled'] and created['revision']==1)
                    state=(invoke('ftp-account-enable',rid,'--revision','1','--json')
                           if account['enabled'] else created)
                    account.update(resource_id=rid,revision=state['revision'])

            projection_code="""import json,pathlib,sys
base=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(base/'tools'))
from hosting import HostingStore
from hosting_runtime import render_ftp_runtime
from ftp import meowftp
request=json.load(sys.stdin);store=HostingStore(base/'state/hosting.sqlite');out={}
for item in request['customers']:
 cid=item['customer']['id']
 current=next(c for c in store.list_customers() if c['id']==cid)
 if current['status']!='suspended':raise RuntimeError('Expected suspended fixture')
 customer={**current,'status':'active'}
 out[cid]=render_ftp_runtime(customer,item['identity'],item['storage'],item['sites'],
  meowftp.customer_account_records(cid,store),request['image'],str(base),'127.0.0.1',21000,21002)
print(json.dumps(out))
"""
            def ftp_projection(customers):
                return json.loads(run('python3','-c',projection_code,str(base),input=json.dumps({
                    'image':images['ftp'],'customers':[{'customer':c['customer'],'identity':c['identity'],
                    'storage':c['storage'],'sites':c['sites']}
                    for c in customers]})).stdout)

            def publish_ftp(c, projection, state):
                """Exercise shipped composition/publisher; activation remains fixture-only."""
                cid=c['customer']['id']
                old=invoke('runtime-config',cid,'--json')['manifest_sha256']
                code="""import json,pathlib,sys
base=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(base/'tools'))
from hosting_runtime import with_ftp_runtime
from hosting_runtime_files import read_runtime_snapshot,read_manifest,replace_runtime
from hosting_provision import _require_idle_runtime
from hosting_storage import StorageSpec
r=json.load(sys.stdin);cid=r['customer'];uid=r['uid'];gid=r['gid']
spec=StorageSpec(r['storage']['storage_id'],r['storage']['filesystem_uuid'],
 r['storage']['size_bytes'],r['storage']['inode_limit'])
path=base/'.hosting-runtime'/cid
bundle=with_ftp_runtime(r['web'],r['projection'],r['state'],r['certificate'])
before=read_runtime_snapshot(base,cid,uid,gid)
def idle():_require_idle_runtime(base,spec,path)
replace_runtime(base,cid,uid,gid,bundle,expected_manifest_sha256=r['expected'],check_idle=idle)
after=read_runtime_snapshot(base,cid,uid,gid)
def fingerprint():
 return {str(p.relative_to(path)):(p.stat().st_ino,p.stat().st_mtime_ns,p.read_bytes())
  for p in path.rglob('*') if p.is_file()}
settled=fingerprint()
replace_runtime(base,cid,uid,gid,bundle,expected_manifest_sha256=r['expected'],check_idle=idle)
print(json.dumps({'manifest':read_manifest(base,cid,uid,gid),
 'secrets_preserved':before['secrets']==after['secrets'],
 'exact_retry_unchanged':settled==fingerprint(),
 'compose_matches':after['compose']==bundle['compose'],
 'pem_private':(path/'ftp-vsftpd.pem').stat().st_mode & 0o777 == 0o600}))
"""
                result=json.loads(run('python3','-c',code,str(base),input=json.dumps({
                    'customer':cid,'uid':c['identity']['uid'],'gid':c['identity']['gid'],
                    'storage':c['storage'],'web':c['web_bundle'],'projection':projection,
                    'state':state,'certificate':c['ftp_certificate'],'expected':old})).stdout)
                metadata=invoke('runtime-config',cid,'--json')
                record(c['tenant']+'_FTP_bundle_published_generation',metadata==result['manifest'] and
                    metadata['version']==2 and metadata['ftp_state']=={k:state[k] for k in
                    ('image_id','auth_sha256','generation_sha256')},manifest_sha256=metadata['manifest_sha256'])
                record(c['tenant']+'_FTP_bundle_preserves_SQL_and_exact_retry',
                    result['secrets_preserved'] and result['exact_retry_unchanged'])
                record(c['tenant']+'_FTP_bundle_private_PEM_and_compose',
                    result['pem_private'] and result['compose_matches'])
                return json.loads((c['config']/'compose.json').read_text())

            projections=ftp_projection(customers)
            for c in customers:
                projection=projections[c['customer']['id']]
                config=base/('fixture-tls-'+c['tenant']);config.mkdir(mode=0o700)
                c['ftp_server_name']='ftp-'+c['tenant']+'.runtime.test'
                # A synthetic CA/server certificate is confined to this FTP fixture.
                run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN='+c['ftp_server_name'],'-addext','subjectAltName=DNS:'+c['ftp_server_name'],
                    '-keyout',str(config/'key.pem'),'-out',str(config/'ca.pem'))
                (config/'key.pem').chmod(0o600);(config/'ca.pem').chmod(0o644)
                c['ftp_ca']=(config/'ca.pem').read_text()
                c['ftp_certificate']=(config/'key.pem').read_text()+(config/'ca.pem').read_text()
                c['ftp_auth']=projection['auth']
                expected_state={'ready':True,'image_id':images['ftp'],
                    'uid':c['identity']['uid'],'gid':c['identity']['gid']}
                record(c['tenant']+'_canonical_ftp_state_ready',ftp_state(c)==expected_state)
                record(c['tenant']+'_canonical_ftp_state_readonly_verify_before_start',
                    ftp_state(c,verify_only=True)==expected_state)
                if args.ftp_bundle:
                    published_compose=publish_ftp(c,projection,ftp_state(c,operation='inspect'))
                else:
                    for filename,text in {**projection['files'],'vsftpd.pem':c['ftp_certificate']}.items():
                        path=c['config']/('ftp-'+filename);path.write_text(text)
                        path.chmod(0o600 if filename=='vsftpd.pem' else 0o644)
                for section,definitions in projection['compose'].items():
                    for key,value in definitions.items():
                        if key in merged[section]:
                            record(c['tenant']+'_ftp_shared_volume_equal',section=='volumes' and merged[section][key]==value)
                        else:merged[section][key]=value
                if args.ftp_bundle:
                    for section in merged:
                        merged[section].update(published_compose[section])
            # A customer-owned relative symlink must not extend a single-site chroot.
            c=customers[0];name=project+'-ftp-symlink';containers.add(name)
            docker('run','--pull','never','--name',name,'--label',LABEL+'='+project,
                '--label','com.docker.compose.project='+project,'--network','none','--read-only','--cap-drop','ALL',
                '--user',str(c['identity']['uid'])+':'+str(c['identity']['gid']),
                '--memory','64m','--pids-limit','32','--mount','type=volume,src=meowhome-'+c['storage']['storage_id']+
                ',dst=/web,volume-subpath=web',images['helper'],'python3','-c',
                "import pathlib,sys;p=pathlib.Path('/web');(p/sys.argv[2]/'unassigned-marker').write_text('unassigned');(p/sys.argv[1]/'escape').symlink_to('../'+sys.argv[2])",
                c['site']['id'],c['sites'][1]['id'])
            owned_remove(name)
        for section in ('services','networks'):
            for definition in merged[section].values(): definition.setdefault('labels',{})[LABEL]=project
        manifest.write_text(json.dumps(merged)); manifest.chmod(0o600)
        for c in customers:
            c['compose_command']=['compose','-p',project,'-f',str(manifest)]
        if args.managed_stop or args.managed_start:
            code="import sys;sys.path.insert(0,sys.argv[1]+'/tools');from hosting_runtime import runtime_project_name;print(runtime_project_name(sys.argv[2],sys.argv[1]))"
            for c in customers:
                scope=run('python3','-c',code,str(base),c['customer']['id']).stdout.strip()
                customer_scopes[scope]=c
                c['compose_command']=['compose','--project-name',scope,'--project-directory',str(c['config']),
                    '--env-file','/dev/null','--file',str(c['config']/'compose.json')]
            if args.managed_start:
                receipt['start_scope']='Installed web-only CLI startup and isolation checks with FTP enabled as the project preparation default.'
                capacity=invoke('capacity','--json')
                record('managed_web_admission_accounts_for_both_reserved_images',
                    capacity=={'storage_budget_mib':1024,'reserved_storage_mib':1024,
                               'runtime_slots':2,'occupied_runtime_slots':0})
                extra=invoke('create','Disposable storage cap check','--json')
                refused=run(*cli,'storage-reserve',extra['id'],'--size-mib','64','--inodes','4096',
                            '--request-id',project+'-over-budget','--revision','1','--json',check=False)
                record('managed_web_admission_refuses_storage_beyond_project_budget',
                    refused.returncode==1 and invoke('capacity','--json')==capacity)
                for c in customers:
                    customer_id=c['customer']['id']
                    command=('runtime-start-web',customer_id,'--request-id',project+'-'+c['tenant']+'-managed-start',
                             '--revision',str(revisions[customer_id]),'--json')
                    started=invoke(*command)
                    record(c['tenant']+'_managed_start_verified_and_active',
                        started.get('customer_status')=='active' and started.get('readiness_verified') is True)
                    running=service_metadata(c)
                    record(c['tenant']+'_managed_start_has_three_running_services',
                        len(running)==3 and all(service['state']=='running' for service in running))
                    retry=invoke(*command)
                    record(c['tenant']+'_managed_start_exact_retry_does_not_restart_services',
                        retry.get('already_completed') is True and retry.get('readiness_verified') is None and
                        service_metadata(c)==running)
                    healthy=invoke('runtime-health-web',customer_id,'--json')
                    record(c['tenant']+'_managed_web_health_verifies_live_services_without_restart',
                        healthy=={'customer_id':customer_id,'customer_status':'active',
                                  'revision':started['revision'],'readiness_verified':True} and
                        service_metadata(c)==running)
            else:
                for c in customers:
                    docker(*c['compose_command'],'up','-d','--no-build','--pull','never')
        else:
            docker('compose','-p',project,'-f',str(manifest),'up','-d','--no-build','--pull','never')
        def start_observer(c):
            name=project+'-observer-'+c['tenant']; containers.add(name); c['observer']=name
            docker('run','-d','--pull','never','--name',name,'--label',LABEL+'='+project,
                '--label','com.docker.compose.project='+project,'--network',c['network'],'--read-only',
                '--cap-drop','ALL','--security-opt','no-new-privileges','--memory','64m','--pids-limit','32',
                images['helper'],'python3','-c','import time;time.sleep(600)')
        for c in customers:
            for role in ('web','php','db'):
                service=c['prefix']+'_'+role
                name=docker(*c['compose_command'],'ps','-q',service).stdout.strip()
                if not name: raise RuntimeError('Missing fixture service')
                name=json.loads(docker('inspect','--format','{{json .Name}}',name).stdout).lstrip('/')
                containers.add(name); c[role]=name
                runtime=json.loads(docker('inspect',name).stdout)[0]
                record(c['tenant']+'_'+role+'_actual_boundaries',
                    runtime['Image']==images[role] and not runtime['HostConfig'].get('PortBindings') and
                    runtime['HostConfig']['ReadonlyRootfs'] and
                    (role=='web' or runtime['HostConfig']['NetworkMode']=='none'))
            deadline=time.monotonic()+60; ready=False
            while time.monotonic()<deadline:
                pid=docker('exec',c['db'],'cat','/proc/1/comm',check=False).stdout.strip()
                sql=docker('exec','--env','MYSQL_PWD',c['db'],'mariadb','--protocol=socket',
                    '--socket=/run/mysqld/mysqld.sock','-uapp','-Dapp','-Nse','SELECT 1',
                    env=dict(os.environ,MYSQL_PWD=c['password']),check=False)
                if pid=='mariadbd' and sql.returncode==0 and sql.stdout.strip()=='1': ready=True; break
                time.sleep(.5)
            record(c['tenant']+'_final_db_app_auth',ready)
            row=json.loads(docker('inspect',c['web']).stdout)[0]
            net=next(iter(row['NetworkSettings']['Networks'].values()))
            c['ips']=[v for v in (net['IPAddress'],net['GlobalIPv6Address']) if v]
            c['ip']=net['IPAddress']; c['network']=next(iter(row['NetworkSettings']['Networks']))
            start_observer(c)

        def request(c, host, path='/index.php', *, nonce=None):
            nonce=nonce or secrets.token_hex(16)
            marker=c['tenant']+':'+nonce
            response=json.loads(docker('exec',c['observer'],'python3','-c',HTTP,c['ip']+':8080',host,path,nonce).stdout)
            response['write_verified']=verified_web_write(response,marker,c['identity']['uid'],c['identity']['gid'])
            if response['write_verified']:
                c['web_marker']=marker
            return response
        for c in customers:
            deadline=time.monotonic()+30
            while True:
                response=request(c,c['host'])
                if response['status']==200 or time.monotonic()>=deadline: break
                time.sleep(.5)
            record(c['tenant']+'_HTTP_PHP_SQL_own_write',response['write_verified'],response=response)
            record(c['tenant']+'_htaccess_rewrite',request(c,c['host'],'/rewritten')['write_verified'])
            record(c['tenant']+'_unknown_host_denied',request(c,'unknown.runtime.test')['status']==403)
        a,b=customers
        record('B_host_on_A_denied',request(a,'b.runtime.test')['status']==403)
        blocked=json.loads(docker('exec',a['observer'],'python3','-c',TCP,json.dumps(b['ips'])).stdout)
        record('A_cannot_reach_B_web',bool(blocked) and all(blocked),addresses=b['ips'],blocked=blocked)
        record('B_continues_HTTP',request(b,'b.runtime.test')['write_verified'])
        if args.managed_start:
            for c in customers:
                owned_remove(c['observer'])
            b_running=service_metadata(b)
            a_id,b_id=(c['customer']['id'] for c in customers)
            before_suspend={row['id']:row for row in invoke('list','--json')}
            stopped=invoke('suspend',a_id,'--revision',str(before_suspend[a_id]['revision']),'--json')
            after_suspend={row['id']:row for row in invoke('list','--json')}
            record('managed_web_admission_releases_completed_stop_slot',
                invoke('capacity','--json')['occupied_runtime_slots']==1)
            record('managed_start_A_installed_suspend_removes_only_A',
                stopped.get('services_stopped') is True and stopped.get('stop_pending') is False and
                after_suspend[a_id]['status']=='suspended' and not service_metadata(a) and
                before_suspend[b_id]==after_suspend[b_id] and after_suspend[b_id]['status']=='active' and
                service_metadata(b)==b_running)
            refused=run(*cli,'runtime-health-web',a_id,'--json',check=False)
            record('managed_web_health_refuses_after_A_suspend',
                refused.returncode==1 and json.loads(refused.stdout)=={'readiness_verified':False,
                    'error':'Managed web runtime health could not be verified.'} and not service_metadata(a))
            after_health=invoke('runtime-health-web',b_id,'--json')
            record('managed_web_health_B_remains_ready_after_A_suspend',
                after_health.get('readiness_verified') is True and service_metadata(b)==b_running)
            start_observer(b)
            record('managed_start_B_continues_HTTP_after_A_suspend',request(b,b['host'])['write_verified'])
            spec=next(item for item in prepared if item['resource_id']==a['storage']['storage_id'])
            progress('recovering the stopped customer after loss of its loop attachment')
            helper('detach',spec)
            recovered=invoke('runtime-recover',a_id,'--json')
            record('managed_web_A_recovers_its_existing_storage_while_suspended',
                recovered.get('recovered') is True and recovered.get('services_started') is False and
                recovered.get('uid')==a['identity']['uid'] and recovered.get('gid')==a['identity']['gid'] and
                recovered.get('storage_id')==spec['resource_id'] and not service_metadata(a))

            def fixture_site_mode(previous, replacement):
                # Mount just this disposable site root. Its children and owners stay intact.
                script = """import os,stat,sys
fd=os.open('/site',os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    gid,previous,replacement=map(int,sys.argv[1:])
    entry=os.fstat(fd)
    assert (entry.st_uid,entry.st_gid,stat.S_IMODE(entry.st_mode))==(0,gid,previous)
    os.fchmod(fd,replacement)
    assert stat.S_IMODE(os.fstat(fd).st_mode)==replacement
finally:
    os.close(fd)"""
                gid=a['identity']['gid']
                docker('run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL',
                       '--user',f'0:{gid}','--security-opt','no-new-privileges','--label',LABEL+'='+project,
                       '--label','com.docker.compose.project='+project,'--mount',
                       f"type=volume,src={recovered['volume']},dst=/site,volume-subpath=web/{a['site']['id']}",
                       '--entrypoint','python3',images['helper'],'-I','-c',script,str(gid),str(previous),str(replacement))

            fixture_site_mode(0o2770,0o2750)
            try:
                invalid=run(*cli,'runtime-start-web',a_id,'--request-id',project+'-a-group-write-missing',
                            '--revision',str(after_suspend[a_id]['revision']),'--json',check=False,timeout=2000)
                refusal=json.loads(invalid.stdout)
                record('managed_web_missing_site_group_write_refuses_A_start',
                    invalid.returncode==1 and refusal.get('failed_phase')=='site-layout' and
                    refusal.get('customer_status')=='suspended' and refusal.get('services_stopped') is True and
                    refusal.get('stop_pending') is False and not service_metadata(a))
                record('managed_web_B_keeps_serving_during_A_permission_error',
                    service_metadata(b)==b_running and request(b,b['host'])['write_verified'])
            finally:
                fixture_site_mode(0o2750,0o2770)
            record('managed_web_restores_exact_site_mode_without_changing_ownership',True)
            restarted=invoke('runtime-start-web',a_id,'--request-id',project+'-a-start-after-recovery',
                '--revision',str(refusal['revision']),'--json')
            record('managed_web_A_starts_after_storage_recovery',restarted.get('readiness_verified') is True)
            record('managed_web_admission_counts_both_active_customers',
                invoke('capacity','--json')['occupied_runtime_slots']==2)
            previous_sql=docker('exec','--env','MYSQL_PWD',a['db'],'mariadb','--protocol=socket',
                '--socket=/run/mysqld/mysqld.sock','-uapp','-Dapp','-Nse','SELECT value FROM probe_marker WHERE id=1',
                env=dict(os.environ,MYSQL_PWD=a['password'])).stdout.strip()
            previous_web=docker('exec',a['php'],'cat','/var/www/'+a['site']['id']+'/own-write').stdout
            record('managed_web_A_retains_SQL_and_PHP_file_after_reattachment',
                previous_sql==a['web_marker'] and previous_web==a['web_marker'])
            record('managed_web_B_continues_HTTP_during_A_recovery',
                service_metadata(b)==b_running and request(b,b['host'])['write_verified'])

            admin_scope = project + '-admin'
            admin_env = dict(fixture_env, COMPOSE_PROJECT_NAME=admin_scope,
                             MEOWHOME_DOCKER_SOCKET=os.environ['DOCKER_HOST'].removeprefix('unix://'))
            # Manager verification requires the installed project's single Compose file.
            # Customize only the disposable operator services and keep their mount contract.
            import yaml
            admin_file = base / 'docker-compose.yml'
            original_compose = admin_file.read_bytes()
            admin_model = yaml.safe_load(original_compose)
            for name in ('ui', 'control'):
                service = admin_model['services'][name]
                service.update(image=admin_scope + '-' + name, container_name=admin_scope + '-' + name)
                service['build']['labels'] = {LABEL: admin_scope}
            admin_model['services']['ui'].pop('ports')
            admin_compose = ('compose', '-p', admin_scope, '--project-directory', str(base),
                             '-f', str(admin_file))
            http_client = (root / 'tests/probe_hosting_suspend_http.py').read_text(encoding='utf-8')

            def admin_http(action):
                result = docker('exec', '-i', admin_scope + '-ui', 'python3', '-', a_id, action,
                                input=http_client, timeout=420)
                return json.loads(result.stdout)

            try:
                admin_file.write_text(yaml.safe_dump(admin_model, sort_keys=False))
                docker(*admin_compose, 'build', 'ui', 'control', env=admin_env, timeout=2000)
                docker(*admin_compose, 'up', '-d', '--no-deps', '--no-build', '--pull', 'never',
                       'ui', 'control', env=admin_env, timeout=120)
                ports = [json.loads(docker('inspect', '--format', '{{json .HostConfig.PortBindings}}',
                                           admin_scope + '-' + service).stdout)
                         for service in ('ui', 'control')]
                record('managed_web_admin_fixture_has_no_published_ports', not any(ports))
                initial = admin_http('view')
                record('managed_web_admin_status_reachable', initial['get_status']==200 and
                       not initial['retry_offered'] and not initial['stop_confirmed'], **initial)

                a_running = service_metadata(a)
                original = {row['id']: row for row in invoke('list', '--json')}
                env_path = base / '.env'
                pinned_env = env_path.read_bytes()
                engine_line = b'MEOWHOME_ENGINE_ID=' + args.engine_id.encode('ascii') + b'\n'
                assert pinned_env.count(engine_line) == 1
                try:
                    # Preserve the inode of the installed UI bind-mounted file.
                    env_path.write_bytes(pinned_env.replace(engine_line, b'MEOWHOME_ENGINE_ID=mismatched-fixture-engine\n'))
                    response = admin_http('submit')
                    record('managed_web_admin_suspend_requires_authentication_and_csrf',
                           response['anonymous_post_status']==401 and response['invalid_csrf_status']==403)
                    pending = invoke('runtime-state', a_id, '--json')
                    suspended = {row['id']: row for row in invoke('list', '--json')}
                    page = admin_http('view')
                    record('managed_web_admin_suspend_exposes_pending_after_engine_refusal',
                           response['post_status']==409 and page['get_status']==200 and page['retry_offered'] and
                           not page['stop_confirmed'] and pending['action']=='suspend' and pending['state']=='pending' and
                           suspended[a_id]['status']=='suspended' and
                           suspended[a_id]['revision']==original[a_id]['revision']+1 and
                           suspended[a_id]['session_generation']==original[a_id]['session_generation']+1,
                           http_status=response['post_status'])
                    record('managed_web_admin_pending_leaves_services_running_and_preserves_B',
                           len(a_running)==3 and service_metadata(a)==a_running and
                           suspended[b_id]==original[b_id] and service_metadata(b)==b_running and
                           request(b,b['host'])['write_verified'])
                finally:
                    env_path.write_bytes(pinned_env)

                retry = admin_http('submit')
                completed = invoke('runtime-state', a_id, '--json')
                page = admin_http('view')
                record('managed_web_admin_retry_confirms_same_stop_receipt',
                       retry['post_status']==303 and retry['redirect_to_status'] and page['get_status']==200 and
                       page['stop_confirmed'] and not page['retry_offered'] and completed['state']=='completed' and
                       completed['request_id']==pending['request_id'] and
                       completed['expected_revision']==pending['expected_revision'],
                       http_status=retry['post_status'])
                after = {row['id']: row for row in invoke('list', '--json')}
                record('managed_web_admin_retry_stops_only_A_and_releases_slot',
                       not service_metadata(a) and after[a_id]==suspended[a_id] and after[b_id]==original[b_id] and
                       service_metadata(b)==b_running and request(b,b['host'])['write_verified'] and
                       invoke('capacity','--json')['occupied_runtime_slots']==1)
            finally:
                try:
                    docker(*admin_compose, 'down', env=admin_env, timeout=120)
                except Exception:
                    receipt['cleanup_errors'].append('Admin fixture Compose cleanup failed')
                admin_file.write_bytes(original_compose)
                for service in ('ui', 'control'):
                    tag = admin_scope + '-' + service
                    try:
                        inspected = docker('image', 'inspect', '--format', '{{json .Config.Labels}}', tag, check=False)
                        if inspected.returncode == 0:
                            if (json.loads(inspected.stdout) or {}).get(LABEL) != admin_scope:
                                raise RuntimeError('Foreign admin fixture image')
                            docker('image', 'rm', tag)
                    except Exception:
                        receipt['cleanup_errors'].append('Admin fixture image cleanup failed')
        if update_enabled:
            record('updated_A_rejects_old_hostname',request(a,'a.runtime.test')['status']==403)
            nonce=secrets.token_hex(16)
            response=request(a,'new-a.runtime.test',nonce=nonce)
            record('new_site_PHP_writes_as_reserved_UID',response['status']==200 and response.get('body')=={
                'site_update':nonce,'uid':a['identity']['uid'],'effective_uid':a['identity']['uid'],
                'effective_gid':a['identity']['gid']},response=response)
            record('B_configuration_unchanged_after_A_update_and_HTTP',file_snapshot(b['config'])==b_before and
                request(b,b['host'])['write_verified'])
        if ftp_enabled:
            def refresh_ftp(c, fingerprint):
                service=c['prefix']+'_ftp'
                for role in ('ftp','web','php','db'):
                    owned_remove(c[role],stop=True)
                volume='meowhome-'+c['storage']['storage_id']
                def unreferenced():
                    return not docker('ps','-aq','--filter','volume='+volume).stdout.strip()
                record('A_volume_has_no_container_references_before_FTP_refresh',unreferenced())
                original=ftp_state(c,operation='inspect')
                before=ftp_state(c,fingerprint=fingerprint)
                old_auth=c['ftp_auth']
                old_single=c['ftp_accounts'][0].copy()
                c['ftp_accounts'][0]['password']=secrets.token_hex(24)
                c['ftp_accounts'][1]['site_ids']=[c['site']['id']]
                single,multi,_,revoked=c['ftp_accounts']
                for action,account,parts,secret_input in (
                        ('passwd',single,['--password-stdin'],single['password']+'\n'),
                        ('sites',multi,multi['site_ids'],None),
                        ('disable',revoked,[],None)):
                    command=['ftp-account-'+action,account['resource_id'],*parts,
                             '--revision',str(account['revision']),'--json']
                    state=invoke(*command,input=secret_input)
                    record('A_installed_FTP_'+action+'_applied_once',
                           state['revision']==account['revision']+1 and state==invoke(*command,input=secret_input)
                           and state==invoke('ftp-account',account['resource_id'],'--json'))
                    account['revision']=state['revision']
                projection=ftp_projection([c])[c['customer']['id']]
                c['ftp_auth']=projection['auth']
                generation=original['generation_sha256']
                wrong=('1' if generation[0]=='0' else '0')+generation[1:]
                record('A_FTP_refresh_refuses_wrong_generation',
                    unreferenced() and ftp_state(c,operation='refresh',expected=wrong,refused=True))
                record('A_FTP_refusal_preserves_state_and_web_data',ftp_state(c,operation='inspect')==original and
                    ftp_state(c,fingerprint=fingerprint)==before)
                record('A_volume_has_no_container_references_before_valid_FTP_refresh',unreferenced())
                updated=ftp_state(c,operation='refresh',expected=generation)
                updated_bytes=ftp_state(c,fingerprint=fingerprint)
                record('A_FTP_refresh_advances_generation',updated['ready'] and
                    updated['generation_sha256']!=generation and updated['auth_sha256']!=original['auth_sha256'],
                    generation_sha256=updated['generation_sha256'])
                record('A_FTP_refresh_preserves_defaults_and_web_data',updated_bytes[1]==before[1] and
                    all(updated_bytes[0][p]==before[0][p] for p in ('passwd','pam.d/vsftpd_virtual','vsftpd/vsftpd.conf')))
                record('A_FTP_refresh_exact_retry_preserves_generation_and_bytes',unreferenced() and
                    ftp_state(c,operation='refresh',expected=generation)==updated and
                    ftp_state(c,fingerprint=fingerprint)==updated_bytes)
                verified=ftp_state(c,verify_only=True)
                record('A_FTP_verify_accepts_refreshed_auth',verified=={
                    'ready':True,'image_id':images['ftp'],'uid':c['identity']['uid'],'gid':c['identity']['gid']})
                record('A_FTP_verify_rejects_old_auth',ftp_state({**c,'ftp_auth':old_auth},verify_only=True,refused=True))
                if args.ftp_bundle:
                    published_compose=publish_ftp(c,projection,updated)
                    for section in merged:
                        merged[section].update(published_compose[section])
                    for section in ('services','networks'):
                        for definition in published_compose[section].values():
                            definition.setdefault('labels',{})[LABEL]=project
                    definition=merged['services'][service]
                else:
                    definition=projection['compose']['services'][service]
                definition.setdefault('labels',{})[LABEL]=project
                merged['services'][service]=definition
                manifest.write_text(json.dumps(merged))
                docker('compose','-p',project,'-f',str(manifest),'up','-d','--no-deps','--no-build',
                    '--pull','never',*(c['prefix']+'_'+role for role in ('web','php','db','ftp')),timeout=40)
                container=docker(*c['compose_command'],'ps','-q',service).stdout.strip()
                row=json.loads(docker('inspect',container).stdout)[0]
                c['ftp']=row['Name'].lstrip('/')
                containers.add(c['ftp'])
                network=next(iter(row['NetworkSettings']['Networks'].values()))
                c['ftp_ip']=network['IPAddress']
                return old_single

            check_ftp(customers,merged,project,manifest,images,containers,docker,record,request,ftp_state,
                      refresh_ftp if ftp_refresh else None)
        if args.ftp_installed:
            for c in customers:
                service=c['prefix']+'_ftp'
                container=docker(*c['compose_command'],'ps','-q',service).stdout.strip()
                row=json.loads(docker('inspect',container).stdout)[0]
                container=row['Name'].lstrip('/');containers.add(container)
                network,details=next(iter(row['NetworkSettings']['Networks'].items()))
                observer=project+'-dormant-observer-'+c['tenant'];containers.add(observer)
                docker('run','-d','--pull','never','--name',observer,'--label',LABEL+'='+project,
                    '--label','com.docker.compose.project='+project,'--network',network,'--read-only',
                    '--cap-drop','ALL','--memory','64m','--pids-limit','32',images['helper'],
                    'python3','-c','import time;time.sleep(120)')
                deadline=time.monotonic()+20
                while True:
                    response=json.loads(docker('exec','-i',observer,'python3','-c',FTP_CLIENT,input=json.dumps({
                        **c['dormant_account'],'action':'reject','ca':installed_ca,'ip':details['IPAddress'],
                        'server_name':'localhost'})).stdout)
                    if response.get('rejected') or time.monotonic()>=deadline:break
                    time.sleep(.5)
                record(c['tenant']+'_installed_suspended_FTPS_denies_enabled_account',response.get('rejected') and
                    not row['HostConfig'].get('PortBindings') and row['HostConfig']['ReadonlyRootfs'])
                record(c['tenant']+'_installed_suspended_FTP_has_no_site_mounts',
                    not any(m['Destination'].startswith('/srv/meowftp/views/') for m in row['Mounts']) and
                    not any(m.get('volume',{}).get('subpath','').startswith('web/')
                            for m in merged['services'][service]['volumes']))
        if args.managed_stop:
            progress('managed stop: checking bind identity')
            receipt['update_scope']='Installed CLI managed suspension of manually started isolated customer fixtures; policy-first engine failure and exact retry; no activation, boot or public ingress acceptance.'
            # Exercise the metadata proof even when Desktop leaves all reported
            # source paths unchanged in this particular run.
            copied=base/'same-content-httpd.conf'
            copied.write_bytes((a['config']/'httpd.conf').read_bytes());copied.chmod(0o600)
            verifier="""import json,pathlib,sys
sys.path.insert(0,sys.argv[1]+'/tools')
from hosting_preflight import verify_runtime_bind_files
try:
 verify_runtime_bind_files(pathlib.Path(sys.argv[1]),sys.argv[2],sys.argv[3],sys.argv[4],{'/probe-file':'httpd.conf'})
 print(json.dumps({'matched':True}))
except ValueError:print(json.dumps({'matched':False}))
"""
            for exact,source in ((True,a['config']/'httpd.conf'),(False,copied)):
                name=project+'-bind-proof-'+str(exact).lower();containers.add(name)
                cid=docker('create','--pull','never','--name',name,'--label',LABEL+'='+project,
                    '--label','com.docker.compose.project='+project,'--network','none','--read-only','--cap-drop','ALL',
                    '--mount','type=bind,src='+str(source)+',dst=/probe-file,readonly',images['ftp'],'true').stdout.strip()
                proof=json.loads(run('python3','-c',verifier,str(base),cid,images['ftp'],str(a['config'])).stdout)
                record('bind_identity_accepts_same_file' if exact else 'bind_identity_rejects_identical_copy',proof.get('matched') is exact)
                owned_remove(name)
            b_running=service_metadata(b)
            a_running=service_metadata(a)
            request_id=project+'-managed-stop'
            original=next(c for c in invoke('list','--json') if c['id']==a['customer']['id'])
            revision=str(original['revision'])
            stop_args=['runtime-stop',a['customer']['id'],'--request-id',request_id,'--revision',revision,'--json']
            before_env=(base/'.env').read_bytes()
            progress('managed stop: simulating unavailable engine')
            try:
                lines=before_env.decode().splitlines()
                lines=['MEOWHOME_ENGINE_ID=mismatched-fixture-engine' if line.partition('=')[0]=='MEOWHOME_ENGINE_ID' else line for line in lines]
                (base/'.env').write_text('\n'.join(lines)+'\n')
                failed=run(*cli,*stop_args,check=False)
                pending=json.loads(failed.stdout)
                record('managed_stop_engine_failure_commits_suspension',failed.returncode==1 and
                    pending.get('customer_status')=='suspended' and pending.get('stop_pending') is True and
                    pending.get('services_stopped') is False and pending.get('revision')==original['revision']+1)
                after_policy=next(c for c in invoke('list','--json') if c['id']==a['customer']['id'])
                record('managed_stop_revokes_generation_before_Docker',
                    after_policy['session_generation']==original['session_generation']+1 and service_metadata(a)==a_running)
            finally:
                (base/'.env').write_bytes(before_env)
            progress('managed stop: checking foreign bind reference')
            consumer=inherited_reference(a['config']/'httpd.conf','stop-file')
            blocked=run(*cli,*stop_args,check=False)
            blocked_result=json.loads(blocked.stdout)
            record('foreign_alias_keeps_managed_stop_pending',blocked.returncode==1 and
                blocked_result.get('stop_pending') is True and blocked_result.get('services_stopped') is False and
                not service_metadata(a) and docker('inspect',consumer,check=False).returncode==0 and
                service_metadata(b)==b_running)
            owned_remove(consumer)
            progress('managed stop: retrying physical shutdown')
            stop_response=run(*cli,*stop_args,check=False)
            stopped=json.loads(stop_response.stdout)
            if stop_response.returncode:
                receipt['stop_failure_result']={k:stopped.get(k) for k in
                    ('customer_status','revision','services_stopped','stop_pending')}
                receipt['stop_failure_inventory']=[]
                for cid in docker(*a['compose_command'],'ps','-aq').stdout.split():
                    observed=json.loads(docker('inspect',cid).stdout)[0]
                    receipt['stop_failure_inventory'].append({
                        'id':cid,'image':observed['Image'],'state':observed['State']['Status'],
                        'user':observed['Config']['User'],'labels':observed['Config']['Labels'],
                        'declared_mounts':observed['HostConfig'].get('Mounts'),
                        'binds':observed['HostConfig'].get('Binds'),'mounts':observed['Mounts']})
                raise RuntimeError('Managed stop refused; safe container identity evidence retained')
            record('managed_stop_exact_retry_removes_A_services',stopped.get('services_stopped') is True and
                stopped.get('stop_pending') is False and not service_metadata(a) and
                not docker('ps','-aq','--filter','volume=meowhome-'+a['storage']['storage_id']).stdout.strip())
            record('managed_stop_preserves_volume_and_configuration',
                docker('volume','inspect','meowhome-'+a['storage']['storage_id'],check=False).returncode==0 and
                (a['config']/'compose.json').is_file())
            record('managed_stop_completed_retry_is_idempotent',invoke(*stop_args)==stopped)
            record('managed_stop_B_continues_unchanged',service_metadata(b)==b_running and request(b,b['host'])['write_verified'])
            # Manual fixture restart proves persistence; this is not an installed activation path.
            progress('managed stop: restarting fixture to check persistence')
            docker(*a['compose_command'],'up','-d','--no-build','--pull','never')
            deadline=time.monotonic()+60
            while True:
                sql=docker('exec','--env','MYSQL_PWD',a['db'],'mariadb','--protocol=socket',
                    '--socket=/run/mysqld/mysqld.sock','-uapp','-Dapp','-Nse',
                    'SELECT value FROM probe_marker WHERE id=1',env=dict(os.environ,MYSQL_PWD=a['password']),check=False)
                if sql.returncode==0 or time.monotonic()>=deadline:break
                time.sleep(.5)
            record('managed_stop_retains_SQL_and_web_data',sql.returncode==0 and sql.stdout.strip()==a['web_marker'] and
                docker('exec',a['php'],'cat','/var/www/'+a['site']['id']+'/own-write').stdout==a['web_marker'])
            recreated=service_metadata(a)
            replay=run(*cli,*stop_args,check=False)
            replay_result=json.loads(replay.stdout)
            record('completed_stop_cannot_remove_recreated_containers',replay.returncode==1 and
                replay_result.get('services_stopped') is False and replay_result.get('stop_pending') is False and
                service_metadata(a)==recreated)
            progress('managed stop: stopping recreated services with a new request')
            again=invoke('runtime-stop',a['customer']['id'],'--request-id',request_id+'-again',
                '--revision',str(stopped['revision']),'--json')
            record('new_stop_request_removes_recreated_services',again.get('services_stopped') is True and not service_metadata(a))
            legacy=invoke('suspend',a['customer']['id'],'--revision',str(again['revision']),'--json')
            record('legacy_suspend_converges_on_managed_stop',legacy.get('services_stopped') is True and
                legacy.get('stop_pending') is False and service_metadata(b)==b_running)
            # An interrupted first preparation can reserve an identity before
            # publishing its bundle. An empty scope must still be stoppable.
            held=base/'fixture-held-config-A'
            a['config'].rename(held)
            try:
                missing=invoke('runtime-stop',a['customer']['id'],'--request-id',request_id+'-missing-bundle',
                    '--revision',str(legacy['revision']),'--json')
                record('reserved_identity_without_bundle_completes_empty_stop',
                    missing.get('services_stopped') is True and missing.get('stop_pending') is False and
                    not a['config'].exists() and service_metadata(b)==b_running)
            finally:
                held.rename(a['config'])
    except Exception as exc:
        receipt['error']={'type':type(exc).__name__,'message':'Fixture verification failed; see named checks'}
    finally:
        progress('cleaning up fixtures')
        # Include partially created Compose services even if up failed.
        try:
            containers.update(docker('ps','-a','--format','{{.Names}}','--filter',
                'label=com.docker.compose.project='+project,'--filter','label='+LABEL+'='+project).stdout.split())
            for scope in customer_scopes:
                containers.update(docker('ps','-a','--format','{{.Names}}','--filter',
                    'label=com.docker.compose.project='+scope).stdout.split())
        except Exception: receipt['cleanup_errors'].append('Fixture container inventory failed')
        for container in list(containers):
            try: owned_remove(container)
            except Exception: receipt['cleanup_errors'].append('Fixture container removal failed')
        try:
            networks=docker('network','ls','-q','--filter','label=com.docker.compose.project='+project).stdout.split()
        except Exception:
            networks=[]; receipt['cleanup_errors'].append('Fixture network inventory failed')
        for network in networks:
            try:
                row=json.loads(docker('network','inspect',network).stdout)[0]
                if ((row.get('Labels') or {}).get(LABEL)!=project or
                    (row.get('Labels') or {}).get('com.docker.compose.project')!=project):
                    raise RuntimeError('Foreign network')
                docker('network','rm',network)
            except Exception: receipt['cleanup_errors'].append('Fixture network removal failed')
        for scope,c in customer_scopes.items():
            try:
                for network in docker('network','ls','-q','--filter','label=com.docker.compose.project='+scope).stdout.split():
                    row=json.loads(docker('network','inspect',network).stdout)[0]
                    labels=row.get('Labels') or {}
                    if (labels.get('com.docker.compose.project')!=scope or row.get('Containers') or
                            labels.get('com.docker.compose.network') not in {c['prefix']+'_webnet',c['prefix']+'_ftpnet'}):
                        raise RuntimeError('Foreign customer network')
                    docker('network','rm',network)
            except Exception:receipt['cleanup_errors'].append('Customer fixture network removal failed')
        try:
            for name in docker('ps','-a','--format','{{.Names}}','--filter',
                'label=com.docker.compose.project='+project).stdout.split():
                row=json.loads(docker('inspect',name).stdout)[0]
                labels=row['Config'].get('Labels') or {}
                if labels.get('com.docker.compose.project')!=project or labels.get('com.docker.compose.service')!='storage':
                    raise RuntimeError('Unexpected fixture service reference')
                docker('rm','-f',name)
        except Exception:receipt['cleanup_errors'].append('Installed storage helper container cleanup failed')
        for volume in list(volumes):
            try:
                names=docker('volume','ls','--format','{{.Name}}').stdout.splitlines()
                if volume not in names:
                    volumes.remove(volume);continue
                row=json.loads(docker('volume','inspect',volume).stdout)[0]
                expected={'io.meowhome.storage':volume.removeprefix('meowhome-'),
                    'io.meowhome.project':hashlib.sha256(str(base).encode()).hexdigest()}
                if row.get('Labels')!=expected or row.get('Driver')!='local':
                    raise RuntimeError('Foreign volume')
                if docker('ps','-aq','--filter','volume='+volume).stdout.strip(): raise RuntimeError('Volume referenced')
                docker('volume','rm',volume); volumes.remove(volume)
            except Exception: receipt['cleanup_errors'].append('Fixture volume removal failed')
        if not containers and not volumes:
            for spec in prepared:
                try:
                    path=data/(spec['resource_id']+'.ext4')
                    if not path.exists():continue
                    helper('detach',spec)
                    if run('losetup','-j',str(path)).stdout.strip(): raise RuntimeError('Still attached')
                    path.unlink(missing_ok=True)
                except Exception: receipt['cleanup_errors'].append('Fixture detach or image removal failed')
        try:
            for tag in (project+'-storage',*([project+'-control'] if args.control else [])):
                exists=docker('image','inspect',tag,check=False)
                if exists.returncode==0:docker('image','rm',tag)
        except Exception:receipt['cleanup_errors'].append('Fixture storage helper tag removal failed')
        try:
            after=snapshot(); receipt['private_after']=after
            receipt['private_unchanged']=after==before
        except Exception: receipt['private_unchanged']=False
        receipt['passed']=not receipt.get('error') and not receipt['cleanup_errors'] and receipt['private_unchanged']
        receipt['retained_volumes']=sorted(volumes)
        receipt['retained_containers']=sorted(containers)
        if args.managed_start or check_ftp_endpoints or args.ftp_bundle:
            receipt.pop('private_before',None)
            receipt.pop('private_after',None)
            if receipt['passed'] and not containers and not volumes:
                try:
                    shutil.rmtree(base)
                    receipt['retained_scratch']=False
                except OSError:
                    receipt['cleanup_errors'].append('Fixture scratch removal failed')
                    receipt['passed']=False
        progress('writing final receipt')
        text=json.dumps(receipt,indent=2)+'\n'
        args.output.write_text(text)
        if base.exists(): (base/'receipt.json').write_text(text)
        print(json.dumps({'passed':receipt['passed'],'output':str(args.output),
                          'cleanup_errors':receipt['cleanup_errors']}))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
