"""B0 real Apache/FPM/SQL and FTPS ingress experiment, never live configuration.

Two 64 MiB webroots, two 16 MiB IPC filesystems and two 256 MiB databases.
Only disposable loopback ports, labeled containers and networks are created.
PHP and MariaDB have network_mode=none; their permitted IPC uses Unix sockets.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import time

from probe_customer_platform import command, LABEL, PHP_IMAGE, PYTHON_IMAGE
from probe_customer_storage import StorageProbe
from probe_customer_ingress import run_ftps_ingress

WEB_IMAGE='meowhome-web:2.9.6-private-stable'
APACHE='''ServerRoot /etc/apache2
ServerName localhost
PidFile /tmp/apache.pid
DefaultRuntimeDir /tmp
ErrorLog /dev/stderr
LogLevel warn
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule proxy_fcgi_module /usr/lib/apache2/modules/mod_proxy_fcgi.so
TypesConfig /etc/mime.types
StartServers 1
ServerLimit 2
ThreadsPerChild 8
MinSpareThreads 2
MaxSpareThreads 10
MaxRequestWorkers 16
ProxyRequests Off
'''
APPLICATION=r'''<?php
$c=json_decode(file_get_contents('/probe-config/app.json'),true);
$pdo=new PDO('mysql:unix_socket=/run/sql/mysqld.sock;dbname=probe',$c['user'],$c['password'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$out=['marker'=>$pdo->query('SELECT value FROM marker WHERE id=1')->fetchColumn(),'denied'=>[]];
foreach (['mysql_read'=>'SELECT User FROM mysql.user',
          'global_grant'=>"GRANT ALL PRIVILEGES ON *.* TO 'b0app'@'localhost'",
          'file_write'=>"SELECT 'test' INTO OUTFILE '/tmp/forbidden-export'",
          'user_create'=>"CREATE USER 'forbidden'@'localhost'"] as $name=>$sql) {
    try {$pdo->exec($sql); $out['denied'][$name]=false;}
    catch(PDOException $e) {$out['denied'][$name]=in_array($e->errorInfo[1],[1044,1045,1142,1227]);}
}
$pdo->exec("INSERT INTO marker VALUES(2,'http-write') ON DUPLICATE KEY UPDATE value='http-write'");
$out['write']=$pdo->query('SELECT value FROM marker WHERE id=2')->fetchColumn();
$pdo->exec('CREATE TABLE IF NOT EXISTS application_schema_test(id INT PRIMARY KEY); DROP TABLE application_schema_test;');
$out['own_schema_ddl']=true;
$out['upload_sha256']=is_file('/var/www/ingress.bin')?hash_file('sha256','/var/www/ingress.bin'):null;
$out['root_password_absent']=getenv('MYSQL_ROOT_PASSWORD')===false && getenv('MARIADB_ROOT_PASSWORD')===false;
header('Content-Type: application/json'); echo json_encode($out);
'''


class NetworkProbe(StorageProbe):
    def preflight(self):
        super().preflight()
        self.results['observations']['private_before']=self.before
        self.results['scope']='B0 socket IPC and fixed ingress network experiment; not customer provisioning/production acceptance'
        self.results['observations']['images'][WEB_IMAGE]=self.docker('image','inspect',WEB_IMAGE,'--format','{{.Id}}')
        for name in ('probe_customer_network.py','probe_customer_ingress.py'):
            p=Path(__file__).with_name(name)
            self.results['observations']['source_hashes']['tests/'+name]=hashlib.sha256(p.read_bytes()).hexdigest()

    def run_container(self,suffix,image,network,*,uid=23001,mounts=(),args=(),ports=()):
        name=self.name+'-'+suffix
        self.containers.append(name)
        argv=['run','-d','--pull','never','--name',name,'--label',LABEL+'='+self.name,
              '--label','com.docker.compose.project='+self.name,
              '--network',network,'--user',f'{uid}:{uid}','--read-only','--cap-drop','ALL',
              '--security-opt','no-new-privileges','--memory','96m','--memory-swap','96m',
              '--cpus','.5','--pids-limit','64','--log-driver','local','--log-opt','max-size=1m',
              '--log-opt','max-file=2','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1777']
        for source,target,read_only in mounts:
            argv+=['--mount',f'type=bind,source={source},target={target}'+(',readonly' if read_only else '')]
        for port in ports: argv+=['-p',f'127.0.0.1::{port}']
        self.docker(*argv,'--entrypoint',args[0],image,*args[1:])
        return name

    def config_dir(self,name):
        path=self.base/name; path.mkdir(mode=0o755)
        self.file_exports.append(path)
        return path

    def sql_stdin(self,db,sql):
        return command('docker','exec','-i','--env','MYSQL_PWD',db,'mariadb','--protocol=tcp',
                       '-h127.0.0.1','-uroot',input=sql,env=dict(os.environ,MYSQL_PWD=self.passwords[db]))

    def customer(self,tenant,uid):
        webroot=self.storage('www-'+tenant,uid)
        ipc=self.storage('ipc-'+tenant,uid,size_mib=16)
        for sub in ('fpm','sql'):
            (ipc/sub).mkdir(mode=0o770); os.chown(ipc/sub,uid,uid)
        db,_=self.database(tenant,uid,socket_dir=ipc/'sql')
        self.record(tenant+'_database_socket_path',self.sql(db,'SELECT @@socket').stdout.strip()=='/run/mysqld/mysqld.sock')
        password=secrets.token_hex(24)
        self.sql_stdin(db,"CREATE USER 'b0app'@'localhost' IDENTIFIED BY '"+password+"'; "
                         "GRANT ALL PRIVILEGES ON probe.* TO 'b0app'@'localhost';")
        config=self.config_dir('php-'+tenant)
        credential=config/'app.json'
        credential.write_text(json.dumps({'user':'b0app','password':password})); credential.chmod(0o600); os.chown(credential,uid,uid)
        (config/'fpm.conf').write_text(f'''[global]
daemonize=no
error_log=/proc/self/fd/2
[www]
user={uid}
group={uid}
listen=/run/fpm/app.sock
listen.mode=0660
pm=static
pm.max_children=2
clear_env=yes
catch_workers_output=yes
security.limit_extensions=.php
''')
        (webroot/'index.php').write_text(APPLICATION); os.chown(webroot/'index.php',uid,uid)
        php=self.run_container('php-'+tenant,PHP_IMAGE,'none',uid=uid,
                               mounts=[(webroot,'/var/www',False),(ipc/'fpm','/run/fpm',False),
                                       (ipc/'sql','/run/sql',True),(config,'/probe-config',True)],
                               args=['php-fpm','-F','-y','/probe-config/fpm.conf'])
        network=self.network('web-'+tenant)
        web_config=self.config_dir('web-'+tenant)
        (web_config/'httpd.conf').write_text(APACHE+'''Listen 8080
DocumentRoot /var/www
DirectoryIndex index.php
<Directory /var/www>
Require all granted
Options -Indexes +FollowSymLinks
AllowOverride All
</Directory>
<FilesMatch "\\.php$">
SetHandler "proxy:unix:/run/fpm/app.sock|fcgi://localhost/"
</FilesMatch>
''')
        web=self.run_container('web-'+tenant,WEB_IMAGE,network,uid=uid,
                               mounts=[(webroot,'/var/www',True),(ipc/'fpm','/run/fpm',True),(web_config,'/probe-config',True)],
                               args=['apache2','-f','/probe-config/httpd.conf','-DFOREGROUND'])
        observer=self.run_container('web-observer-'+tenant,PYTHON_IMAGE,'container:'+web,uid=uid,
                                   args=['python','-c','import time; time.sleep(900)'])
        return {'webroot':webroot,'ipc':ipc,'web':web,'php':php,'db':db,'network':network,'observer':observer}

    def addresses(self,name,network=None):
        nets=json.loads(self.docker('inspect',name))[0]['NetworkSettings']['Networks']
        return [ip for key,value in nets.items() if network is None or key==network
                for ip in (value['IPAddress'],value['GlobalIPv6Address']) if ip]

    def setup_edge(self,customers):
        public=self.network('edge-public',False)
        config=self.config_dir('edge-config')
        edge=self.run_container('edge',WEB_IMAGE,public,uid=65532,
                                mounts=[(config,'/probe-config',True)],args=['sleep','900'],ports=[8080])
        public_ips=self.addresses(edge,public)
        listeners=['['+ip+']:8080' if ':' in ip else ip+':8080' for ip in public_ips]
        body=APACHE+''.join('Listen '+address+'\n' for address in listeners)
        body+='<VirtualHost '+' '.join(listeners)+'>\nServerName default.invalid\n<Location />\nRequire all denied\n</Location>\n</VirtualHost>\n'
        for tenant,c in customers.items():
            self.docker('network','connect',c['network'],edge)
            body+='<VirtualHost '+' '.join(listeners)+f'>\nServerName {tenant}.test\nProxyPass / http://{c["web"]}:8080/\n</VirtualHost>\n'
        (config/'httpd.conf').write_text(body)
        self.docker('exec','-d',edge,'apache2','-f','/probe-config/httpd.conf','-DFOREGROUND')
        observer=self.run_container('visitor',PYTHON_IMAGE,public,uid=65532,args=['python','-c','import time; time.sleep(900)'])
        bindings=json.loads(self.docker('inspect',edge))[0]['NetworkSettings']['Ports']['8080/tcp']
        self.record('edge_loopback_binding',len(bindings)==1 and bindings[0]['HostIp']=='127.0.0.1',bindings=bindings)
        port=bindings[0]['HostPort']
        return {'edge':edge,'public':public,'public_ips':public_ips,'observer':observer,'port':int(port)}

    def request(self,observer,host,port,tenant):
        address='['+host+']' if ':' in host else host
        code="import urllib.request,sys; r=urllib.request.Request(sys.argv[1],headers={'Host':sys.argv[2]}); print(urllib.request.urlopen(r,timeout=3).read().decode())"
        args=[f'http://{address}:{port}/index.php',tenant+'.test']
        if observer is None:
            return command(self.windows_python,'-c',code,*args,check=False,timeout=8)
        return self.py(observer,code,*args,check=False,timeout=8)

    def php_connections(self,name,targets):
        code='''$targets=json_decode(stream_get_contents(STDIN),true);$out=[];
foreach($targets as [$host,$port]){$h=str_contains($host,':')?'['.$host.']':$host;
$s=@fsockopen($h,$port,$errno,$error,.4);$out[]=['host'=>$host,'port'=>$port,'reachable'=>$s!==false];if($s)fclose($s);}echo json_encode($out);'''
        p=command('docker','exec','-i',name,'php','-r',code,input=json.dumps(targets),timeout=40)
        return json.loads(p.stdout)

    def python_connections(self,name,targets,exe='python',timeout=.4):
        code='''import json,socket,sys
out=[]
for host,port in json.load(sys.stdin):
    try: s=socket.create_connection((host,port),float(sys.argv[1])); s.close(); reachable=True
    except OSError: reachable=False
    out.append({'host':host,'port':port,'reachable':reachable})
print(json.dumps(out))'''
        return json.loads(command('docker','exec','-i',name,exe,'-c',code,str(timeout),input=json.dumps(targets),timeout=40).stdout)

    def execute(self):
        self.preflight()
        customers={tenant:self.customer(tenant,uid) for tenant,uid in (('a',23001),('b',23002))}
        edge=self.setup_edge(customers)
        for tenant,c in customers.items():
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                response=self.request(edge['observer'],'host.docker.internal',edge['port'],tenant)
                if response.returncode==0: break
                time.sleep(.3)
            if response.returncode: raise RuntimeError('End-to-end HTTP failed: '+response.stderr[-800:])
            data=json.loads(response.stdout)
            self.record(tenant+'_HTTP_FPM_SQL_roundtrip',data['marker']==tenant+'-original' and data['write']=='http-write'
                        and all(data['denied'].values()) and data['own_schema_ddl'] and data['root_password_absent'],**data)
            if self.windows_python:
                win=self.request(None,'127.0.0.1',edge['port'],tenant)
                self.record(tenant+'_Windows_HTTP_roundtrip',win.returncode==0 and json.loads(win.stdout)['marker']==tenant+'-original')
            self.record(tenant+'_SQL_write_readback',self.sql(c['db'],'SELECT value FROM probe.marker WHERE id=2').stdout.strip()=='http-write')
            for ip in edge['public_ips']:
                self.record(tenant+'_edge_public_interface',self.request(edge['observer'],ip,8080,tenant).returncode==0,address=ip)
            for role in ('php','db'):
                info=json.loads(self.docker('inspect',c[role]))[0]
                self.record(tenant+'_'+role+'_network_none',info['HostConfig']['NetworkMode']=='none'
                            and not self.addresses(c[role]) and not any(info['NetworkSettings']['Ports'].values()))
        ingress=run_ftps_ingress(self,customers['a']['webroot'],customers['b']['webroot'])
        self.results['observations']['ingress']=ingress
        self.record('cross_customer_FTPS_login_rejected',all(ingress['cross_tenant_login_rejected'].values()),
                    **ingress['cross_tenant_login_rejected'])
        for tenant in ('a','b'):
            details=ingress[tenant]
            self.record(tenant+'_FTPS_public_roundtrip',details['list_ok'] and details['relay_reverse_denied'],
                        control_port=details['control_port'],passive_ports=details['passive_ports'],roundtrip=details['roundtrip'])
            visible=json.loads(self.request(edge['observer'],'host.docker.internal',edge['port'],tenant).stdout)
            st=(customers[tenant]['webroot']/'ingress.bin').stat()
            uid=23001 if tenant=='a' else 23002
            self.record(tenant+'_FTPS_upload_read_by_PHP',visible['upload_sha256']==details['roundtrip']['sha256']
                        and st.st_uid==uid and st.st_gid==uid and st.st_mode & 0o777==0o660,
                        uid=st.st_uid,gid=st.st_gid,mode=oct(st.st_mode & 0o777))

        # Denied destinations have live positive controls at the same numeric IP/port.
        positive=[(ip,8080) for ip in edge['public_ips']]
        host=self.connect(edge['observer'],'host.docker.internal',edge['port'])
        self.record('published_edge_positive_control',host['reachable'],**host)
        positive += [(ip,edge['port']) for ip in host['addresses']]
        admin=self.connect(edge['observer'],'host.docker.internal',9090)
        self.record('operator_positive_control',admin['reachable'],**admin)
        positive += [(ip,9090) for ip in admin['addresses']]
        internet=self.connect(edge['observer'],'docs.docker.com',443)
        self.record('internet_positive_control',internet['reachable'],**internet)
        positive += [(ip,443) for ip in internet['addresses']]
        # DNS success for one address does not qualify every resolved address.
        # Only individually reachable destinations can establish a denied route.
        baselines=self.python_connections(edge['observer'],positive,timeout=2)
        self.results['observations']['numeric_positive_controls']=baselines
        positive=[(r['host'],r['port']) for r in baselines if r['reachable']]
        unavailable=[r for r in baselines if not r['reachable']]
        if unavailable:
            self.results['observations']['unqualified_destinations']=unavailable
            self.results.setdefault('missing_capabilities',[]).append('unreachable_numeric_positive_controls')
        # Read-only TCP positive control inside the existing control service.
        # No auth, HTTP mutation or attachment to its network is performed.
        live_control=json.loads(self.docker('inspect','meowhome_control'))[0]
        assert live_control['Config']['Labels']['com.docker.compose.project']=='meowhome'
        control_targets=[(ip,8765) for ip in self.addresses('meowhome_control')]
        control_ready=self.python_connections('meowhome_control',control_targets,'python3')
        self.record('control_listener_positive_control',bool(control_ready) and all(r['reachable'] for r in control_ready),connections=control_ready)
        positive += control_targets
        for tenant,c in customers.items():
            other=customers['b' if tenant=='a' else 'a']
            other_targets=[(ip,8080) for ip in self.addresses(other['web'])]
            for ip,port in other_targets:
                self.record('foreign_web_positive_control',self.connect(other['observer'],ip,port)['reachable'],address=ip)
            foreign_ftp=ingress['b' if tenant=='a' else 'a']
            other_ftp_ips=self.addresses(foreign_ftp['ftp'])
            for ip in other_ftp_ips:
                # Stock vsftpd in this fixture listens on IPv4 only.
                if ':' not in ip:
                    ready=self.python_connections(foreign_ftp['ftp'],[(ip,21)],'python3')[0]['reachable']
                    self.record('foreign_ftp_positive_control',ready,address=ip)
                    other_targets.append((ip,21))
            targets=positive+other_targets
            for role,source,exe in (('php',c['php'],'php'),('web',c['observer'],'python'),('ftp',ingress[tenant]['ftp'],'python3')):
                measured=self.php_connections(source,targets) if exe=='php' else self.python_connections(source,targets,exe)
                self.record(tenant+'_'+role+'_forbidden_connections',all(not r['reachable'] for r in measured),connections=measured)
            edge_internal=self.addresses(edge['edge'],c['network'])
            rejected=self.python_connections(c['observer'],[(ip,8080) for ip in edge_internal])
            self.record(tenant+'_web_cannot_call_edge_internal_listener',all(not r['reachable'] for r in rejected),connections=rejected)
            for role in ('web','php','db'):
                info=json.loads(self.docker('inspect',c[role]))[0]
                mount_destinations={m['Destination'] for m in info['Mounts']}
                self.record(tenant+'_'+role+'_scoped_socket_mounts',
                            '/var/run/docker.sock' not in mount_destinations
                            and (role!='web' or '/run/sql' not in mount_destinations)
                            and (role!='db' or '/var/www' not in mount_destinations))
            for role in ('web','php','db'):
                info=json.loads(self.docker('inspect',c[role]))[0]
                self.results['observations'].setdefault('runtime',{})[tenant+'_'+role]={
                    'network_mode':info['HostConfig']['NetworkMode'],
                    'mounts':[{'source':m['Source'],'destination':m['Destination'],'rw':m['RW']} for m in info['Mounts']],
                    'published_ports':info['NetworkSettings']['Ports']}
        after=self.snapshot()
        self.record('private_stack_unchanged',after==self.before,before=self.before,after=after)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id',required=True); parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--windows-python',help='WSL path to a Windows python.exe for real host-client checks')
    args=parser.parse_args()
    if args.output.exists() or args.output.is_symlink(): parser.error('Output must be new')
    probe=NetworkProbe(args.engine_id)
    probe.windows_python=args.windows_python
    if args.windows_python and not Path(args.windows_python).is_file(): parser.error('Windows Python must exist')
    def interrupted(signum,frame): raise InterruptedError('Signal '+str(signum))
    signal.signal(signal.SIGINT,interrupted); signal.signal(signal.SIGTERM,interrupted)
    try:
        probe.execute(); probe.results['experiment_passed']=True
    except Exception as exc:
        probe.results.update(experiment_passed=False,error=str(exc)); print(type(exc).__name__+': '+str(exc),flush=True)
    finally:
        probe.cleanup(); args.output.write_text(json.dumps(probe.results,indent=2)+'\n'); args.output.chmod(0o600)
    return 0 if probe.results['experiment_passed'] and not probe.results['cleanup_errors'] else 1


if __name__=='__main__': raise SystemExit(main())
