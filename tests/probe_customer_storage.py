"""Disposable B0 database, backup and log pressure tests; never uses live data.

Run as WSL root with the explicit Docker Desktop DOCKER_HOST and --engine-id.
At most three 256 MiB database filesystems plus two 16 MiB filesystems are created.
No published ports, image pulls, host configuration changes or stack restart.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import tarfile
import time

from probe_customer_platform import Probe, command, LABEL
from probe_customer_logs import run_log_checks

ROOT = Path(__file__).resolve().parents[1]
DB_IMAGE = "meowhome-mariadb:2.9.6-private-stable"
BACKUP = ROOT / "assets/tools/backup/backup.sh"
RESTORE = ROOT / "assets/tools/backup/restore.sh"


class StorageProbe(Probe):
    def preflight(self):
        if shutil.disk_usage('/tmp').free < 2*1024**3:
            raise RuntimeError('At least 2 GiB free required for the bounded storage experiment')
        super().preflight()
        self.results['scope'] = 'B0 storage mechanisms and backup failure recovery; not customer provisioning or production acceptance'
        self.results['observations']['source_hashes'] = {
            str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (Path(__file__), ROOT/'tests/probe_customer_platform.py',
                      ROOT/'tests/probe_customer_logs.py', BACKUP, RESTORE)}
        self.results['observations']['images'][DB_IMAGE] = self.docker('image','inspect',DB_IMAGE,'--format','{{.Id}}')
        self.results['observations']['database_image_version'] = self.docker(
            'image','inspect',DB_IMAGE,'--format','{{index .Config.Labels "org.opencontainers.image.version"}}')
        self.passwords = {}

    def database(self, tenant, uid, *, socket_dir=None):
        data = self.storage('db-'+tenant, uid, size_mib=256, inodes=4096)
        (data/'data').mkdir(mode=0o700)
        os.chown(data/'data',uid,uid)
        self.require_data_mount(data)
        name = self.name+'-db-'+tenant
        self.containers.append(name)
        password = secrets.token_hex(24)
        self.passwords[name] = password
        env = dict(os.environ, MARIADB_ROOT_PASSWORD=password)
        args = ['docker','run','-d','--pull','never','--name',name,'--label',LABEL+'='+self.name,
                '--label','com.docker.compose.project='+self.name,
                '--network','none','--user',f'{uid}:{uid}','--read-only','--cap-drop','ALL',
                '--security-opt','no-new-privileges','--memory','256m','--memory-swap','256m',
                '--cpus','.5','--pids-limit','64','--log-driver','local',
                '--log-opt','max-size=1m','--log-opt','max-file=2',
                *(['--mount',f'type=bind,source={socket_dir},target=/run/mysqld'] if socket_dir else
                  ['--tmpfs',f'/run/mysqld:rw,nosuid,nodev,noexec,size=4m,uid={uid},gid={uid},mode=0700']),
                '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
                '--mount',f'type=bind,source={data},target=/var/lib/mysql',
                '-e','MARIADB_ROOT_PASSWORD',DB_IMAGE,
                '--datadir=/var/lib/mysql/data','--innodb-buffer-pool-size=32m',
                '--innodb-log-file-size=8m','--max-connections=12','--max-allowed-packet=16m']
        command(*args,env=env)
        self.wait_database(name)
        self.sql(name,"CREATE DATABASE probe; CREATE TABLE probe.marker(id INT PRIMARY KEY,value VARCHAR(64)); "
                       f"INSERT INTO probe.marker VALUES(1,'{tenant}-original');")
        return name,data

    def sql(self, name, sql, *, check=True, timeout=15):
        env = dict(os.environ, MYSQL_PWD=self.passwords[name])
        return command('docker','exec','--env','MYSQL_PWD',name,'mariadb','--protocol=tcp',
                       '-h127.0.0.1','-uroot','-Nse',sql,env=env,check=check,timeout=timeout)

    def wait_database(self, name):
        for _ in range(60):
            p = self.sql(name,'SELECT 1',check=False,timeout=5)
            if p.returncode==0 and p.stdout.strip()=='1':
                return
            time.sleep(.5)
        raise RuntimeError('Disposable database did not become ready')

    def database_pressure(self, a, data_a, b):
        # Recovery headroom is test-owned and separate from InnoDB data files.
        reserve=data_a/'operator-reserve'
        command('fallocate','-l','8M',str(reserve))
        self.sql(a,'CREATE TABLE probe.pressure(id INT AUTO_INCREMENT PRIMARY KEY,payload LONGBLOB) ENGINE=InnoDB')
        failed=None; count=0
        for _ in range(300):
            p=self.sql(a,"INSERT INTO probe.pressure(payload) VALUES(REPEAT(RANDOM_BYTES(1024),1024))",check=False)
            if p.returncode:
                failed=p; break
            count+=1
        error_code=re.search(r'ERROR (\d+)',failed.stderr) if failed is not None else None
        logs=command('docker','logs','--tail','250',a)
        state=json.loads(self.docker('inspect',a,'--format','{{json .State}}'))
        disk_errors=[line for line in (logs.stdout+logs.stderr).splitlines()
                     if any(term in line.lower() for term in ('space','disk','error','fatal','signal'))]
        self.results['observations']['database_pressure_failure']={
            'client_exit':failed.returncode if failed is not None else None,
            'client_error':failed.stderr[-1000:] if failed is not None else '',
            'container_state':state,'disk_errors':disk_errors[-30:]}
        disk_full=any('error 28' in line.lower() or 'no space left' in line.lower() for line in disk_errors)
        self.record('database_disk_exhaustion_observed',failed is not None and disk_full and not state['OOMKilled'],
                    committed_mebibyte_rows=count,sql_error_code=int(error_code[1]) if error_code else None,
                    filesystem_bytes=os.statvfs(data_a).f_blocks*os.statvfs(data_a).f_frsize)
        if not state['Running']:
            self.results.setdefault('open_findings',[]).append({
                'name':'database_process_exits_on_disk_full','exit_code':state['ExitCode'],
                'detail':'The pinned MariaDB process exited under actual disk exhaustion. '
                         'Containment/recovery below does not establish graceful quota handling.'})
        self.sql(b,"INSERT INTO probe.marker VALUES(2,'b-during-a-full')")
        self.record('database_B_writes_while_A_full',self.sql(b,'SELECT value FROM probe.marker WHERE id=2').stdout.strip()=='b-during-a-full')
        reserve.unlink()
        if not state['Running']:
            self.docker('start',a)
            self.wait_database(a)
        self.record('database_existing_data_survives_full',
                    self.sql(a,'SELECT value FROM probe.marker WHERE id=1').stdout.strip()=='a-original'
                    and int(self.sql(a,'SELECT COUNT(*) FROM probe.pressure').stdout.strip())==count,
                    recovered_mebibyte_rows=count)
        self.sql(a,'DROP TABLE probe.pressure')
        self.sql(a,"INSERT INTO probe.marker VALUES(2,'a-after-space-recovery')")
        self.docker('restart','--time','15',a)
        self.wait_database(a)
        self.record('database_recovers_and_persists',self.sql(a,'SELECT value FROM probe.marker ORDER BY id').stdout.splitlines()==['a-original','a-after-space-recovery'])

    def fixture_environment(self, db, project, stamp):
        bindir=self.base/'bin'
        bindir.mkdir(exist_ok=True)
        wrapper=bindir/'docker'
        # Match the existing real restore integration: translate only the legacy
        # database name; Compose is restricted to the disposable project tree.
        wrapper.write_text("#!/usr/bin/env python3\nimport os,pathlib,sys\n"
                           f"allowed=pathlib.Path({str(self.base)!r}).resolve()\n"
                           "if sys.argv[1:2]==['compose'] and not pathlib.Path.cwd().resolve().is_relative_to(allowed): raise SystemExit(90)\n"
                           f"args=[{shutil.which('docker')!r}]+[{db!r} if x=='meowhome_db' else x for x in sys.argv[1:]]\n"
                           "os.execv(args[0],args)\n")
        wrapper.chmod(0o700)
        date=bindir/'date'
        date.write_text('#!/bin/sh\nif [ "$1" = "+%Y%m%d-%H%M%S" ]; then printf "%s\\n" "$B0_STAMP"; else exec /bin/date "$@"; fi\n')
        date.chmod(0o700)
        return dict(os.environ,PATH=str(bindir)+os.pathsep+os.environ['PATH'],
                    MEOWHOME_PROJECT_DIR=str(project),MEOWHOME_SKIP_FTP_REBUILD='true',B0_STAMP=stamp)

    def backup_pressure(self, a, b):
        project=self.base/'project'; project.mkdir()
        backups=self.storage('backups',23001,size_mib=16)
        # Host-only bind mount makes the actual owner's fixed ./backups directory
        # finite, without changing its production path or implementation.
        (project/'backups').mkdir()
        self.mounts.append(project/'backups')
        command('mount','--bind',str(backups),str(project/'backups'))
        (project/'htdocs').mkdir()
        payload=project/'htdocs/random.bin'; payload.write_bytes(os.urandom(2*1024**2))
        payload_hash=hashlib.sha256(payload.read_bytes()).hexdigest()
        (project/'.env').write_text('DB_ROOT_PASSWORD='+self.passwords[a]+'\nFTP_TLS=NO\nPUID=23001\nPGID=23001\n')
        (project/'.env').chmod(0o600)
        restore_name=self.name+'-db-restored'
        compose={"services":{"mariadb":{
            "image":DB_IMAGE,"container_name":restore_name,"network_mode":"none",
            "user":"23001:23001","read_only":True,"cap_drop":["ALL"],
            "security_opt":["no-new-privileges"],"mem_limit":"256m","memswap_limit":"256m","cpus":.5,"pids_limit":64,
            "labels":{LABEL:self.name},"environment":{"MARIADB_ROOT_PASSWORD":"${DB_ROOT_PASSWORD}"},
            "volumes":["./db:/var/lib/mysql"],"tmpfs":["/run/mysqld:rw,nosuid,nodev,noexec,size=4m,uid=23001,gid=23001,mode=0700","/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777"],
            "logging":{"driver":"local","options":{"max-size":"1m","max-file":"2"}},
            "command":["--innodb-buffer-pool-size=32m","--innodb-log-file-size=8m","--max-connections=12"]}}}
        (project/'docker-compose.yml').write_text(json.dumps(compose))
        env=self.fixture_environment(a,project,'20261101-140000')
        p=command('bash',str(BACKUP),'--with-htdocs',env=env,cwd=project,timeout=60)
        old=backups/'meowhome-backup-20261101-140000.tar.gz'; old_hash=hashlib.sha256(old.read_bytes()).hexdigest()
        metadata=old.stat()
        self.record('backup_positive_control',p.returncode==0 and metadata.st_size>2*1024**2
                    and metadata.st_mode & 0o777==0o600 and metadata.st_uid==23001 and metadata.st_gid==23001,
                    archive_bytes=metadata.st_size,mode=oct(metadata.st_mode & 0o777),
                    uid=metadata.st_uid,gid=metadata.st_gid)
        # Leave enough for inner tarballs, but not their second copy in the outer archive.
        free=os.statvfs(backups).f_bavail*os.statvfs(backups).f_frsize
        pressure=backups/'synthetic-pressure'
        with tarfile.open(old,'r:gz') as archive:
            staging_bytes=sum(member.size for member in archive.getmembers())
        command('fallocate','-l',str(free-staging_bytes-512*1024),str(pressure))
        env['B0_STAMP']='20261101-140001'
        legacy=self.base/'legacy-backup.sh'
        legacy.write_text(command('git','-c','safe.directory='+str(ROOT),'-C',str(ROOT),
                                  'show','v2.9.6-private-stable:assets/tools/backup/backup.sh').stdout)
        p=command('bash',str(legacy),'--with-htdocs',env=env,cwd=project,check=False,timeout=60)
        partial=backups/'meowhome-backup-20261101-140001.tar.gz'
        self.record('frozen_backup_partial_archive_reproduced',p.returncode!=0 and partial.exists()
                    and '[backup] Fertig:' not in p.stdout and 'No space left' in p.stderr,
                    exit=p.returncode,public_partial_bytes=partial.stat().st_size if partial.exists() else None,
                    error=p.stderr[-1000:])
        partial.unlink()
        p=command('bash',str(BACKUP),'--with-htdocs',env=env,cwd=project,check=False,timeout=60)
        self.record('backup_full_destination_safe',p.returncode!=0 and 'No space left' in p.stderr
                    and not partial.exists() and not list(backups.glob('.work-*'))
                    and hashlib.sha256(old.read_bytes()).hexdigest()==old_hash and '[backup] Fertig:' not in p.stdout,
                    exit=p.returncode,previous_backup_unchanged=hashlib.sha256(old.read_bytes()).hexdigest()==old_hash)
        self.record('database_B_unchanged_by_backup_failure',self.sql(b,'SELECT value FROM probe.marker WHERE id=1').stdout.strip()=='b-original')
        pressure.unlink()
        p=command('bash',str(BACKUP),'--with-htdocs',env=env,cwd=project,timeout=60)
        with tarfile.open(partial,'r:gz') as archive:
            manifest=json.load(archive.extractfile('manifest.json'))
            sql=gzip.decompress(archive.extractfile('db/all-databases.sql.gz').read())
            web=archive.extractfile('htdocs.tar.gz').read()
        with tarfile.open(fileobj=io.BytesIO(web),mode='r:gz') as archive:
            actual_hash=hashlib.sha256(archive.extractfile('htdocs/random.bin').read()).hexdigest()
        self.record('backup_recovers_with_valid_contents',manifest['format_version']==2 and b'a-original' in sql
                    and actual_hash==payload_hash and hashlib.sha256(old.read_bytes()).hexdigest()==old_hash,
                    archive_bytes=partial.stat().st_size,web_payload_sha256=actual_hash)
        destination=self.storage('restore',23001,size_mib=256,inodes=4096)
        (destination/'db').mkdir(mode=0o700); os.chown(destination/'db',23001,23001)
        self.containers.append(restore_name)
        self.passwords[restore_name]=self.passwords[a]
        env=self.fixture_environment(restore_name,destination,'20261101-140002')
        p=command('bash',str(RESTORE),str(partial),env=env,cwd=project,check=False,timeout=120)
        if p.returncode:
            raise RuntimeError('Fixture restore failed: '+(p.stderr[-1000:]).replace(self.passwords[a],'[redacted]'))
        self.record('backup_restores_to_fresh_bounded_database',self.sql(restore_name,'SELECT value FROM probe.marker WHERE id=1').stdout.strip()=='a-original'
                    and hashlib.sha256((destination/'htdocs/random.bin').read_bytes()).hexdigest()==payload_hash)
        self.record('database_B_unchanged_by_restore',self.sql(b,'SELECT value FROM probe.marker WHERE id=1').stdout.strip()=='b-original')

    def execute(self, section):
        self.preflight()
        if section in ('all','database','backup'):
            a,data_a=self.database('a',23001)
            b,_=self.database('b',23002)
            if section in ('all','database'): self.database_pressure(a,data_a,b)
            if section in ('all','backup'): self.backup_pressure(a,b)
        if section in ('all','logs'): run_log_checks(self)
        self.record('private_stack_unchanged',self.snapshot()==self.before)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--engine-id',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--section',choices=('all','database','backup','logs'),default='all')
    args=p.parse_args()
    if args.output.exists() or args.output.is_symlink(): p.error('Output must be a new file')
    probe=StorageProbe(args.engine_id)
    def interrupted(signum,frame): raise InterruptedError('Signal '+str(signum))
    signal.signal(signal.SIGTERM,interrupted); signal.signal(signal.SIGINT,interrupted)
    try:
        probe.execute(args.section); probe.results['experiment_passed']=True
    except Exception as e:
        probe.results.update(experiment_passed=False,error=str(e)); print(type(e).__name__+': '+str(e),flush=True)
    finally:
        probe.cleanup()
        args.output.write_text(json.dumps(probe.results,indent=2)+'\n'); args.output.chmod(0o600)
    return 0 if probe.results['experiment_passed'] and not probe.results['cleanup_errors'] else 1


if __name__=='__main__': raise SystemExit(main())
