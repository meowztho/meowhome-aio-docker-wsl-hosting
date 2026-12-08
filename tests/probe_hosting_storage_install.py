"""Isolated installed CLI -> Compose -> storage helper test on Docker Desktop.

Requires WSL root and explicit Desktop socket. Builds only the storage helper in
a fresh private fixture. Never starts application services or activates customers.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() or os.environ.get('DOCKER_CONTEXT') or not os.environ.get('DOCKER_HOST', '').startswith('unix:///mnt/wsl/docker-desktop/'):
        raise SystemExit('WSL root and explicit Docker Desktop endpoint required')
    source = Path(__file__).resolve().parents[1]
    project = Path(tempfile.mkdtemp(prefix='meowhome-storage-install-', dir='/var/tmp'))
    project_name = 'mh-storage-' + uuid.uuid4().hex[:12]
    env = dict(os.environ, COMPOSE_PROJECT_NAME=project_name, SUDO_UID='1001', SUDO_GID='1001')
    def run(parts, **kwargs):
        return subprocess.run(parts, env=env, text=True, capture_output=True, timeout=2000, **kwargs)
    def docker(*parts):
        result = run(['docker', *parts])
        if result.returncode:
            raise RuntimeError('Probe Docker command failed')
        return result.stdout
    info = json.loads(docker('info', '--format', '{{json .}}'))
    if info['ID'] != args.engine_id or info['Name'] != 'docker-desktop':
        raise SystemExit('Engine mismatch')
    def private_snapshot():
        return sorted(docker('ps', '-a', '--filter', 'label=com.docker.compose.project=meowhome',
                             '--format', '{{.ID}} {{.Names}} {{.State}}').splitlines())
    before = private_snapshot()
    receipt = {'scope': 'Installed image preparation only; no customer activation or automatic startup',
               'project': str(project), 'project_name': project_name, 'engine_id': args.engine_id,
               'checks': [], 'cleanup_errors': [], 'source_sha256': {}}
    for name in ('init-meowhome.sh', 'assets/root/docker-compose.yml', 'assets/tools/meowhome.py',
                 'assets/tools/hosting.py', 'assets/tools/hosting_storage.py', 'meowhome-storage/Dockerfile',
                 'meowhome-storage/helper.py', 'tests/probe_hosting_storage_install.py'):
        receipt['source_sha256'][name] = hashlib.sha256((source/name).read_bytes()).hexdigest()
    def record(name, passed, **extra):
        row = {'name': name, 'passed': bool(passed), **extra}
        receipt['checks'].append(row)
        print(json.dumps(row), flush=True)
        if not passed:
            raise RuntimeError('Probe check failed: ' + name)
    cli = ['python3', str(project/'tools/meowhome.py'), '--project', str(project), 'hosting']
    backing = None
    try:
        # Installer stdout contains fresh credentials; discard it, never publish.
        installed = run(['bash', str(source/'init-meowhome.sh'), str(project)])
        record('fresh_install', installed.returncode == 0)
        env_path = project/'.env'
        initial = env_path.read_text()
        initial = '\n'.join(line for line in initial.splitlines()
                            if line.partition('=')[0] not in {'MEOWHOME_HOSTING_MODE', 'MEOWHOME_ENGINE_ID'})
        env_path.write_text(initial+'\nMEOWHOME_HOSTING_MODE=multi\nMEOWHOME_ENGINE_ID='+args.engine_id+'\n')
        def invoke(*parts):
            result = run(cli+list(parts))
            if result.returncode:
                raise RuntimeError('Installed hosting CLI failed')
            return json.loads(result.stdout)
        invoke('init', '--json')
        customer = invoke('create', 'Storage fixture', '--json')
        definition = invoke('storage-reserve', customer['id'], '--size-mib', '64', '--inodes', '4097',
                            '--request-id', project_name, '--revision', '1', '--json')
        configured = json.loads(docker('compose', '-f', str(project/'docker-compose.yml'),
                                      '--profile', 'hosting-maintenance', 'config', '--format', 'json'))
        service = configured['services']['storage']
        record('helper_has_only_storage_mount_and_no_network',
               service['network_mode']=='none' and len(service['volumes'])==1 and
               service['volumes'][0]['target']=='/storage' and not service.get('environment') and
               service['read_only'] and service['restart']=='no' and
               'hosting-maintenance' in service['profiles'])
        matching_env = env_path.read_text()
        env_path.write_text(matching_env.replace(args.engine_id, 'wrong-engine-123456'))
        refused = run(cli+['storage-prepare', customer['id'], '--json'])
        record('wrong_engine_refused_before_storage_directory', refused.returncode != 0 and
               not (project/'.hosting-storage').exists())
        env_path.write_text(matching_env)
        first = invoke('storage-prepare', customer['id'], '--json')
        backing = project/'.hosting-storage'/(definition['storage_id']+'.ext4')
        record('installed_helper_prepares_reserved_image', first['prepared'] and backing.exists() and
               first['storage_id']==definition['storage_id'] and
               first['filesystem_uuid']==definition['filesystem_uuid'] and
               definition['inode_limit']==4097 and first['inode_count']==4096 and
               backing.stat().st_blocks*512>=64*1024**2, result=first)
        digest = hashlib.sha256(backing.read_bytes()).hexdigest()
        second = invoke('storage-prepare', customer['id'], '--json')
        record('installed_retry_keeps_identity_and_bytes', first==second and
               hashlib.sha256(backing.read_bytes()).hexdigest()==digest)
        record('customer_remains_suspended', invoke('list', '--json')==[customer])
        record('one_shot_container_removed', not docker('ps', '-aq', '--filter',
               'label=com.docker.compose.project='+project_name).strip())
        image = json.loads(docker('image', 'inspect', project_name+'-storage'))[0]
        receipt['helper_image_id'] = image['Id']
    except Exception as exc:
        receipt['error_type'] = type(exc).__name__
        receipt['error'] = str(exc)  # fixed probe errors only; no subprocess output
    finally:
        try:
            remaining = docker('ps', '-aq', '--filter', 'label=com.docker.compose.project='+project_name).split()
            for container in remaining:
                row = json.loads(docker('inspect', container))[0]
                labels = row['Config'].get('Labels', {})
                if labels.get('com.docker.compose.project') != project_name or labels.get('com.docker.compose.service') != 'storage':
                    raise RuntimeError('Foreign fixture container; refusing cleanup')
                docker('rm', '-f', container)
            if backing and backing.exists():
                attached = run(['losetup', '-j', str(backing)])
                if attached.returncode or attached.stdout.strip():
                    raise RuntimeError('Backing file still referenced')
                backing.unlink()
            image_name = project_name+'-storage'
            exists = run(['docker', 'image', 'inspect', image_name])
            if exists.returncode == 0:
                docker('image', 'rm', image_name)
        except Exception as exc:
            receipt['cleanup_errors'].append(str(exc))
        receipt['private_containers_unchanged'] = private_snapshot()==before
        receipt['passed'] = not receipt.get('error') and not receipt['cleanup_errors'] and receipt['private_containers_unchanged']
        args.output.write_text(json.dumps(receipt, indent=2)+'\n')
        print(json.dumps({'passed':receipt['passed'], 'output':str(args.output),
                          'cleanup_errors':receipt['cleanup_errors']}), flush=True)
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
