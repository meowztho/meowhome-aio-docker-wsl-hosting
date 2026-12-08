"""Disposable engine behavior probe for future customer FTP site views."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid


def passed(receipt):
    observed = receipt['observations']
    parent = observed.get('protected_parent', {})
    return (not receipt.get('error_type') and not receipt['cleanup_errors']
            and observed.get('fixed_web_mount_blocks_database_link') is True
            and isinstance(parent, dict) and parent.get('site_write') is True
            and parent.get('replacement_denied') is True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine-id', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() or os.environ.get('DOCKER_CONTEXT') or not os.environ.get('DOCKER_HOST', '').startswith('unix:///mnt/wsl/docker-desktop/'):
        raise SystemExit('Explicit Desktop endpoint and WSL root required')
    name = 'meowhome-ftp-subpath-' + uuid.uuid4().hex[:12]
    label = 'io.meowhome.ftp-subpath-probe='

    def docker(*parts):
        result = subprocess.run(['docker', *parts], capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError('Disposable Docker operation failed')
        return result.stdout.strip()

    info = json.loads(docker('info', '--format', '{{json .}}'))
    if info.get('ID') != args.engine_id or info.get('Name') != 'docker-desktop':
        raise SystemExit('Engine mismatch')
    image = docker('image', 'inspect', 'meowhome-ui:2.9.6-private-stable', '--format', '{{.Id}}')
    receipt = {'scope': __doc__, 'engine': {k: info[k] for k in ('ID', 'Name', 'ServerVersion')},
               'image': image, 'volume': name, 'observations': {}, 'cleanup_errors': [],
               'probe_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def run(code, *, subpath=None, uid=None, readonly=False):
        mount = 'type=volume,src=' + name + ',dst=/fixture'
        if subpath:
            mount += ',volume-subpath=' + subpath
        if readonly:
            mount += ',readonly'
        options = ['--cap-drop', 'ALL']
        if uid is not None:
            options += ['--user', str(uid) + ':' + str(uid)]
        else:
            options += ['--cap-add', 'CHOWN', '--cap-add', 'FOWNER', '--cap-add', 'FSETID']
        return docker('run', '--rm', '--pull', 'never', '--label', label + name,
                      '--network', 'none', '--read-only', '--security-opt', 'no-new-privileges',
                      '--memory', '64m', '--pids-limit', '32', *options,
                      '--mount', mount, image, 'python3', '-B', '-c', code)
    try:
        docker('volume', 'create', '--label', label + name, name)
        run("import os,pathlib; p=pathlib.Path('/fixture'); (p/'web').mkdir(); (p/'db').mkdir(); "
            "(p/'db/marker').write_text('synthetic-database-marker'); (p/'web/site').symlink_to('../db'); "
            "os.chown(p/'web',23000,23000);os.chown(p/'db',23000,23000)")
        # Record actual behavior, including refusal if a future daemon rejects it.
        try:
            selected = run("import pathlib;print(pathlib.Path('/fixture/marker').read_text())",
                           subpath='web/site', uid=23000, readonly=True)
            receipt['observations']['nested_symlink_selects_database'] = selected == 'synthetic-database-marker'
        except RuntimeError:
            receipt['observations']['nested_symlink_selects_database'] = False
        receipt['observations']['fixed_web_mount_blocks_database_link'] = run(
            "import pathlib;print(not pathlib.Path('/fixture/site/marker').exists())",
            subpath='web', uid=23000, readonly=True) == 'True'
        run("import os,pathlib; p=pathlib.Path('/fixture/web'); os.chown(p,0,0); (p/'site').unlink(); (p/'site').mkdir(); "
            "os.chown(p/'site',23000,23000);os.chmod(p/'site',0o2770);os.chown(p,0,0);os.chmod(p,0o755)")
        receipt['observations']['protected_parent'] = json.loads(run(
            "import json,pathlib; p=pathlib.Path('/fixture'); out={}; "
            "(p/'site/upload').write_text('own site write');out['site_write']=True\n"
            "try: (p/'site').rename(p/'replaced');out['replacement_denied']=False\n"
            "except PermissionError: out['replacement_denied']=True\n"
            "print(json.dumps(out))", subpath='web', uid=23000))
    except Exception as exc:
        receipt['error_type'] = type(exc).__name__
    finally:
        try:
            for container in docker('ps', '-aq', '--filter', 'label=' + label + name).split():
                row = json.loads(docker('inspect', container))[0]
                if (row['Config'].get('Labels') or {}).get(label[:-1]) != name:
                    raise RuntimeError('Foreign container')
                docker('rm', '-f', container)
            volume = json.loads(docker('volume', 'inspect', name))[0]
            if volume.get('Labels') != {label[:-1]: name} or docker('ps', '-aq', '--filter', 'volume=' + name):
                raise RuntimeError('Foreign volume or live reference')
            docker('volume', 'rm', name)
        except Exception:
            receipt['cleanup_errors'].append('Fixture cleanup incomplete')
    receipt['passed'] = passed(receipt)
    args.output.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
