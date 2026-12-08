"""Disposable FTPS ingress fixture for the B0 customer platform probe.

The relay below is test-only: exactly two explicit TCP forwards per tenant,
FTP control plus one passive data port. It is not a production gateway. FTP's
unchanged entrypoint writes into a bounded copy of its image's /etc; the root
filesystem is read-only. Listener checks cover IPv4 only.
"""

import errno
import hashlib
import json
from pathlib import Path
import time
import uuid

from probe_customer_platform import (
    FTP_IMAGE, LABEL, PYTHON_IMAGE, command,
)


RELAY_CONTROL = 8021
RELAY_DATA = 8022
MAX_PAYLOAD = 1024 * 1024
# Filesystem byte ceilings, including Docker's standard /dev tmpfs.
WRITABLE_MIB = {"/etc": 16, "/var/www": 64, "/tmp": 4, "/var/log": 4,
                "/run": 1, "/srv/ftp": 1, "/dev": 64, "/dev/shm": 1}


def _fixture_auth(probe, tenant, uid, data):
    state = probe.storage("ftp-state-" + tenant, 0, size_mib=16, inodes=2048)
    # Seed only defaults from the pinned image, never installed auth/configuration.
    # Keep the existing entrypoint as the sole UID/PAM/vsftpd configuration owner.
    seed = probe.name + "-ing-" + tenant + "-seed"
    probe.containers.append(seed)
    probe.docker("run", "--rm", "--pull", "never", "--name", seed,
                 "--label", LABEL + "=" + probe.name,
                 "--label", "com.docker.compose.project=" + probe.name,
                 "--network", "none", "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges", "--memory", "64m", "--memory-swap", "64m",
                 "--pids-limit", "8", "--cpus", ".25",
                 "--mount", f"type=bind,source={state},target=/seed",
                 "--entrypoint", "cp", FTP_IMAGE, "-a", "--no-preserve=ownership", "/etc/.", "/seed/")
    auth = state / "vsftpd"
    (auth / "users.d").mkdir(parents=True, exist_ok=True)
    username = "b0_" + tenant + "_" + uuid.uuid4().hex[:8]
    password = "b0-" + uuid.uuid4().hex + "-" + tenant
    hashed = command("openssl", "passwd", "-6", "-stdin", input=password).stdout.strip()
    (auth / "users.txt").write_text(username + "\n" + hashed + "\n")
    (auth / ("users.d/" + username)).write_text("local_root=/var/www\n")
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", str(auth / "key"), "-out", str(auth / "cert"))
    pem = auth / "vsftpd.pem"
    pem.write_bytes((auth / "cert").read_bytes() + (auth / "key").read_bytes())
    pem.chmod(0o600)
    probe.file_exports.extend((auth, pem))
    prep = probe.name + "-ing-" + tenant + "-auth"
    probe.containers.append(prep)
    probe.docker("run", "--rm", "--pull", "never", "--name", prep,
                 "--label", LABEL + "=" + probe.name, "--network", "none",
                 "--label", "com.docker.compose.project=" + probe.name,
                 "--cap-drop", "ALL", "--memory", "96m", "--memory-swap", "96m",
                 "--pids-limit", "8", "--cpus", ".25",
                 "--mount", f"type=bind,source={auth},target=/etc/vsftpd",
                 "--entrypoint", "db5.3_load", FTP_IMAGE,
                 "-T", "-t", "hash", "-f", "/etc/vsftpd/users.txt", "/etc/vsftpd/users.db")
    # Register isolated network before container creation; ingress attachment is separate.
    net = probe.network("ing-" + tenant, isolated=True)
    return {"ftp": None, "network": net, "username": username, "password": password,
            "uid": uid, "auth": str(auth), "state": str(state)}


def _relay_code():
    return r'''import asyncio,sys
listen_data,ftp_host,ftp_data=int(sys.argv[1]),sys.argv[2],int(sys.argv[3])
targets=((ftp_host,21),(ftp_host,ftp_data))
async def handle(reader,writer,target):
    try:
        upstream_r,upstream_w=await asyncio.wait_for(asyncio.open_connection(*target),3)
        async def pump(r,w):
            try:
                while True:
                    b=await r.read(65536)
                    if not b: break
                    w.write(b); await w.drain()
            finally:
                try: w.write_eof()
                except Exception: pass
        await asyncio.gather(pump(reader,upstream_w),pump(upstream_r,writer))
    except Exception: pass
    finally:
        try:
            upstream_w.close()
            await upstream_w.wait_closed()
        except Exception: pass
        writer.close()
        try: await writer.wait_closed()
        except Exception: pass
async def main():
    ip=sys.argv[4]
    servers=[]
    for port,target in zip((8021,8022),targets):
        servers.append(await asyncio.start_server(lambda r,w,t=target:handle(r,w,t),ip,port,limit=65536))
    await asyncio.gather(*(s.serve_forever() for s in servers))
asyncio.run(main())'''


def _start_relay(probe, tenant, ftp, public_network):
    relay = probe.name + "-ing-" + tenant + "-relay"
    probe.containers.append(relay)
    # First attach to the public-facing test bridge. Obtain its actual interface
    # address, then bind only that address; never wildcard or the internal bridge.
    probe.docker("run", "-d", "--pull", "never", "--name", relay,
                 "--label", LABEL + "=" + probe.name, "--network", public_network,
                 "--label", "com.docker.compose.project=" + probe.name,
                 "--user", "65532:65532", "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges", "--memory", "48m", "--memory-swap", "48m",
                 "--cpus", ".25", "--pids-limit", "16", "--log-driver", "local",
                 "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
                 "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=4m",
                 "-p", "127.0.0.1::8021", "-p", "127.0.0.1::8022",
                 "--entrypoint", "python", PYTHON_IMAGE, "-c", "import time; time.sleep(900)")
    detail = json.loads(probe.docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", relay))
    public_ip = detail[public_network]["IPAddress"]
    bindings = json.loads(probe.docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", relay))
    host_bindings = {}
    for key in ("8021/tcp", "8022/tcp"):
        entries = bindings.get(key) or []
        if len(entries) != 1 or entries[0].get("HostIp") != "127.0.0.1":
            raise RuntimeError(f"Unexpected host binding for relay {key}: {entries!r}")
        host_bindings[key] = {"host_ip": entries[0]["HostIp"],
                              "host_port": int(entries[0]["HostPort"])}
    control_port = host_bindings["8021/tcp"]["host_port"]
    data_port = host_bindings["8022/tcp"]["host_port"]
    return {"relay": relay, "public_ip": public_ip,
            "control_port": control_port, "data_port": data_port,
            "host_bindings": host_bindings}


def _start_ftp(probe, tenant, uid, data, auth, net, passive_port):
    probe.require_data_mount(auth.parent)
    ftp = probe.name + "-ing-" + tenant + "-ftp"
    probe.containers.append(ftp)
    probe.docker("run", "-d", "--init", "--pull", "never", "--name", ftp,
                 "--label", LABEL + "=" + probe.name, "--network", net,
                 "--label", "com.docker.compose.project=" + probe.name,
                 "--read-only", "--cap-drop", "NET_RAW", "--security-opt", "no-new-privileges",
                 "--memory", "96m", "--memory-swap", "96m",
                 "--cpus", ".25", "--pids-limit", "24", "--log-driver", "local",
                 "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
                 "--tmpfs", "/var/log:rw,nosuid,nodev,noexec,size=4m",
                 "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=4m",
                 "--tmpfs", "/run:rw,nosuid,nodev,noexec,size=1m",
                 "--tmpfs", "/srv/ftp:rw,nosuid,nodev,noexec,size=1m",
                 "--shm-size", "1m",
                 "-e", f"PUID={uid}", "-e", f"PGID={uid}", "-e", "FTP_TLS=YES",
                 # vsftpd needs a numeric passive address; the normal client
                 # deliberately ignores it and uses the host.docker.internal
                 # control destination for EPSV/PASV data connections.
                 "-e", "FTP_PUBLIC_HOST=127.0.0.1",
                 "-e", f"FTP_PASV_MIN={passive_port}", "-e", f"FTP_PASV_MAX={passive_port}",
                 "--mount", f"type=bind,source={data},target=/var/www",
                 "--mount", f"type=bind,source={auth.parent},target=/etc",
                 "--mount", f"type=bind,source={auth}/vsftpd.pem,target=/etc/ssl/private/vsftpd.pem,readonly",
                 FTP_IMAGE)
    return ftp


def _client(probe, observer, host_port, credentials, action, payload=b"", *, windows_native=False):
    windows_native = bool(windows_native and getattr(probe, "windows_python", None))
    host = "127.0.0.1" if windows_native else "host.docker.internal"
    code = r'''import ftplib,io,json,ssl,sys
args=json.load(sys.stdin); port=args['port']; user=args['user']; pw=args['password']; action=args['action']; payload=args['payload']
f=ftplib.FTP_TLS(context=ssl._create_unverified_context(),timeout=8)
f.connect(HOST,port); f.login(user,pw); f.prot_p()
if action=='list': result={'entries':f.nlst()}
elif action=='roundtrip':
 data=payload.encode(); f.storbinary('STOR ingress.bin',io.BytesIO(data)); out=io.BytesIO(); f.retrbinary('RETR ingress.bin',out.write); result={'size':len(out.getvalue()),'sha256':__import__('hashlib').sha256(out.getvalue()).hexdigest()}
elif action=='verify':
 out=io.BytesIO(); f.retrbinary('RETR ingress.bin',out.write); result={'size':len(out.getvalue()),'sha256':__import__('hashlib').sha256(out.getvalue()).hexdigest()}
f.quit(); print(json.dumps(result))'''.replace("HOST", repr(host))
    run = ([str(probe.windows_python), "-c", code] if windows_native else
           ["docker", "exec", "-i", observer, "python", "-c", code])
    return json.loads(command(*run,
        input=json.dumps({"port": host_port, "user": credentials["username"],
                          "password": credentials["password"], "action": action,
                          "payload": payload.decode("ascii")}), timeout=40).stdout)


def _login_rejected(observer, host_port, credentials):
    code = r'''import ftplib,json,ssl,sys
a=json.load(sys.stdin); f=ftplib.FTP_TLS(context=ssl._create_unverified_context(),timeout=5)
try:
 f.connect('host.docker.internal',a['port']); f.login(a['user'],a['password']); f.close(); print(json.dumps({'rejected':False}))
except ftplib.error_perm as e:
 print(json.dumps({'rejected':str(e).startswith('530')}))
except Exception:
 print(json.dumps({'rejected':False}))'''
    p = command("docker", "exec", "-i", observer, "python", "-c", code,
                input=json.dumps({"port": host_port, "user": credentials["username"],
                                  "password": credentials["password"]}), timeout=15)
    return json.loads(p.stdout)["rejected"]


def _filesystem_snapshot(probe, tenant, ftp):
    code = r'''import errno,json,os,pwd,stat
mounts=[]
for line in open('/proc/self/mountinfo'):
 left,right=line.strip().split(' - ',1); fields=left.split(); kind=right.split()[0]
 if 'rw' in fields[5].split(','):
  v=os.statvfs(fields[4])
  st=os.stat(fields[4])
  mounts.append({'path':fields[4],'type':kind,'options':fields[5],
                 'bytes':v.f_blocks*v.f_frsize,'inodes':v.f_files,
                 'is_character_device':stat.S_ISCHR(st.st_mode),
                 'device_major_minor':[os.major(st.st_rdev),os.minor(st.st_rdev)] if stat.S_ISCHR(st.st_mode) else None})
denied={}
for path in ('/.b0-root-write','/usr/.b0-root-write','/var/.b0-root-write'):
 try:
  fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd);os.unlink(path);denied[path]=None
 except OSError as e: denied[path]=e.errno
for path in ('/etc/ssl/private/vsftpd.pem','/etc/hosts','/etc/hostname','/etc/resolv.conf'):
 try:
  fd=os.open(path,os.O_WRONLY);os.close(fd);denied[path]=None
 except OSError as e: denied[path]=e.errno
user=pwd.getpwnam('ftp')
print(json.dumps({'writable_mounts':mounts,'root_write_errno':denied,'uid':user.pw_uid,'gid':user.pw_gid}))'''
    result=json.loads(probe.docker('exec',ftp['ftp'],'python3','-c',code))
    info=json.loads(probe.docker('inspect',ftp['ftp']))[0]
    masked=set(info['HostConfig'].get('MaskedPaths') or [])
    for mount in result['writable_mounts']:
        mount['masked_path']=mount['path'] in masked
        mount['excluded_docker_null_mask']=bool(
            mount['masked_path'] and mount['is_character_device']
            and mount['device_major_minor']==[1,3])
    # Docker can expose /dev/null over selected /proc pseudo-files. Exclude only
    # the exact inspect-declared masks that are actually the 1:3 null device.
    kernel_interfaces={('/proc','proc'),('/dev/pts','devpts'),('/dev/mqueue','mqueue')}
    ordinary=[m for m in result['writable_mounts'] if not m['excluded_docker_null_mask']
              and (m['path'],m['type']) not in kernel_interfaces]
    valid={m['path'] for m in ordinary} == set(WRITABLE_MIB)
    valid=valid and all(0 < m['bytes'] <= WRITABLE_MIB[m['path']]*1024**2
                       and m['type'] in ('ext4','tmpfs') for m in ordinary)
    probe.record(tenant+'_FTP_bounded_writable_mounts',valid,
                 writable_mounts=result['writable_mounts'],masked_paths=sorted(masked))
    probe.record(tenant+'_FTP_readonly_root',info['HostConfig']['ReadonlyRootfs']
                 and all(e==errno.EROFS for e in result['root_write_errno'].values()),
                 write_errno=result['root_write_errno'])
    probe.record(tenant+'_FTP_mapped_identity',result['uid']==ftp['uid'] and result['gid']==ftp['uid'],
                 uid=result['uid'],gid=result['gid'])
    return result


def _fill_mount(probe, ftp, path, writable_mib):
    """Fill one declared writable filesystem using only a fixture-owned file."""
    code = r'''import errno,json,os,sys
root=sys.argv[1]; limit=int(sys.argv[2]); path=os.path.join(root,'.b0-state-fill')
fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); written=0; error=None
chunk=b'B0 bounded FTP state probe\\n'*(1024*32)
try:
 while written < limit:
  try:
   n=os.write(fd,chunk[:min(len(chunk),limit-written)])
   if n<=0: raise RuntimeError('write returned no progress')
   written+=n
  except OSError as e:
   error=e.errno
   break
finally: os.close(fd)
print(json.dumps({'path':path,'written':written,'errno':error,'expected_errno':errno.ENOSPC,'limit':limit}))'''
    limit=(writable_mib+1)*1024**2
    return json.loads(probe.docker('exec',ftp['ftp'],'python3','-c',code,path,str(limit)))


def _remove_fill(probe, ftp, path):
    code = "import os,sys; os.unlink(os.path.join(sys.argv[1],'.b0-state-fill'))"
    probe.docker('exec',ftp['ftp'],'python3','-c',code,path)


def _mark_tmpfs(probe, ftp):
    paths=('/tmp','/var/log','/run','/srv/ftp','/dev/shm','/dev')
    code="import os,sys; [open(os.path.join(p,'.b0-restart-marker'),'x').close() for p in sys.argv[1].split(':')]"
    probe.docker('exec',ftp['ftp'],'python3','-c',code,':'.join(paths))
    return paths


def _wait_ftps(probe, observer, port, ftp, timeout=30):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            return _client(probe,observer,port,ftp,'list')
        except Exception:
            time.sleep(.2)
    raise RuntimeError('Disposable FTPS endpoint did not recover before the bounded readiness deadline')


def _bounded_state_checks(probe, observer, a, b, ra, rb, data_a, data_b, payloads, filesystem):
    mounts={m['path']:m for m in filesystem['writable_mounts']}
    paths=('/etc','/tmp','/var/log','/run','/srv/ftp','/dev/shm','/dev')
    checks=[]
    for path in paths:
        mount=mounts.get(path)
        if not mount:
            raise AssertionError('Missing writable FTP state mount: '+path)
        measured_mib=(mount['bytes']+1024**2-1)//(1024**2)
        if measured_mib>WRITABLE_MIB[path]:
            raise AssertionError('FTP writable mount exceeds declared probe ceiling: '+path)
        fill=_fill_mount(probe,a,path,measured_mib)
        retained=True
        try:
            probe.record('FTP_state_fill_'+path.replace('/','_'),fill['errno']==fill['expected_errno']
                         and 0<fill['written']<=fill['limit'],**fill,
                         semantics='synthetic fixture file only; excludes Docker log-driver bytes')
            b_transfer=_client(probe,observer,rb['control_port'],b,'roundtrip',payloads['b'])
            b_ok=(b_transfer['sha256']==hashlib.sha256(payloads['b']).hexdigest()
                  and (data_b/'ingress.bin').read_bytes()==payloads['b'])
            probe.record('FTP_B_transfer_while_A_'+path.replace('/','_')+'_full',b_ok,
                         transfer=b_transfer)
        finally:
            _remove_fill(probe,a,path)
            retained=False
        a_transfer=_client(probe,observer,ra['control_port'],a,'roundtrip',payloads['a'])
        a_ok=(a_transfer['sha256']==hashlib.sha256(payloads['a']).hexdigest()
              and (data_a/'ingress.bin').read_bytes()==payloads['a'])
        probe.record('FTP_A_transfer_after_'+path.replace('/','_')+'_cleanup',a_ok,
                     transfer=a_transfer,fill_removed=not retained)
        checks.append({'path':path,'fill':fill,'b_transfer_while_full':b_transfer,
                       'a_transfer_after_cleanup':a_transfer})

    markers=_mark_tmpfs(probe,a)
    engine=json.loads(probe.docker('info','--format','{{json .}}'))
    if engine['ID']!=probe.engine_id:
        raise RuntimeError('Docker engine identity changed before scoped FTP restart')
    ids={name:probe.docker('inspect','--format','{{.Id}}',name) for name in (a['ftp'],b['ftp'])}
    b_started=probe.docker('inspect','--format','{{.State.StartedAt}}',b['ftp'])
    for name in (a['ftp'],b['ftp']):
        label=probe.docker('inspect','--format','{{index .Config.Labels "'+LABEL+'"}}',name)
        if label!=probe.name:
            raise RuntimeError('Unexpected disposable FTP container label before scoped restart')
    probe.docker('restart','--time','15',a['ftp'])
    ready=_wait_ftps(probe,observer,ra['control_port'],a)
    transfer=_client(probe,observer,ra['control_port'],a,'verify')
    a_ok=(transfer['sha256']==hashlib.sha256(payloads['a']).hexdigest()
          and (data_a/'ingress.bin').read_bytes()==payloads['a'])
    marker_code="import json,os,sys; print(json.dumps({p:os.path.exists(os.path.join(p,'.b0-restart-marker')) for p in sys.argv[1].split(':')}))"
    marker_state=json.loads(probe.docker('exec',a['ftp'],'python3','-c',marker_code,':'.join(markers)))
    ids_after={name:probe.docker('inspect','--format','{{.Id}}',name) for name in (a['ftp'],b['ftp'])}
    b_started_after=probe.docker('inspect','--format','{{.State.StartedAt}}',b['ftp'])
    engine_after=json.loads(probe.docker('info','--format','{{json .}}'))
    b_transfer=_client(probe,observer,rb['control_port'],b,'verify')
    b_ok=(b_transfer['sha256']==hashlib.sha256(payloads['b']).hexdigest()
          and (data_b/'ingress.bin').read_bytes()==payloads['b'])
    probe.record('FTP_A_restart_recovers_original_auth_and_data',a_ok and isinstance(ready,dict),
                 transfer=transfer)
    probe.record('FTP_A_tmpfs_markers_reset_on_restart',not any(marker_state.values()),
                 marker_state=marker_state)
    probe.record('FTP_B_unchanged_by_scoped_A_restart',b_ok and ids_after[b['ftp']]==ids[b['ftp']]
                 and b_started_after==b_started,
                 transfer=b_transfer,b_container_id_unchanged=ids_after[b['ftp']]==ids[b['ftp']],
                 b_start_time_unchanged=b_started_after==b_started)
    probe.record('FTP_A_container_identity_and_engine_unchanged',ids_after[a['ftp']]==ids[a['ftp']]
                 and engine_after['ID']==probe.engine_id,
                 a_container_id_unchanged=ids_after[a['ftp']]==ids[a['ftp']],engine_id=engine_after['ID'])
    _filesystem_snapshot(probe,'a_after_restart',a)
    return checks


def run_ftps_ingress(probe, data_a: Path, data_b: Path):
    """Create A/B frozen-image FTPS endpoints behind two test TCP relays.

    Caller owns root/engine preflight and cleanup. The fixture uses no installed
    project configuration, FTP database, certificate, or cross-tenant mounts.
    """
    for path in (data_a, data_b):
        probe.require_data_mount(path)
    public_network = probe.network("ing-public", isolated=False)
    a = _fixture_auth(probe, "a", 23001, data_a)
    b = _fixture_auth(probe, "b", 23002, data_b)
    # Observer is a normal container using Docker Desktop's existing
    # host.docker.internal resolution; both target bridges stay internal.
    observer = probe.name + "-ing-observer"
    probe.containers.append(observer)
    probe.docker("run", "-d", "--pull", "never", "--name", observer,
                 "--label", LABEL + "=" + probe.name, "--network", public_network,
                 "--label", "com.docker.compose.project=" + probe.name,
                 "--user", "65532:65532",
                 "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--memory", "48m", "--memory-swap", "48m", "--cpus", ".25", "--pids-limit", "16",
                 "--entrypoint", "python", PYTHON_IMAGE, "-c", "import time; time.sleep(900)")
    ra = _start_relay(probe, "a", a, public_network)
    rb = _start_relay(probe, "b", b, public_network)
    for tenant, ftp, relay, data, uid in (("a", a, ra, data_a, 23001), ("b", b, rb, data_b, 23002)):
        ftp["ftp"] = _start_ftp(probe, tenant, uid, data, Path(ftp["auth"]), ftp["network"], relay["data_port"])
        probe.docker("network", "connect", ftp["network"], relay["relay"])
        detail = json.loads(probe.docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", relay["relay"]))
        relay_internal_ip = detail[ftp["network"]]["IPAddress"]
        ftp_ip = json.loads(probe.docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", ftp["ftp"]))[ftp["network"]]["IPAddress"]
        probe.docker("exec", "-d", relay["relay"], "python", "-c",
                     _relay_code(),
                     str(relay["data_port"]), ftp_ip, str(relay["data_port"]), relay["public_ip"])
        ftp["internal_ip"] = ftp_ip
        ftp["relay_internal_ip"] = relay_internal_ip
    results = {}
    payloads = {}
    for tenant, ftp, relay in (("a", a, ra), ("b", b, rb)):
        port = relay["control_port"]
        deadline = time.monotonic() + 12
        last = None
        while time.monotonic() < deadline:
            try:
                last = _client(probe, observer, port, ftp, "list")
                break
            except Exception:
                time.sleep(.2)
        if last is None:
            raise RuntimeError("Disposable FTPS control connection did not become ready")
        filesystem=_filesystem_snapshot(probe,tenant,ftp)
        payload = ("b0-ingress-" + tenant + "-" + uuid.uuid4().hex).encode("ascii")
        payloads[tenant] = payload
        if len(payload) > MAX_PAYLOAD:
            raise ValueError("Fixture payload exceeds 1 MiB bound")
        roundtrip = _client(probe, observer, port, ftp, "roundtrip", payload)
        if roundtrip["size"] != len(payload) or roundtrip["sha256"] != hashlib.sha256(payload).hexdigest():
            raise AssertionError("FTPS upload/download integrity mismatch")
        reverse = command("docker", "exec", ftp["ftp"], "python3", "-c",
            "import socket,json,sys; out=[]\nfor p in (8021,8022):\n s=socket.socket(); s.settimeout(.5)\n try: s.connect((sys.argv[1],p)); ok=True\n except OSError: ok=False\n finally: s.close()\n out.append(ok)\nprint(json.dumps(out))",
            ftp["relay_internal_ip"])
        reverse_ok = json.loads(reverse.stdout)
        if any(reverse_ok):
            raise AssertionError("FTPS tenant can reach relay through its internal interface")
        # Record only metadata; never return/log credentials.
        results[tenant] = {"ftp": ftp["ftp"], "relay": relay["relay"],
                           "network": ftp["network"], "public_network": public_network,
                           "control_port": port, "passive_ports": [relay["data_port"]],
                           "host_bindings": relay["host_bindings"],
                           "container_passive_ports": [relay["data_port"]],
                           "public_ips": [relay["public_ip"]],
                           "internal_ips": [ftp["internal_ip"], ftp["relay_internal_ip"]],
                           "observer": observer, "list_ok": isinstance(last, dict),
                           "roundtrip": roundtrip, "relay_reverse_denied": not any(reverse_ok)}
        results[tenant]['filesystem']=filesystem
        if getattr(probe, "windows_python", None):
            windows_list = _client(probe, observer, port, ftp, "list", windows_native=True)
            windows_roundtrip = _client(probe, observer, port, ftp, "roundtrip", payload,
                                        windows_native=True)
            if (windows_roundtrip["size"] != len(payload) or
                    windows_roundtrip["sha256"] != hashlib.sha256(payload).hexdigest()):
                raise AssertionError("Windows-native FTPS upload/download integrity mismatch")
            results[tenant]["windows_list"] = windows_list
            results[tenant]["windows_roundtrip"] = windows_roundtrip
    cross_a_to_b = _login_rejected(observer, rb["control_port"], a)
    cross_b_to_a = _login_rejected(observer, ra["control_port"], b)
    if not (cross_a_to_b and cross_b_to_a):
        raise AssertionError("Cross-tenant FTPS credentials were accepted")
    results["cross_tenant_login_rejected"] = {"a_to_b": cross_a_to_b, "b_to_a": cross_b_to_a}
    results['bounded_state_stress'] = _bounded_state_checks(
        probe, observer, a, b, ra, rb, data_a, data_b, payloads, results['a']['filesystem'])
    if not getattr(probe, "windows_python", None):
        results["missing_capabilities"] = ["windows_native_ftps"]
    return results
