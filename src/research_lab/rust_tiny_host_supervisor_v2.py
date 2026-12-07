"""Root host service for the measured, single-CPU mixed Tiny image.

Install separately on /run/onesesh-tiny-host-v2.sock (systemd Accept=yes,
StandardInput=socket). The V1 wire grammar and metadata-only collect locator
are unchanged. The original V1 socket/config must remain reachable for its
retained collections. Both services use the same host-private directory lock,
persistent slot and attempt namespace. A held/unknown job requires independent
reconciliation. The configured release digests select numerical implementations,
not grants, financial settlement, resource headroom or live activation.
"""
import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys

from . import rust_tiny_bridge_v1 as bridge
from . import rust_tiny_host_supervisor_v1 as host
from . import rust_tiny_stdio_v2 as draw
from .contracts import canonical_json

CONFIG = Path('/etc/onesesh-tiny-host-v2.json')
SOCKET = '/run/onesesh-tiny-host-v2.sock'
PROFILE = 'fixed_mixed_tiny_host_supervisor_v2'
IMAGE = 'sha256:affc6950dfad976bac62d3e00adf08e95dd852730932bf5628c0f1d11cdcf857'
TRAIN = '37d3f8e390367845fb6fc072ef0f3f164a466d1a4e4164ce37dd589883fc3dbb'
DRAW = '76dede7c0f35d2b12ce93bf3ea4fee92ba537777deab6512c39e32e7871b9692'
# Digests of the sorted environment array from the retained mixed OCI config,
# then from that array with the three fixed create-time overrides applied.
IMAGE_ENV = 'ce054b41cee10748f997ef11f82184beee301da422cf88949e240b0e943d5362'
CONTAINER_ENV = '8c4f111fd0f0df2e57e8b6cc960e8c4545c95f17768d8b290eacdeac3f0fed14'


def configuration(raw):
    value = bridge._decode_json(raw)
    host.require(type(value) is dict and set(value) == {
        'schema_version','profile','peer_uid','image_id','training_release_sha256','draw_release_sha256',
        'docker_client_sha256'})
    host.require(type(value['schema_version']) is int and value['schema_version'] == 2
                 and value['profile'] == PROFILE and value['image_id'] == IMAGE
                 and value['training_release_sha256'] == TRAIN and value['draw_release_sha256'] == DRAW
                 and type(value['peer_uid']) is int and 0 < value['peer_uid'] < 2**32 - 1
                 and type(value['docker_client_sha256']) is str and host.HEX.fullmatch(value['docker_client_sha256']))
    return value


def selected(packet, config):
    release = bridge._decode_json(packet)['release']
    version = release['schema_version']
    host.require(type(version) is int)
    if version == 1:
        measured, raw, request_sha, _, timeout, binding = bridge._parse_input(packet)
        host.require(measured.release_sha256 == config['training_release_sha256'] == TRAIN
                     and bridge._decode_json(raw)['operation'] in ('initialize','train','fork')
                     and timeout <= 180)
        return request_sha, TRAIN, timeout, binding
    host.require(version == 2 and config['draw_release_sha256'] == DRAW)
    request_sha, timeout, binding = draw.parse_enrolled_draw_packet(packet, DRAW, allow_fixture=False)
    host.require(timeout <= 60)
    return request_sha, DRAW, timeout, binding


def create_args(image, name, timeout):
    args = host.create_args(image, name, timeout)
    host.require(args.count('--cpus=2') == 1)
    args[args.index('--cpus=2')] = '--cpus=1'
    return args


def environment_matches(values, expected):
    return (type(values) is list and all(type(value) is str for value in values)
            and host.sha(canonical_json(sorted(values))) == expected)


def checked_image(raw):
    rows = bridge._decode_json(raw)
    host.require(type(rows) is list and len(rows) == 1)
    row = rows[0]
    cfg = row['Config']
    host.require(row['Id'] == IMAGE and row['Os'] == 'linux' and row['Architecture'] == 'amd64'
                 and cfg['User'] == '10001:10001' and cfg['WorkingDir'] == '/opt/onesesh-tiny-stdio'
                 and cfg['Entrypoint'] == host.ENTRY and cfg.get('Cmd') in (None, []) and not cfg.get('Volumes')
                 and environment_matches(cfg.get('Env'), IMAGE_ENV))


def checked_container(raw, cid, name, timeout, phase):
    rows = bridge._decode_json(raw)
    host.require(type(rows) is list and len(rows) == 1)
    row = rows[0]
    cfg, limits, state = row['Config'], row['HostConfig'], row['State']
    command = host.worker_command(timeout)
    host.require(row['Id'] == cid and row['Name'] == '/'+name and row['Image'] == IMAGE
                 and cfg['Image'] == IMAGE and row['Path'] == '/usr/bin/timeout' and row['Args'] == command
                 and cfg['Entrypoint'] == ['/usr/bin/timeout'] and cfg['Cmd'] == command
                 and cfg['User'] == '10001:10001' and cfg['WorkingDir'] == '/tmp'
                 and cfg['Tty'] is False and cfg['OpenStdin'] is True and cfg.get('Healthcheck') == {'Test':['NONE']}
                 and environment_matches(cfg.get('Env'), CONTAINER_ENV)
                 and type(row['RestartCount']) is int and row['RestartCount'] == 0)
    required = {'NetworkMode':'none','ReadonlyRootfs':True,'Privileged':False,'NanoCpus':1_000_000_000,
                'Memory':2*1024*host.MIB,'MemorySwap':2*1024*host.MIB,'PidsLimit':128,'ShmSize':16*host.MIB,
                'IpcMode':'private','CgroupnsMode':'private','CapDrop':['ALL'],'CpuQuota':0,'CpuPeriod':0,
                'Ulimits':[{'Name':'core','Hard':0,'Soft':0}],
                'SecurityOpt':['no-new-privileges'],'Tmpfs':{'/tmp':host.TMPFS},
                'LogConfig':{'Type':'none','Config':{}},'RestartPolicy':{'Name':'no','MaximumRetryCount':0}}
    host.require(all(type(limits.get(k)) is type(v) and limits[k] == v for k,v in required.items()))
    host.require(row['Mounts'] == [] and not cfg.get('Volumes')
                 and not any(limits.get(k) for k in ('Binds','Mounts','VolumesFrom','Devices','DeviceRequests',
                              'CapAdd','GroupAdd','ExtraHosts','PortBindings','PidMode','UTSMode')))
    host.require(state['Status'] == phase and state['Running'] is False and state['Error'] == ''
                 and all(state[k] is False for k in ('Dead','OOMKilled','Restarting','Paused'))
                 and type(state['ExitCode']) is int and state['ExitCode'] == 0)


def exchange(root, config, config_sha, mode, deadline_ns, packet, docker=host.run_docker):
    if mode == 'collect':
        # The frozen collector has no engine calls or reconciliation/write path.
        return host.exchange(root, config, config_sha, 'collect', deadline_ns, packet, docker)
    host.require(mode == 'start' and config['image_id'] == IMAGE)
    host.fresh(deadline_ns)
    request_sha, release, timeout, binding = selected(packet, config)
    key = host.sha(canonical_json([binding['authority_generation'],binding['attempt_id']]))
    job, slot = root/('job-'+key), root/'slot'
    packet_sha = host.sha(packet)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        host.require(not slot.exists() and not job.exists()
                     and sum(p.name.startswith('job-') for p in root.iterdir()) < host.MAX_JOBS)
        host.fresh(deadline_ns)
        checked_image(docker(['image','inspect',IMAGE],b'',timeout=5,limit=128*1024))
        host.fresh(deadline_ns)
        job.mkdir(mode=0o700)
        host.directory_sync(root)
        host.retain(job/'claim.json',canonical_json({'packet_sha256':packet_sha,'config_sha256':config_sha,'binding':binding}))
        host.retain(slot,key.encode())
        name = 'onesesh-tiny-'+key
        created = docker(create_args(IMAGE,name,timeout),b'',timeout=10,limit=65)
        host.require(re.fullmatch(rb'[0-9a-f]{64}\n',created))
        cid = created[:-1].decode('ascii')
        host.retain(job/'cid',created)
        inspect = ['container','inspect',cid]
        checked_container(docker(inspect,b'',timeout=5,limit=128*1024),cid,name,timeout,'created')
        host.retain(job/'start-intent',canonical_json({'cid':cid,'deadline_ns':deadline_ns}))
        host.fresh(deadline_ns)
        output = docker(['start','--attach','--interactive',cid],packet,timeout=timeout+45,
                        limit=host.LIMIT,start_deadline=deadline_ns)
        host.result_matches(output,request_sha,release,binding)
        terminal = docker(inspect,b'',timeout=5,limit=128*1024)
        checked_container(terminal,cid,name,timeout,'exited')
        host.retain(job/'terminal-inspect.json',terminal)
        host.retain(job/'result.json',output)
        host.require(docker(['rm',cid],b'',timeout=10,limit=65) == created)
        host.retain(job/'complete.json',canonical_json({'packet_sha256':packet_sha,'config_sha256':config_sha,
                                                      'result_sha256':host.sha(output),'cid':cid}))
        slot.unlink()
        host.directory_sync(root)
        return output
    finally:
        os.close(fd)


def serve(conn):
    host.require(conn.family == socket.AF_UNIX and conn.getsockname() == SOCKET
                 and conn.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE) == socket.SOCK_STREAM)
    _, uid, _ = struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
    host.protected(CONFIG)
    config_bytes = host.read(CONFIG,4096)
    config = configuration(config_bytes)
    host.require(uid == config['peer_uid'])
    mode, digest, deadline, packet = host.receive(conn)
    host.require(digest == host.sha(config_bytes))
    host.protected(host.JOURNAL,service_directory=True)
    if mode == 'start':
        host.protected(host.DOCKER)
        host.require(host.sha(host.read(host.DOCKER,128*host.MIB)) == config['docker_client_sha256'])
        engine = Path(host.ENGINE).lstat()
        host.require(stat.S_ISSOCK(engine.st_mode) and engine.st_uid == 0 and not engine.st_mode & 0o002)
    result = exchange(host.JOURNAL,config,digest,mode,deadline,packet)
    conn.settimeout(30)
    conn.sendall(result)


def main():
    if sys.platform != 'linux' or sys.argv[1:]:
        return 2
    try:
        with socket.socket(fileno=os.dup(0)) as conn:
            serve(conn)
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,RecursionError,subprocess.SubprocessError):
        return 3
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
