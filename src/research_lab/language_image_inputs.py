"""Prepare a bounded offline language image context, never build or dispatch.

Caller supplies independently authenticated wheel/source/base identities. Outputs
are private, exclusive and contain no checkout, credentials or model assets.
"""
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import zipfile
from .contracts import canonical_json, digest, require, require_digest
from .remote_completion_client import _open_workspace

WHEEL = 'unified_research_lab-0.1.0a1-py3-none-any.whl'
DIST = 'unified_research_lab-0.1.0a1.dist-info/'


def inventory(wheel, *, expected_wheel_sha256, source_release, expected_source_sha256, base):
    require_digest(expected_wheel_sha256); require_digest(expected_source_sha256)
    require(type(wheel) is bytes and 0 < len(wheel) <= 32*1024**2
            and hashlib.sha256(wheel).hexdigest() == expected_wheel_sha256, 'Pinned bounded wheel required')
    require(type(source_release) is dict and set(source_release)=={'schema','sources'}
            and source_release['schema']=='language-publication-source-release/1'
            and digest(source_release)==expected_source_sha256, 'Pinned package source release required')
    require(type(base) is str and re.fullmatch(r'[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}',base),
            'Immutable dependency image reference required')
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        rows=archive.infolist(); names=[r.filename for r in rows]
        require(0 < len(rows) <= 2056 and len(names)==len(set(names)), 'Bounded unique wheel members required')
        require(sum(r.file_size for r in rows)<=32*1024**2, 'Expanded wheel bound')
        sources={}
        allowed_metadata={DIST+n for n in ('METADATA','WHEEL','RECORD','top_level.txt','entry_points.txt')}
        for row in rows:
            name=row.filename
            require(not row.is_dir() and not stat.S_ISLNK(row.external_attr>>16)
                    and row.file_size <= 2*1024**2, 'Ordinary bounded wheel members required')
            if name.startswith('research_lab/') and name.endswith('.py'):
                relative=name[len('research_lab/'):]
                require(re.fullmatch(r'[A-Za-z0-9_/]+\.py',relative) is not None,
                        'Normalized package Python path required')
                sources[relative]=hashlib.sha256(archive.read(row)).hexdigest()
            else:
                require(name in allowed_metadata, 'Unexpected wheel member refused')
        require(sources==source_release['sources'] and
                {'language_write.py','language_read.py','language_publish.py'} <= set(sources),
                'Wheel must contain exact complete source release and fixed commands')
        require({DIST+'METADATA',DIST+'WHEEL',DIST+'RECORD'} <= set(names), 'Wheel metadata required')
    dockerfile=f'''FROM --platform=linux/amd64 {base}
USER 0:0
RUN --network=none groupadd --gid 10001 lab && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent lab
RUN --network=none --mount=type=bind,target=/inputs,readonly /opt/venv/bin/python -m pip --isolated install --force-reinstall --no-index --no-deps --no-cache-dir --no-compile --require-hashes --only-binary=:all: --find-links=/inputs -r /inputs/requirements.lock && /opt/venv/bin/python -m pip check && /opt/venv/bin/python -I -B -c "import json; from research_lab.language_publication_release import installed_release; assert installed_release() == json.load(open('/inputs/SOURCE_RELEASE.json'))"
ENV USER=lab TORCHINDUCTOR_CACHE_DIR=/tmp/torchinductor-lab
LABEL research-lab.profile="language-runtime-v1" research-lab.gpu-qualified="false"
USER 10001:10001
CMD ["/opt/venv/bin/python", "-I", "-B", "-c", "import research_lab.language_write, research_lab.language_read, research_lab.language_publish; print('installed')"]
'''.encode()
    blobs={WHEEL:wheel,'Dockerfile':dockerfile,
           'requirements.lock':f'unified-research-lab==0.1.0a1 --hash=sha256:{expected_wheel_sha256}\n'.encode(),
           'SOURCE_RELEASE.json':canonical_json(source_release),
           '.dockerignore':b'*\n!Dockerfile\n!requirements.lock\n!'+WHEEL.encode()+b'\n!SOURCE_RELEASE.json\n'}
    manifest=dict(schema='language-image-inputs/1',base=base,source_release_sha256=expected_source_sha256,
        files={name:dict(sha256=hashlib.sha256(raw).hexdigest(),size_bytes=len(raw)) for name,raw in sorted(blobs.items())},
        image_built=False,provider_qualified=False,gpu_qualified=False)
    return manifest,blobs


def prepare(destination, *, expected_manifest_sha256, **inputs):
    require_digest(expected_manifest_sha256)
    manifest,blobs=inventory(**inputs)
    require(digest(manifest)==expected_manifest_sha256,'Reviewed context identity differs')
    path=Path(destination)
    require(path.is_absolute() and '..' not in path.parts and path.name not in ('','.','..'),
            'Named absolute destination required')
    parent=_open_workspace(path.parent)
    try:
        os.mkdir(path.name,0o700,dir_fd=parent)  # no replacement or cleanup on failure
        root=os.open(path.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        try:
            for name,raw in [*sorted(blobs.items()),('CONTEXT.json',canonical_json(manifest))]:
                fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=root)
                with os.fdopen(fd,'wb') as stream:
                    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.fsync(root)
        finally: os.close(root)
        os.fsync(parent)
    finally: os.close(parent)
    return manifest
