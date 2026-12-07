# Private artifact custody

`lab-artifacts` stores exact bytes under lowercase SHA-256 names. It has no
database, scientific semantics, grants, dispatch authority, network access,
client-selected paths, public deletion API or historical-input discovery.
Artifact custody alone does not grant disclosure or activate a scientific result.

```rust,no_run
use lab_artifacts::ArtifactStore;
use std::path::Path;

let store = ArtifactStore::create(Path::new("/administrator/chosen/artifacts"))?;
let object = store.put(b"exact retained bytes")?;
let bytes = store.read(&object.sha256)?;
assert_eq!(bytes, b"exact retained bytes");
# Ok::<(), lab_artifacts::Error>(())
```

## API and bounds

- `ArtifactStore::create(&Path)` creates one missing directory with mode 0700,
  or validates an existing directory. Parent directories must already exist.
- `ArtifactStore::open(&Path)` opens only an existing directory. No repair.
- `put(&[u8]) -> Result<ArtifactRef>` limits inputs to 16 MiB, then returns
  `{ sha256: String, bytes: u64 }` only after publication and verification.
- `read(&str) -> Result<Vec<u8>>` accepts exactly 64 lowercase hex characters,
  checks the object and hashes its bounded bytes. It never creates or repairs.
- `root() -> &Path` is the administrator-selected location with the parent alias
  resolved at open. Actual operations use a retained directory descriptor.

Store handles are cloneable and share an immutable directory handle. Independent
opens and concurrent puts are safe: a destination is atomically created once;
losers verify the winner's hash, size and exact bytes. The crate has no directory
scan proportional to accumulated history.

## Publication and failures

Each put creates an exclusive temporary file in the retained directory, writes
all bytes, sets/verifies 0600 permissions, and syncs it. Linux `renameat2` with
`RENAME_NOREPLACE` or macOS `renameatx_np` with `RENAME_EXCL` publishes the complete
file without replacing an existing entry. The directory is then synced before
success. Unsupported filesystem behavior fails rather than falling back to a
replacing rename or a two-hardlink publication interval.

An existing digest is checked and synced rather than trusted. A duplicate put can
therefore reconcile a prior uncertain publication without overwriting its bytes.
Corrupt, partial, insecure or
hardlinked objects remain intact and are rejected. A directory sync failure after
publication returns `DurabilityUncertain`; an object may exist and must be
reconciled. A successful return never claims a database commit, grant or durable
delivery to an investigator.

Cleanup removes only the current call's unpublished temporary file. A crash may
leave `.pending-*` files. Reads never scan, adopt or clean them, and future puts
do not treat them as accepted objects. There is no automatic orphan recovery.

## Security and filesystem boundary

The deployment administrator selects the root; the service must not accept it
from investigator payloads. Parent aliases are canonicalized once. A symlink root
leaf is rejected. Every object is opened relative to the retained root descriptor
with no symlink following. Every read verifies a regular file, current effective
UID ownership, exact 0600 mode, one hard link, bounded size and matching hash. Root
ownership and exact 0700 mode are rechecked on every operation. Errors omit paths,
operating-system details and input content.

This assumes an exclusive trusted administrator and no malicious same-UID
process. POSIX mode checks do not qualify extra ACL grants, remote-filesystem
behavior, volume encryption or backup policy. Deployment must keep the root free
of additional ACL access and use a qualified local filesystem. An administrator
who can mutate files, ACLs, mounts or the process can defeat this boundary. The
held descriptor prevents pathname substitution from redirecting object operations;
if the root is renamed, it continues to address the original directory. The
displayed `root()` path is not an authority handle.

### Reopening a partitioned journal on a cloned disk

The trusted coordinator can open an existing artifact or archive store with
`open_enrolled_clone(path, expected_physical, historical)`. Before calling it,
the coordinator must authenticate the source cut, the destination volume and
root, journal continuity, and the exclusive writer. Both identities must refer
to the same preserved inode on different devices. The store checks the
destination against its held directory and verifies the existing journal using
the historical identity. It keeps the original quotas, charges and epoch hashes.
An absent or corrupt journal blocks publication, including ordinary `put`.

`root_identity()` returns the current physical directory. Use
`publication_root_identity()` for the identity recorded in the plan. Ordinary
`open` keeps its existing physical identity checks. External collectors need
their own qualified destination enrollment.

The Linux-only `real_separate_linux_mounts_keep_source_marker_and_quota` test
uses two empty private tmpfs roots at `/lab-src` and `/lab-dst` with matching
root inode numbers. Run the ignored test in a disposable container with no
network or Linux capabilities. It writes to both test filesystems.

Read purity means no explicit file/content/namespace mutation or recovery. The
filesystem may update ordinary access-time metadata while reading.

## Qualification

Tests cover exact binary retention, reopen, duplicate publication, corruption,
partial objects, stale temporary orphans, missing/invalid digests, root and object
permissions, parent aliases, leaf symlinks, hardlinks, fixed-handle behavior,
bounded reads, and concurrent publications through cloned/separate handles.
These local tests do not establish live cloud, backup/restore or daemon activation
acceptance. Integration and release qualification remain separate.
