//! Controller-observed Lightsail fencing of an inode-preserving replacement.
//! Only a root-installed observation can finish a live, locally issued challenge.
//! Rechecking retained wire records never creates a live capability.
use super::*;
use crate::{activation::FilePin, retired_source_checker::FileIdentity, root_observation};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

pub const INBOX: &str = "/run/1sesh-replacement-fence/observations";
const ISSUED: &str = "/run/1sesh-replacement-fence/issued";
use crate::replacement_fence_wire::{
    check_cloud, parsed, utc, Observation, MAX_AGE, MAX_OBSERVATION, MAX_WINDOW,
};
pub use crate::replacement_fence_wire::{verify_retained, Challenge, Verified, Window};
mod role;
pub use role::{RoleFenceBroker, RoleStartWitness};
const ACTIVATION_WINDOW: &str = "olmo-replacement-fence-window/1";
pub(super) const ROLE_WINDOW: &str = "olmo-replacement-role-window/1";

impl Window {
    fn check_scope(&self, store: &Store, command: &Envelope) -> Result<(), LabError> {
        self.validate()?;
        require(
            self.schema == ACTIVATION_WINDOW,
            "activation window required",
        )?;
        let scope = store
            .gpu_activation_gate
            .as_ref()
            .ok_or_else(|| storage("replacement GPU store required"))?;
        let tip = store.info()?;
        scope.check_next(command, &tip)?;
        require(
            matches!(
                command.command_type.as_str(),
                "authority.handoff_revoke" | "authority.handoff_activate"
            ) && scope.policy_document["activation_sha256"] == self.activation_sha256
                && scope.activation_document["retirement_receipt_sha256"]
                    == self.retirement_receipt_sha256
                && scope.handoff.snapshot_sha256.as_deref() == Some(&self.setup_snapshot_sha256)
                && self.generation == tip.generation,
            "unexpected action or CPU handoff for replacement fence",
        )?;
        let row = store
            .entity(&format!(
                "authority_activation:{}",
                scope.predecessor_activation_sha256
            ))?
            .ok_or_else(|| storage("original retirement fence unavailable"))?;
        require(
            row.data["fence"] == serde_json::to_value(&self.original_fence).map_err(storage)?
                && row.data["document"]["retirement_receipt_sha256"]
                    == self.retirement_receipt_sha256,
            "historical source fence differs",
        )?;
        self.check_physical(store)
    }
    pub(crate) fn check_physical(&self, store: &Store) -> Result<(), LabError> {
        let origin = store
            .gpu_fence_origin
            .as_ref()
            .ok_or_else(|| storage("physical replacement enrollment unavailable"))?;
        require(
            origin.machine_id == self.machine_id && origin.ebs_serial == self.ebs_serial,
            "replacement window targets another disk",
        )?;
        let mount = EnrolledMount::acquire(origin)?;
        let db = mount.check(&origin.database)?;
        require(
            db.is_file()
                && db.nlink() == 1
                && db.dev() == mount.device
                && db.ino() == origin.source_database.inode
                && db.uid() == origin.owner_uid
                && db.gid() == origin.owner_gid
                && db.mode() & 0o7777 == 0o600,
            "current replacement database custody differs",
        )?;
        root_observation::client_identity(origin.owner_uid, origin.owner_gid)?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(storage)?;
        require(
            boot.trim_end() == self.boot_id,
            "current replacement boot differs",
        )?;
        let mut elf = File::open("/proc/self/exe").map_err(storage)?;
        let meta = elf.metadata().map_err(storage)?;
        require(
            meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && meta.len() > 0
                && meta.len() <= 128 * 1024 * 1024,
            "current replacement executable custody differs",
        )?;
        let mut sha = Sha256::new();
        let count = std::io::copy(&mut elf, &mut sha).map_err(storage)?;
        require(
            count == meta.len() && format!("{:x}", sha.finalize()) == self.release_sha256,
            "current replacement executable differs",
        )?;
        Ok(())
    }
}

/// Single-use, in-process pending observation. A private archived JSON record
/// cannot be converted back into this handle or its monotonic deadline.
pub struct Pending {
    challenge: Challenge,
    window: Window,
    pin: FilePin,
    window_identity: FileIdentity,
    window_bytes: Vec<u8>,
    expires: Instant,
}

impl Pending {
    fn begin(
        store: &Store,
        command: &Envelope,
        pin: &FilePin,
        check: impl FnOnce(&Window) -> Result<(), LabError>,
    ) -> Result<Self, LabError> {
        Self::begin_for(store,command,pin,crate::replacement_fence_wire::Purpose::Olmo,check)
    }
    pub(crate) fn begin_for(store:&Store,command:&Envelope,pin:&FilePin,purpose:crate::replacement_fence_wire::Purpose,
        check:impl FnOnce(&Window)->Result<(),LabError>)->Result<Self,LabError>{
        let (raw, window_identity) = root_observation::protected_config(&pin.path, MAX_WINDOW)?;
        require(
            sagrada_lab::sha256(&raw) == pin.sha256,
            "root-managed replacement window digest differs",
        )?;
        let window: Window = parsed(&raw, MAX_WINDOW)?;
        check(&window)?;
        let now = utc()?;
        let until = window.valid_until_unix_seconds.min(
            now.checked_add(MAX_AGE)
                .ok_or_else(|| storage("invalid replacement clock"))?,
        );
        require(
            window.valid_from_unix_seconds <= now && now < until,
            "replacement operating window closed",
        )?;
        let start = Instant::now();
        let mut random = [0u8; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(storage)?;
        let challenge = Challenge {
            schema: purpose.challenge().into(),
            nonce: random.iter().map(|v| format!("{v:02x}")).collect(),
            action_sha256: request_hash(command)?,
            head: store.info()?.head,
            generation: window.generation.clone(),
            release_sha256: window.release_sha256.clone(),
            activation_sha256: window.activation_sha256.clone(),
            window_sha256: pin.sha256.clone(),
            boot_id: window.boot_id.clone(),
            issued_unix_seconds: now,
            expires_unix_seconds: until,
        };
        challenge.check_for(&window, &pin.sha256,purpose)?;
        Ok(Self {
            challenge,
            window,
            pin: pin.clone(),
            window_identity,
            window_bytes: raw,
            expires: start + Duration::from_secs(until - now),
        })
    }
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }
    pub fn still_current(&self, command: &Envelope) -> Result<(), LabError> {
        let now = utc()?;
        require(
            request_hash(command)? == self.challenge.action_sha256
                && command.expected_head.as_deref() == Some(&self.challenge.head)
                && self.challenge.issued_unix_seconds <= now
                && now < self.challenge.expires_unix_seconds
                && Instant::now() < self.expires,
            "replacement challenge has expired or belongs to another request",
        )
    }
    fn finish(
        &self,
        command: &Envelope,
        check: impl FnOnce(&Window) -> Result<(), LabError>,
    ) -> Result<Verified, LabError> {
        self.finish_for(command,crate::replacement_fence_wire::Purpose::Olmo,check)
    }
    pub(crate) fn finish_for(&self,command:&Envelope,purpose:crate::replacement_fence_wire::Purpose,
        check:impl FnOnce(&Window)->Result<(),LabError>)->Result<Verified,LabError>{
        self.still_current(command)?;
        check(&self.window)?;
        let (raw, identity) = root_observation::protected_config(&self.pin.path, MAX_WINDOW)?;
        require(
            identity == self.window_identity && raw == self.window_bytes,
            "replacement window changed during observation",
        )?;
        let p = Path::new(INBOX).join(format!("{}.json", self.challenge.nonce));
        let (response, _) =
            root_observation::protected_mailbox_file(&p, MAX_OBSERVATION, unsafe {
                libc::getegid()
            })?;
        let r: Observation = parsed(&response, MAX_OBSERVATION)?;
        self.challenge.check_for(&self.window,&self.pin.sha256,purpose)?;
        crate::replacement_fence_wire::check_cloud_for(&self.window,&self.challenge,&r,purpose)?;
        require(
            r.observed_unix_seconds <= utc()?,
            "replacement observation time lies in the future",
        )?;
        self.still_current(command)?;
        Ok(Verified {
            window: self.window_bytes.clone(),
            challenge: self.challenge.bytes()?,
            response,
            request: self.challenge.action_sha256.clone(),
            head: self.challenge.head.clone(),
            expires: self.expires,
            until: self.challenge.expires_unix_seconds,
            from: self.challenge.issued_unix_seconds,
        })
    }
}

/// One in-flight challenge per supervised owner. The durable issuance record
/// prevents a process restart from opening a second AWS observation for a
/// request in the same exclusive operating window.
pub struct Broker {
    pin: FilePin,
    pending: std::sync::Mutex<Option<Pending>>,
}
impl Broker {
    pub fn open(pin: FilePin) -> Result<Self, LabError> {
        Self::open_for(pin, ACTIVATION_WINDOW)
    }
    fn open_for(pin: FilePin, scheme: &str) -> Result<Self, LabError> {
        let (raw, _) = root_observation::protected_config(&pin.path, MAX_WINDOW)?;
        require(
            sagrada_lab::sha256(&raw) == pin.sha256,
            "replacement window digest differs",
        )?;
        let window = parsed::<Window>(&raw, MAX_WINDOW)?;
        window.validate()?;
        require(
            window.schema == scheme,
            "different replacement fence purpose",
        )?;
        Ok(Self {
            pin,
            pending: std::sync::Mutex::new(None),
        })
    }
    pub fn request(&self, s: &Store, c: &Envelope) -> Result<Value, LabError> {
        let gate = s
            .gpu_activation_gate
            .as_ref()
            .ok_or_else(|| storage("GPU replacement Store required"))?;
        gate.validate_command(c)?;
        require(
            matches!(
                c.command_type.as_str(),
                "authority.handoff_revoke" | "authority.handoff_activate"
            ),
            "no replacement observation for this command",
        )?;
        let action = request_hash(c)?;
        if let Some(r) = s.receipt(&c.command_id)? {
            require(
                r.request_hash == action,
                "command identity already belongs to another request",
            )?;
            return serde_json::to_value(r).map_err(storage);
        }
        gate.check_next(c, &s.info()?)?;
        self.issue(s, c, |window| window.check_scope(s, c))
    }
    fn issue(
        &self,
        s: &Store,
        c: &Envelope,
        check: impl FnOnce(&Window) -> Result<(), LabError>,
    ) -> Result<Value, LabError> {
        let mut slot = self
            .pending
            .lock()
            .map_err(|_| storage("replacement observation owner unavailable"))?;
        if let Some(p) = slot.as_ref() {
            p.still_current(c)?;
            check(&p.window)?;
            return serde_json::to_value(p.challenge()).map_err(storage);
        }
        let p = Pending::begin(s, c, &self.pin, check)?;
        persist_challenge(p.challenge())?;
        let output = serde_json::to_value(p.challenge()).map_err(storage)?;
        *slot = Some(p);
        Ok(output)
    }
    pub fn take(&self, s: &Store, c: &Envelope) -> Result<Verified, LabError> {
        self.finish(c, |window| window.check_scope(s, c))
    }
    fn finish(
        &self,
        c: &Envelope,
        check: impl FnOnce(&Window) -> Result<(), LabError>,
    ) -> Result<Verified, LabError> {
        let mut slot = self
            .pending
            .lock()
            .map_err(|_| storage("replacement observation owner unavailable"))?;
        let p = slot.as_ref().ok_or_else(|| {
            storage("source observation is absent or interrupted; reconcile its issuance")
        })?;
        let proof = p.finish(c, check)?;
        *slot = None;
        Ok(proof)
    }
}

pub(crate) fn persist_challenge(c: &Challenge) -> Result<(), LabError> {
    persist_challenge_at(c, Path::new(ISSUED))
}
fn persist_challenge_at(c: &Challenge, root: &Path) -> Result<(), LabError> {
    for dir in root.ancestors().skip(1) {
        let m = fs::symlink_metadata(dir).map_err(storage)?;
        require(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "replacement issuance parent custody differs",
        )?;
    }
    let m = fs::symlink_metadata(root).map_err(storage)?;
    require(
        m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.gid() == unsafe { libc::getegid() }
            && m.mode() & 0o7777 == 0o700,
        "private replacement issuance directory required",
    )?;
    let name = format!("{}-{}.json", c.window_sha256, c.action_sha256);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(name))
        .map_err(|_| {
            storage("challenge already issued or unavailable; reconcile the retained request")
        })?;
    f.write_all(&c.bytes()?)
        .and_then(|_| f.sync_all())
        .map_err(storage)?;
    File::open(root)
        .and_then(|dir| dir.sync_all())
        .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    #[ignore = "Linux root with a dedicated private /fence-fixtures tmpfs"]
    fn gpu_activation_issued_challenge_survives_process_loss_and_mailbox_requires_private_custody()
    {
        let generated: Value =
            serde_json::from_slice(include_bytes!("cloud_fence_generated.json")).unwrap();
        let c: Challenge = serde_json::from_value(generated["challenge"].clone()).unwrap();
        let private = tempfile::tempdir_in("/fence-fixtures").unwrap();
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
        persist_challenge_at(&c, private.path()).unwrap();
        let saved = private
            .path()
            .join(format!("{}-{}.json", c.window_sha256, c.action_sha256));
        assert_eq!(fs::read(&saved).unwrap(), c.bytes().unwrap());
        let mut another = c.clone();
        another.nonce = "e".repeat(64);
        assert!(persist_challenge_at(&another, private.path()).is_err());
        assert_eq!(fs::read(&saved).unwrap(), c.bytes().unwrap());

        let body = crate::replacement_fence_wire::wire(&generated["observation"]).unwrap();
        let msg = private.path().join("controller-observation.json");
        fs::write(&msg, &body).unwrap();
        fs::set_permissions(&msg, fs::Permissions::from_mode(0o440)).unwrap();
        let gid = unsafe { libc::getegid() };
        assert_eq!(
            root_observation::protected_mailbox_file(&msg, MAX_OBSERVATION, gid)
                .unwrap()
                .0,
            body
        );
        assert!(root_observation::protected_mailbox_file(&msg, MAX_OBSERVATION, gid + 1).is_err());
        fs::set_permissions(&msg, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(root_observation::protected_mailbox_file(&msg, MAX_OBSERVATION, gid).is_err());
        fs::set_permissions(&msg, fs::Permissions::from_mode(0o440)).unwrap();
        fs::hard_link(&msg, private.path().join("other-name")).unwrap();
        assert!(root_observation::protected_mailbox_file(&msg, MAX_OBSERVATION, gid).is_err());
    }
}
