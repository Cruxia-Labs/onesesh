//! Shared bounded Unix observation transport. It acquires no authority.
//! The caller supplies its own closed schema, freshness and provenance checks.
#![cfg(target_os = "linux")]
use lab_core::LabError;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use crate::retired_source_checker::FileIdentity;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;

pub(crate) fn client_identity(client_uid: u32, client_gid: u32) -> Result<(), LabError> {
    require(
        unsafe { libc::getuid() } == client_uid
            && unsafe { libc::geteuid() } == client_uid
            && unsafe { libc::getgid() } == client_gid
            && unsafe { libc::getegid() } == client_gid,
        "checker client process identity differs",
    )
}
fn chain(path: &Path) -> Result<(), LabError> {
    require(path.is_absolute(), "checker path must be absolute")?;
    let mut part = PathBuf::from("/");
    for component in path.components().skip(1) {
        let std::path::Component::Normal(name) = component else {
            return Err(invalid("checker path is not normalized"));
        };
        part.push(name);
        let m = fs::symlink_metadata(&part).map_err(|_| unavailable())?;
        require(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "checker ancestor is not root-protected",
        )?;
    }
    Ok(())
}
pub(crate) fn protected_config(path: &Path, config_limit: usize) -> Result<(Vec<u8>, FileIdentity), LabError> {
    protected_file(path, config_limit, None)
}
pub(crate) fn protected_mailbox_file(path: &Path, limit: usize, reader_gid: u32) -> Result<(Vec<u8>, FileIdentity), LabError> {
    protected_file(path, limit, Some(reader_gid))
}
fn protected_file(path: &Path, config_limit: usize, reader_gid: Option<u32>) -> Result<(Vec<u8>, FileIdentity), LabError> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("checker config parent missing"))?;
    chain(parent)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| unavailable())?;
    let before = f.metadata().map_err(|_| unavailable())?;
    require(
        before.is_file()
            && before.uid() == 0
            && reader_gid.is_none_or(|gid| before.gid() == gid && before.mode() & 0o7777 == 0o440)
            && before.nlink() == 1
            && before.mode() & 0o222 == 0
            && before.mode() & 0o7000 == 0
            && before.len() > 0
            && before.len() <= config_limit as u64,
        "checker client config must be immutable root-owned regular file",
    )?;
    let mut bytes = Vec::new();
    f.by_ref()
        .take(config_limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    let after = f.metadata().map_err(|_| unavailable())?;
    let named = fs::symlink_metadata(path).map_err(|_| unavailable())?;
    require(
        bytes.len() as u64 == before.len()
            && stamp(&before) == stamp(&after)
            && stamp(&named) == stamp(&after),
        "checker client config changed while read",
    )?;
    chain(parent)?;
    Ok((
        bytes,
        FileIdentity {
            device: after.dev(),
            inode: after.ino(),
        },
    ))
}
fn stamp(m: &fs::Metadata) -> (u64, u64, u64, u32, u32, u32, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.nlink(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
pub(crate) fn socket_identity(socket_path: &Path, socket: &FileIdentity, directory: &FileIdentity, client_gid: u32) -> Result<(), LabError> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| invalid("checker socket parent missing"))?;
    chain(parent)?;
    let p = fs::symlink_metadata(parent).map_err(|_| unavailable())?;
    let s = fs::symlink_metadata(socket_path).map_err(|_| unavailable())?;
    require(
        p.dev() == directory.device
            && p.ino() == directory.inode
            && p.mode() & 0o7777 == 0o710
            && p.uid() == 0
            && p.gid() == client_gid
            && s.file_type().is_socket()
            && s.dev() == socket.device
            && s.ino() == socket.inode
            && s.uid() == 0
            && s.gid() == client_gid
            && s.mode() & 0o7777 == 0o660
            && s.nlink() == 1,
        "checker protected socket identity differs",
    )
}
pub(crate) fn monotonic_ns() -> Result<u64, LabError> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    require(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0
            && ts.tv_sec >= 0
            && (0..1_000_000_000).contains(&ts.tv_nsec),
        "checker monotonic clock unavailable",
    )?;
    (ts.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(ts.tv_nsec as u64))
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or_else(|| invalid("checker clock exceeds profile"))
}
pub(crate) fn nonce() -> Result<String, LabError> {
    let mut bytes = [0u8; 32];
    let n =
        unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) };
    require(n == 32, "fresh checker nonce unavailable")?;
    Ok(bytes.iter().map(|v| format!("{v:02x}")).collect())
}
pub(crate) fn remaining(deadline: Instant) -> Result<Duration, LabError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(unavailable)
}
fn poll(fd: i32, event: i16, deadline: Instant) -> Result<(), LabError> {
    loop {
        let duration = remaining(deadline)?;
        let millis = duration.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
        let mut p = libc::pollfd {
            fd,
            events: event,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut p, 1, millis) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        require(
            n > 0 && p.revents & libc::POLLNVAL == 0,
            "checker socket deadline or descriptor failure",
        )?;
        remaining(deadline)?;
        return Ok(());
    }
}
pub(crate) fn connect(path: &Path, deadline: Instant) -> Result<UnixStream, LabError> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    require(
        !bytes.contains(&0) && bytes.len() < address.sun_path.len(),
        "checker socket path exceeds Unix bound",
    )?;
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (out, b) in address.sun_path.iter_mut().zip(bytes) {
        *out = *b as libc::c_char;
    }
    remaining(deadline)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    require(fd >= 0, "checker socket unavailable")?;
    // Own the descriptor immediately, including every error path.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let result = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        require(
            error.raw_os_error() == Some(libc::EINPROGRESS),
            "checker connection refused or busy",
        )?;
        poll(fd, libc::POLLOUT, deadline)?;
        let mut error: i32 = 0;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        require(
            unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut i32).cast(),
                    &mut length,
                )
            } == 0
                && error == 0,
            "checker connection failed",
        )?;
    }
    remaining(deadline)?;
    Ok(stream)
}
pub(crate) fn root_peer(stream: &UnixStream) -> Result<(i32, u32, u32), LabError> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    require(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut length,
            )
        } == 0
            && length as usize == std::mem::size_of::<libc::ucred>()
            && peer.pid > 0
            && peer.uid == 0
            && peer.gid == 0,
        "checker server peer is not root",
    )?;
    Ok((peer.pid, peer.uid, peer.gid))
}
fn send(stream: &UnixStream, bytes: &[u8], deadline: Instant) -> Result<(), LabError> {
    let mut offset = 0;
    while offset < bytes.len() {
        remaining(deadline)?;
        let n = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes[offset..].as_ptr().cast(),
                bytes.len() - offset,
                libc::MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            offset += n as usize;
            continue;
        }
        let error = io::Error::last_os_error();
        if n < 0 && error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n < 0 && error.kind() == io::ErrorKind::WouldBlock {
            poll(stream.as_raw_fd(), libc::POLLOUT, deadline)?;
            continue;
        }
        return Err(unavailable());
    }
    Ok(())
}
fn read(stream: &UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<usize, LabError> {
    loop {
        remaining(deadline)?;
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                0,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            poll(stream.as_raw_fd(), libc::POLLIN, deadline)?;
            continue;
        }
        return Err(unavailable());
    }
}
fn exact(stream: &UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<(), LabError> {
    let mut offset = 0;
    while offset < bytes.len() {
        let n = read(stream, &mut bytes[offset..], deadline)?;
        require(n > 0, "checker reply ended early")?;
        offset += n;
    }
    Ok(())
}
pub(crate) fn exchange(
    stream: &UnixStream,
    raw: &[u8],
    deadline: Instant,
    request_limit: usize,
    response_limit: usize,
) -> Result<Vec<u8>, LabError> {
    require(
        !raw.is_empty() && raw.len() <= request_limit,
        "checker request frame exceeds bound",
    )?;
    send(stream, &(raw.len() as u32).to_be_bytes(), deadline)?;
    send(stream, raw, deadline)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| unavailable())?;
    let mut prefix = [0u8; 4];
    exact(stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    require(
        length > 0 && length <= response_limit,
        "checker response frame exceeds bound",
    )?;
    let mut body = vec![0u8; length];
    exact(stream, &mut body, deadline)?;
    let mut extra = [0u8; 1];
    require(
        read(stream, &mut extra, deadline)? == 0,
        "checker response has trailing bytes",
    )?;
    Ok(body)
}
fn invalid(message: &str) -> LabError { LabError::Invalid(message.into()) }
fn require(value: bool, message: &str) -> Result<(), LabError> {
    if value { Ok(()) } else { Err(invalid(message)) }
}
fn unavailable() -> LabError {
    LabError::Conflict("root observation unavailable".into())
}
