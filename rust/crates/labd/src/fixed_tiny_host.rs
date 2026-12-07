//! Fixed local Tiny supervisor transport. A failed exchange can have consumed its
//! start. No failure path reconnects, repeats a request, or infers cancellation.

use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Endpoint {
    Original,
    Mixed,
    Policy,
}

impl Endpoint {
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::Original => "/run/onesesh-tiny-host-v1.sock",
            Self::Mixed => "/run/onesesh-tiny-host-v2.sock",
            Self::Policy => "/run/onesesh-tiny-host-policy-v1.sock",
        }
    }
}

// Original entry retained for V1 callers and its independent qualification tool.
pub(super) fn exchange(
    supervisor_sha256: &str,
    packet: &[u8],
    start_deadline: Option<Instant>,
    timeout_seconds: u64,
) -> Result<Vec<u8>, String> {
    exchange_at(
        Endpoint::Original,
        supervisor_sha256,
        packet,
        start_deadline,
        timeout_seconds,
    )
}

pub(super) fn exchange_at(
    endpoint: Endpoint,
    supervisor_sha256: &str,
    packet: &[u8],
    start_deadline: Option<Instant>,
    timeout_seconds: u64,
) -> Result<Vec<u8>, String> {
    exchange_at_guarded(endpoint, supervisor_sha256, packet, start_deadline, timeout_seconds, None)
}

pub(super) fn exchange_at_guarded(
    endpoint: Endpoint, supervisor_sha256: &str, packet: &[u8],
    start_deadline: Option<Instant>, timeout_seconds: u64,
    guard: Option<&lab_store::existing_host::ResourceSendGuard>,
) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        lab_core::validate_digest(supervisor_sha256).map_err(|_| "invalid supervisor digest")?;
        if packet.is_empty() || packet.len() > io::LIMIT {
            return Err("invalid supervisor packet length".into());
        }
        let (send_end, end) = io::windows(Instant::now(), start_deadline, timeout_seconds)?;
        io::remaining(send_end)?;
        let socket = linux::connect_verified(endpoint)?;
        // Socket connection and packet preparation may have consumed validity.
        // Collection does not carry new-start custody or require a start window.
        if start_deadline.is_some() {
            if let Some(guard) = guard { guard.check_current().map_err(|e|e.to_string())?; }
        }
        io::remaining(send_end)?;
        let deadline_ns = match start_deadline {
            Some(_) => linux::wire_deadline(send_end)?,
            None => 0,
        };
        let head = io::header(supervisor_sha256, deadline_ns);
        io::transfer(socket, head.as_bytes(), packet, send_end, end)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            endpoint,
            supervisor_sha256,
            packet,
            start_deadline,
            timeout_seconds,
            guard,
        );
        Err("fixed Tiny supervisor requires Linux peer credentials".into())
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
mod io {
    use std::io::{ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    pub(super) const LIMIT: usize = 24 * 1024 * 1024;

    pub(super) fn windows(
        now: Instant,
        start: Option<Instant>,
        timeout_seconds: u64,
    ) -> Result<(Instant, Instant), String> {
        if !(1..=3600).contains(&timeout_seconds) {
            return Err("invalid Tiny instrument timeout".into());
        }
        let receive_window = now + Duration::from_secs(30);
        match start {
            None => Ok((receive_window, receive_window)),
            Some(permit) if permit > now => Ok((
                permit.min(receive_window),
                now + Duration::from_secs(timeout_seconds + 120),
            )),
            Some(_) => Err("supervisor start permit expired".into()),
        }
    }

    pub(super) fn header(sha: &str, deadline_ns: u64) -> String {
        let operation = if deadline_ns == 0 { "collect" } else { "start" };
        format!("1sesh-tiny-host-v1 {operation} {sha} {deadline_ns}\n")
    }

    pub(super) fn remaining(end: Instant) -> Result<Duration, String> {
        end.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "supervisor deadline expired".into())
    }

    fn wait(stream: &UnixStream, events: libc::c_short, end: Instant) -> Result<(), String> {
        let mut fd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        };
        loop {
            let millis = remaining(end)?.as_nanos().div_ceil(1_000_000);
            let timeout = millis.min(i32::MAX as u128) as libc::c_int;
            // SAFETY: one valid pollfd; the borrowed stream owns its descriptor.
            let result = unsafe { libc::poll(&mut fd, 1, timeout) };
            remaining(end)?;
            if result > 0 && fd.revents & libc::POLLNVAL == 0 {
                // HUP/ERR must also be read; there can still be data before EOF.
                return Ok(());
            }
            if result < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err("supervisor socket unavailable".into());
        }
    }

    pub(super) fn transfer(
        mut stream: UnixStream,
        head: &[u8],
        packet: &[u8],
        send_end: Instant,
        end: Instant,
    ) -> Result<Vec<u8>, String> {
        // Nonblocking syscalls + a single absolute deadline prevent a trickling
        // peer from renewing the timeout on each fragment.
        stream
            .set_nonblocking(true)
            .map_err(|_| "supervisor socket flags")?;
        for mut part in [head, packet] {
            while !part.is_empty() {
                remaining(send_end)?;
                match stream.write(part) {
                    Ok(0) => return Err("incomplete supervisor request".into()),
                    Ok(n) => part = &part[n..],
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        wait(&stream, libc::POLLOUT, send_end)?
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return Err("supervisor request write failed".into()),
                }
            }
        }
        remaining(send_end)?;
        stream
            .shutdown(Shutdown::Write)
            .map_err(|_| "supervisor write EOF failed")?;
        let mut response = Vec::new();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            remaining(end)?;
            let available = buffer.len().min(LIMIT - response.len() + 1);
            match stream.read(&mut buffer[..available]) {
                Ok(0) => {
                    remaining(end)?;
                    return if response.is_empty() {
                        Err("empty supervisor response".into())
                    } else {
                        Ok(response)
                    };
                }
                Ok(n) if n <= LIMIT - response.len() => response.extend_from_slice(&buffer[..n]),
                Ok(_) => return Err("supervisor response exceeds bound".into()),
                Err(e) if e.kind() == ErrorKind::WouldBlock => wait(&stream, libc::POLLIN, end)?,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err("supervisor response read failed".into()),
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::io::remaining;
    use std::fs::{self, Metadata};
    use std::mem::{offset_of, size_of_val};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    pub(super) fn wire_deadline(end: Instant) -> Result<u64, String> {
        let mut stamp = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Sample the kernel clock *before* measuring remaining Instant lifetime.
        // Scheduling delay between the two samples can only shorten permission.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) } != 0
            || stamp.tv_sec < 0
            || !(0..1_000_000_000).contains(&stamp.tv_nsec)
        {
            return Err("supervisor monotonic clock unavailable".into());
        }
        let ns = stamp.tv_sec as u128 * 1_000_000_000
            + stamp.tv_nsec as u128
            + remaining(end)?.as_nanos();
        if ns == 0 || ns > i64::MAX as u128 {
            return Err("supervisor monotonic deadline out of range".into());
        }
        Ok(ns as u64)
    }

    fn socket_metadata(endpoint: super::Endpoint) -> Result<Metadata, String> {
        for path in ["/", "/run"] {
            let entry =
                fs::symlink_metadata(path).map_err(|_| "supervisor socket parent unavailable")?;
            if !entry.is_dir() || entry.uid() != 0 || entry.mode() & 0o022 != 0 {
                return Err("unprotected supervisor socket parent".into());
            }
        }
        let entry =
            fs::symlink_metadata(endpoint.path()).map_err(|_| "supervisor socket unavailable")?;
        // Deployment grants write access only to the daemon's primary group.
        let mode = entry.mode() & 0o7777;
        if !entry.file_type().is_socket()
            || entry.uid() != 0
            || entry.nlink() != 1
            || !(mode == 0o600 || (mode == 0o660 && entry.gid() == unsafe { libc::getegid() }))
        {
            return Err("unprotected supervisor socket".into());
        }
        Ok(entry)
    }

    pub(super) fn connect_verified(endpoint: super::Endpoint) -> Result<UnixStream, String> {
        let original = socket_metadata(endpoint)?;
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err("supervisor socket creation failed".into());
        }
        // SAFETY: the socket call just returned a unique owned descriptor.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (dst, src) in addr.sun_path.iter_mut().zip(endpoint.path().bytes()) {
            *dst = src as libc::c_char;
        }
        let len = (offset_of!(libc::sockaddr_un, sun_path) + endpoint.path().len() + 1)
            as libc::socklen_t;
        // Linux pathname SOCK_STREAM connects synchronously when it can queue;
        // a full backlog (EAGAIN) or any other non-success is refused once.
        if unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_un).cast(), len) } != 0 {
            return Err("supervisor socket connection failed".into());
        }
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut size = size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0
            || size as usize != size_of_val(&cred)
            || cred.uid != 0
            || cred.pid <= 0
        {
            return Err("supervisor peer is not the root listener".into());
        }
        let current = socket_metadata(endpoint)?;
        if (current.dev(), current.ino(), current.gid(), current.mode())
            != (
                original.dev(),
                original.ino(),
                original.gid(),
                original.mode(),
            )
        {
            return Err("supervisor socket changed during connect".into());
        }
        Ok(stream)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::io::{header, transfer, LIMIT};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn protocol_windows_do_not_extend_authority_or_training_collection() {
        use super::io::windows;
        let now = Instant::now();
        let after = |s| now + Duration::from_secs(s);
        assert_eq!(
            windows(now, Some(after(600)), 3600).unwrap(),
            (after(30), after(3720))
        );
        assert_eq!(
            windows(now, Some(after(2)), 1).unwrap(),
            (after(2), after(121))
        );
        assert_eq!(windows(now, None, 3600).unwrap(), (after(30), after(30)));
        assert!(windows(now, Some(now), 1).is_err());
        assert!(windows(now, None, 0).is_err());
        assert!(windows(now, None, 3601).is_err());
    }

    #[test]
    fn exact_start_and_collect_wire_with_write_eof_and_fragmented_response() {
        let sha = "a".repeat(64);
        for (ns, op) in [(0, "collect"), (4123, "start")] {
            let expected = format!("1sesh-tiny-host-v1 {op} {sha} {ns}\n").into_bytes();
            let packet = b"{\"fixture\":1}\n";
            let (client, mut server) = UnixStream::pair().unwrap();
            let worker = thread::spawn(move || {
                let mut body = Vec::new();
                server.read_to_end(&mut body).unwrap();
                assert_eq!(body, [expected.as_slice(), packet].concat());
                server.write_all(b"first").unwrap();
                server.write_all(b"second\n").unwrap();
            });
            let end = Instant::now() + Duration::from_secs(3);
            assert_eq!(
                transfer(client, header(&sha, ns).as_bytes(), packet, end, end).unwrap(),
                b"firstsecond\n"
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn no_send_after_expiry_and_no_success_on_empty_eof() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let now = Instant::now();
        assert!(transfer(client, b"header", b"payload", now, now).is_err());
        let mut bytes = Vec::new();
        server.read_to_end(&mut bytes).unwrap();
        assert!(bytes.is_empty());

        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || server.read_to_end(&mut Vec::new()).unwrap());
        let end = Instant::now() + Duration::from_secs(3);
        assert!(transfer(client, b"h", b"p", end, end).is_err());
        assert_eq!(peer.join().unwrap(), 2);
    }

    #[test]
    fn stalled_writer_and_missing_response_eof_are_bounded() {
        let (client, _unread_peer) = UnixStream::pair().unwrap();
        let data = vec![0; LIMIT];
        let end = Instant::now() + Duration::from_millis(100);
        assert!(transfer(client, b"h", &data, end, end).is_err());
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"partial").unwrap();
        let end = Instant::now() + Duration::from_millis(100);
        assert!(transfer(client, b"h", b"p", end, end).is_err());
    }

    #[test]
    fn full_response_bound_is_inclusive_and_one_more_byte_refuses() {
        for n in [LIMIT, LIMIT + 1] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let peer = thread::spawn(move || {
                server.read_to_end(&mut Vec::new()).unwrap();
                server.write_all(&vec![0; n]).unwrap();
            });
            let end = Instant::now() + Duration::from_secs(10);
            let result = transfer(client, b"h", b"p", end, end);
            if n == LIMIT {
                assert_eq!(result.unwrap().len(), LIMIT);
            } else {
                assert!(result.is_err());
            }
            peer.join().unwrap();
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn refuses_off_linux() {
        for endpoint in [super::Endpoint::Original, super::Endpoint::Mixed] {
            assert!(super::exchange_at(endpoint, &"a".repeat(64), b"packet", None, 1).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn expired_or_invalid_requests_refuse_before_connect() {
        let sha = "a".repeat(64);
        for args in [
            (&sha[..], &b""[..], None, 1),
            ("bad", &b"p"[..], None, 1),
            (&sha, &b"p"[..], None, 0),
            (&sha, &b"p"[..], Some(Instant::now()), 1),
        ] {
            for endpoint in [super::Endpoint::Original, super::Endpoint::Mixed] {
                assert!(super::exchange_at(endpoint, args.0, args.1, args.2, args.3).is_err());
            }
        }
        assert!(super::linux::wire_deadline(Instant::now()).is_err());
    }
}
