// SPDX-License-Identifier: Apache-2.0
//! Native explicit proxy composition and fail-closed kernel peer attribution.

use openshell_isolation_interface::contract::{
    BackendError, BinaryIdentity, ExecutableIdentity, ResolveError,
};
use openshell_supervisor::backend_setup::{
    BackendServices, BackendSetup, BuiltBackend, LaunchIdentity, PreparedBackend,
    RegisteredBackendSetup,
};
use openshell_supervisor_network::run::{ProxyListenerConfig, ProxyPeerIdentityResolver};
use sha2::{Digest as _, Sha256};
use std::os::{
    fd::FromRawFd as _,
    unix::fs::{MetadataExt as _, OpenOptionsExt as _},
};
use std::{
    fs::OpenOptions,
    io::Read as _,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::Arc,
};

#[repr(C)]
#[derive(PartialEq, Eq)]
struct Owner {
    pid: i32,
    fd: i32,
    birth_sec: u64,
    birth_usec: u64,
    socket_id: u64,
    path: [u8; 4096],
}
unsafe extern "C" {
    fn native_tcp_listener(fd: i32) -> i32;
    fn native_socket_owner(uid: u32, local: u16, remote: u16, mode: i32, out: *mut Owner) -> i32;
    fn native_process_owner(pid: i32, uid: u32, out: *mut Owner, parent: *mut i32) -> i32;
}

fn owner(uid: u32, local: u16, remote: u16, listener: bool) -> Result<Owner, ResolveError> {
    let mut value = std::mem::MaybeUninit::<Owner>::zeroed();
    // SAFETY: C writes only this fully sized public record. Read it only on success.
    let result =
        unsafe { native_socket_owner(uid, local, remote, i32::from(listener), value.as_mut_ptr()) };
    if result != 0 {
        return Err(ResolveError::Failed(format!(
            "native socket owner is absent, ambiguous or unavailable ({result})"
        )));
    }
    // SAFETY: a successful scan initializes the complete zero-initialized record.
    Ok(unsafe { value.assume_init() })
}

/// Pin only immutable root-owned executables. A mutable executable still has a
/// kernel pathname, but no authorization-capable content digest is invented.
fn executable(value: &Owner) -> Result<ExecutableIdentity, ResolveError> {
    let end = value
        .path
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| ResolveError::Failed("unterminated executable path".into()))?;
    let path = PathBuf::from(
        std::str::from_utf8(&value.path[..end])
            .map_err(|_| ResolveError::Failed("non-UTF8 executable path".into()))?,
    );
    if !path.is_absolute() {
        return Err(ResolveError::Failed("relative executable path".into()));
    }
    let digest = (|| -> std::io::Result<_> {
        let canonical = std::fs::canonicalize(&path)?;
        for ancestor in canonical.ancestors() {
            let m = std::fs::symlink_metadata(ancestor)?;
            if m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Ok(None);
            }
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(canonical)?;
        let before = file.metadata()?;
        if !before.is_file() || before.len() > 256 * 1024 * 1024 {
            return Ok(None);
        }
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let after = file.metadata()?;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.len() != after.len()
        {
            return Ok(None);
        }
        Ok(Some(
            format!("{:x}", hash.finalize())
                .parse()
                .map_err(std::io::Error::other)?,
        ))
    })()
    .map_err(|_| ResolveError::Failed("cannot inspect native executable".into()))?;
    Ok(ExecutableIdentity { path, digest })
}

fn process_owner(pid: i32, uid: u32) -> Result<Option<(Owner, i32)>, ResolveError> {
    let mut record = std::mem::MaybeUninit::<Owner>::zeroed();
    let mut parent = 0i32;
    // SAFETY: C receives exact public output buffers. Ownership stays in Rust.
    let result = unsafe { native_process_owner(pid, uid, record.as_mut_ptr(), &mut parent) };
    match result {
        0 => {
            // SAFETY: a successful observation initializes the complete record.
            Ok(Some((unsafe { record.assume_init() }, parent)))
        }
        1 => Ok(None),
        _ => Err(ResolveError::Failed(
            "native process ancestry is unavailable".into(),
        )),
    }
}

fn ancestors(peer: &Owner, uid: u32) -> Result<Vec<ExecutableIdentity>, ResolveError> {
    let Some((current, mut parent)) = process_owner(peer.pid, uid)? else {
        return Err(ResolveError::NotFound);
    };
    if current.pid != peer.pid
        || current.birth_sec != peer.birth_sec
        || current.birth_usec != peer.birth_usec
        || current.path != peer.path
    {
        return Err(ResolveError::Failed(
            "native process changed before ancestry inspection".into(),
        ));
    }
    let mut observed = vec![(current, parent)];
    let mut identities = Vec::new();
    while parent > 1 && parent != std::process::id() as i32 && identities.len() < 32 {
        if observed.iter().any(|(p, _)| p.pid == parent) {
            return Err(ResolveError::Failed("cyclic native ancestry".into()));
        }
        let Some((value, next)) = process_owner(parent, uid)? else {
            break;
        };
        identities.push(executable(&value)?);
        observed.push((value, next));
        parent = next;
    }
    for (value, parent) in observed {
        if process_owner(value.pid, uid)?.as_ref() != Some(&(value, parent)) {
            return Err(ResolveError::Failed(
                "native ancestry changed during inspection".into(),
            ));
        }
    }
    Ok(identities)
}

pub struct NativePeerResolver {
    pub uid: u32,
}
impl ProxyPeerIdentityResolver for NativePeerResolver {
    fn resolve(&self, peer: SocketAddr, local: SocketAddr) -> Result<BinaryIdentity, ResolveError> {
        if peer.ip() != std::net::Ipv4Addr::LOCALHOST || local.ip() != std::net::Ipv4Addr::LOCALHOST
        {
            return Err(ResolveError::NotFound);
        }
        let before = owner(self.uid, peer.port(), local.port(), false)?;
        if before.pid == std::process::id() as i32 {
            return Err(ResolveError::Failed(
                "supervisor cannot impersonate a workload proxy client".into(),
            ));
        }
        let executable = executable(&before)?;
        let ancestors = ancestors(&before, self.uid)?;
        if owner(self.uid, peer.port(), local.port(), false)? != before {
            return Err(ResolveError::Failed(
                "native peer changed during attribution".into(),
            ));
        }
        Ok(BinaryIdentity {
            executable,
            ancestors,
            cmdline_paths: Vec::new(),
            process: None,
        })
    }
}

pub fn verify_service(uid: u32, port: u16) -> Result<(), BackendError> {
    owner(uid, port, 0, true)
        .and_then(|value| {
            if value.pid != std::process::id() as i32 {
                Ok(())
            } else {
                Err(ResolveError::NotFound)
            }
        })
        .map_err(|_| {
            BackendError::Denied("loopback service is not uniquely owned by this sandbox".into())
        })
}

pub fn verify_service_connection(
    uid: u32,
    port: u16,
    client_port: u16,
) -> Result<(), BackendError> {
    owner(uid, port, client_port, false)
        .and_then(|value| {
            if value.pid != std::process::id() as i32 {
                Ok(())
            } else {
                Err(ResolveError::NotFound)
            }
        })
        .map_err(|_| {
            BackendError::Denied(
                "connected loopback service does not belong to this sandbox".into(),
            )
        })
}

/// Prove the root socket's cross-UID reservation from the permanently dropped
/// supervisor before any workload starts. macOS deliberately permits some
/// same-owner wildcard/specific-address sharing; address-only tests are not
/// sufficient evidence. No request may proceed on a weaker reservation.
pub fn verify_port_reservation(port: u16) -> Result<(), BackendError> {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    // A failed bind is evidence only when this unsandboxed UID can bind an
    // ordinary unreserved TCP port as its positive control.
    let control = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| BackendError::Denied("native reservation positive control failed".into()))?;
    if control
        .local_addr()
        .map_err(|_| BackendError::Denied("native reservation control address unavailable".into()))?
        .port()
        == port
    {
        return Err(BackendError::Denied(
            "native broker reservation is absent".into(),
        ));
    }
    drop(control);
    let mut addresses = std::collections::BTreeSet::from([
        std::net::Ipv4Addr::LOCALHOST,
        std::net::Ipv4Addr::UNSPECIFIED,
    ]);
    let mut list = std::ptr::null_mut::<libc::ifaddrs>();
    // SAFETY: getifaddrs initializes its linked-list output; it is released
    // after iteration on every successful call, before any fallible probes.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(BackendError::Denied(
            "native interface inventory unavailable".into(),
        ));
    }
    let mut item = list;
    while !item.is_null() {
        // SAFETY: traverse the live getifaddrs allocation and check family
        // before reading the matching public sockaddr_in ABI.
        unsafe {
            let entry = &*item;
            if !entry.ifa_addr.is_null() && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET {
                let address = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                addresses.insert(std::net::Ipv4Addr::from(
                    address.sin_addr.s_addr.to_ne_bytes(),
                ));
            }
            item = entry.ifa_next;
        }
    }
    // SAFETY: list is the original successful getifaddrs allocation.
    unsafe { libc::freeifaddrs(list) };
    for address in addresses {
        for (reuse_address, reuse_port) in [(0i32, 0i32), (1, 0), (0, 1), (1, 1)] {
            // SAFETY: socket takes scalar arguments and returns a fresh owned FD.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if fd < 0 {
                return Err(BackendError::Denied(
                    "native reservation control socket unavailable".into(),
                ));
            }
            // SAFETY: take ownership exactly once; every return closes it.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            for (option, value) in [
                (libc::SO_REUSEADDR, reuse_address),
                (libc::SO_REUSEPORT, reuse_port),
            ] {
                // SAFETY: exact scalar option storage and length, borrowed FD.
                if unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        (&value as *const i32).cast(),
                        std::mem::size_of::<i32>() as libc::socklen_t,
                    )
                } != 0
                {
                    return Err(BackendError::Denied(
                        "native reservation control option unavailable".into(),
                    ));
                }
            }
            let address = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as u8,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: correctly sized IPv4 sockaddr and live owned socket.
            let result = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&address as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&address) as libc::socklen_t,
                )
            };
            if result == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EADDRINUSE)
            {
                return Err(BackendError::Denied(
                    "native broker port is not exclusively reserved against the workload UID"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Own the authenticated, inherited root-reserved socket and make it CLOEXEC
/// before threads or any workload exist. The root helper holds a separate copy.
pub fn inherited_listener(
    expected: Option<SocketAddr>,
) -> Result<Option<Arc<TcpListener>>, BackendError> {
    let Some(expected) = expected else {
        return Ok(None);
    };
    let fd = crate::profile::PROXY_LISTENER_FD;
    // SAFETY: fixed descriptor ownership transfers once from the protected launch.
    let listener = unsafe { TcpListener::from_raw_fd(fd) };
    // Apple's "localhost" SBPL matcher covers host-interface addresses too.
    // Reserving only 127.0.0.1 would let another user bind the same allowed
    // port on a different interface. Keep the entire IPv4 port reserved.
    if listener.local_addr().ok()
        != Some(SocketAddr::from((
            std::net::Ipv4Addr::UNSPECIFIED,
            expected.port(),
        )))
        || expected.ip() != std::net::Ipv4Addr::LOCALHOST
    {
        return Err(BackendError::Denied(
            "inherited native proxy address mismatch".into(),
        ));
    }
    // SAFETY: the SDK wrapper observes this borrowed live descriptor and never
    // closes it. It requires an IPv4 TCP listener in the current process.
    if unsafe { native_tcp_listener(fd) } != 1
        || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(BackendError::Denied(
            "inherited native proxy is not a protected listener".into(),
        ));
    }
    verify_port_reservation(expected.port())?;
    listener
        .set_nonblocking(true)
        .map_err(|_| BackendError::Denied("configure native listener".into()))?;
    Ok(Some(Arc::new(listener)))
}

pub struct NativeBackendSetup {
    pub inner: RegisteredBackendSetup,
    pub proxy: Option<ProxyListenerConfig>,
}
impl BackendSetup for NativeBackendSetup {
    fn proxy_filesystem_baseline(
        &self,
    ) -> Option<openshell_core::filesystem_baseline::FilesystemBaseline> {
        Some(crate::compute::filesystem_baseline())
    }
    fn backend_name(&self) -> &str {
        self.inner.backend_name()
    }
    fn decode(
        &self,
        payload: &[u8],
    ) -> Result<(LaunchIdentity, Box<dyn PreparedBackend>), BackendError> {
        let (identity, inner) = self.inner.decode(payload)?;
        Ok((
            identity,
            Box::new(NativePrepared {
                inner,
                proxy: self.proxy.clone(),
            }),
        ))
    }
}
struct NativePrepared {
    inner: Box<dyn PreparedBackend>,
    proxy: Option<ProxyListenerConfig>,
}
#[tonic::async_trait]
impl PreparedBackend for NativePrepared {
    async fn discover_policy(
        &self,
        bearer: openshell_core::jwt::SessionBearerTokenSlot,
        timeout: std::time::Duration,
    ) -> Result<(Option<String>, bool), BackendError> {
        self.inner.discover_policy(bearer, timeout).await
    }
    fn build(self: Box<Self>, services: BackendServices) -> Result<BuiltBackend, BackendError> {
        let mut built = self.inner.build(services)?;
        built.proxy_listener = self.proxy;
        Ok(built)
    }
}

pub fn proxy_config(
    listener: Option<Arc<TcpListener>>,
    uid: u32,
    token: &str,
) -> Result<Option<ProxyListenerConfig>, BackendError> {
    use base64::Engine as _;
    listener
        .map(|listener| {
            Ok(ProxyListenerConfig {
                bind_addr: listener
                    .local_addr()
                    .map_err(|_| BackendError::Denied("native listener address".into()))?,
                authorization: Some(
                    format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD
                            .encode(format!("openshell:{token}"))
                    )
                    .into(),
                ),
                // Never used: the mandatory resolver above replaces it, including on error.
                binary_identity: BinaryIdentity {
                    executable: ExecutableIdentity {
                        path: Path::new("/unavailable-native-identity").into(),
                        digest: None,
                    },
                    ancestors: Vec::new(),
                    cmdline_paths: Vec::new(),
                    process: None,
                },
                identity_resolver: Some(Arc::new(NativePeerResolver { uid })),
                listener: Some(listener),
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd as _, OwnedFd};

    #[test]
    fn sdk_listener_state_distinguishes_listeners_from_other_live_descriptors()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let client = std::net::TcpStream::connect(listener.local_addr()?)?;
        let (accepted, _) = listener.accept()?;
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let file = tempfile::tempfile()?;
        // SAFETY: socket takes scalar arguments and returns a fresh descriptor.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: this test takes ownership exactly once, including on failure.
        let unbound = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: every supplied live FD is borrowed, and -1 is a negative control.
        assert_eq!(unsafe { native_tcp_listener(listener.as_raw_fd()) }, 1);
        for fd in [
            client.as_raw_fd(),
            accepted.as_raw_fd(),
            udp.as_raw_fd(),
            file.as_raw_fd(),
            unbound.as_raw_fd(),
            -1,
        ] {
            // SAFETY: the SDK wrapper only observes the supplied descriptor.
            assert!(unsafe { native_tcp_listener(fd) } <= 0);
        }
        Ok(())
    }
}
