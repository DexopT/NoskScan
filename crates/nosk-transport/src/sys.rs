//! Small Unix socket helpers shared by the raw backends.
//!
//! These helpers wrap polling, descriptor ownership, and interface binding so
//! every raw backend applies the same interface-selection policy.

use std::time::Duration;

use nosk_common::{Error, Interface, Result};

/// `SO_BINDTODEVICE` from the Linux generic socket ABI.
///
/// `libc` does not export this constant for Linux in every published version,
/// but the value is stable at 25 for the asm-generic architectures (including
/// x86_64 and aarch64) that noskscan supports.
#[cfg(target_os = "linux")]
const SO_BINDTODEVICE: libc::c_int = 25;

/// An owned Unix file descriptor that closes itself on drop.
pub(crate) struct OwnedFd(libc::c_int);

impl OwnedFd {
    /// Take ownership of a raw descriptor.
    pub(crate) fn new(fd: libc::c_int) -> Self {
        Self(fd)
    }

    /// Return the raw descriptor.
    pub(crate) fn raw(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: the descriptor is owned by this value and is closed exactly once.
            unsafe { libc::close(self.0) };
        }
    }
}

/// Wait until `fd` is readable, or the timeout expires.
///
/// Returns `true` when the descriptor is readable. An interrupted wait is
/// treated as a timeout so callers can re-check their own deadline.
pub(crate) fn poll_read(fd: libc::c_int, timeout: Duration) -> Result<bool> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: `pollfd` is a valid, initialised pollfd for a single descriptor.
    let rc = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(Error::Io(err));
    }
    Ok(rc > 0 && pollfd.revents & libc::POLLIN != 0)
}

/// Bind a raw socket to the selected interface where the platform supports it.
///
/// Linux uses `SO_BINDTODEVICE`; macOS uses `IP_BOUND_IF` with the interface
/// index. Both prevent a multi-homed host from receiving or emitting traffic on
/// an interface the caller did not select. Other Unix platforms are a no-op.
pub(crate) fn bind_to_interface(fd: libc::c_int, interface: &Interface) -> Result<()> {
    if interface.name.is_empty() {
        return Ok(());
    }
    if interface.name.contains('\0') {
        return Err(Error::Config(
            "interface name contains an interior NUL byte".into(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let name = std::ffi::CString::new(interface.name.as_str())
            .map_err(|_| Error::Config("interface name contains an interior NUL byte".into()))?;
        // The option value includes the terminating NUL byte.
        let length = name.as_bytes().len() + 1;
        // SAFETY: `name` is a valid NUL-terminated string and `length` covers
        // the bytes, including the terminator, that the kernel reads.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BINDTODEVICE,
                name.as_ptr() as *const libc::c_void,
                length as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let index = interface.index as libc::c_int;
        // SAFETY: the pointer and length describe an initialised c_int that the
        // kernel reads as the interface index for IP_BOUND_IF.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &index as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
    {
        let _ = (fd, interface);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn bind_to_interface_rejects_nul_names() {
        let interface = Interface {
            name: "bad\0name".to_string(),
            index: 1,
            mac: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        };
        let fd = socket(libc::AF_INET, libc::SOCK_DGRAM);
        let owned = OwnedFd::new(fd);
        let result = bind_to_interface(owned.raw(), &interface);
        assert!(result.is_err());
    }

    #[cfg(unix)]
    fn socket(domain: libc::c_int, kind: libc::c_int) -> libc::c_int {
        // SAFETY: socket(2) is called with constant, valid arguments.
        let fd = unsafe { libc::socket(domain, kind, 0) };
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        fd
    }
}
