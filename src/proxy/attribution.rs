//! Marks the sockets opened for a client's connections as following the user's choice.
//!
//! The system's App Privacy Report lists the domains each process connects to, and tells
//! those the user asked for from those the application chose. The proxy only goes where its
//! clients do, so what it opens for them is the user's. The report still lists it under the
//! proxy's process: no public interface names another application as the source.

use std::ffi::{c_char, c_int, CString};
use std::io;
use std::os::fd::{AsRawFd, RawFd};

use crate::proxy::udp;

// <networkext/ne_socket.h>, iOS 15 and macOS 12.
const NE_SOCKET_ATTRIBUTION_USER: u32 = 2;

extern "C" {
    fn ne_socket_set_attribution(socket: RawFd, attribution: u32) -> c_int;
    fn ne_socket_set_domains(socket: RawFd, names: *const *const c_char, count: c_int) -> c_int;
}

/// Marks a socket not connected yet, and gives it the name it was opened for: the system
/// asks for that where a process looks names up itself. An address is no domain.
pub(super) fn mark(socket: &impl AsRawFd, host: &str) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    checked(unsafe { ne_socket_set_attribution(fd, NE_SOCKET_ATTRIBUTION_USER) })?;
    if udp::literal(host, 0, 0).is_some() {
        return Ok(());
    }
    let name = CString::new(host).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let names = [name.as_ptr()];
    checked(unsafe { ne_socket_set_domains(fd, names.as_ptr(), 1) })
}

/// The header promises an error code, but a failed system call comes back as -1, with an
/// `errno` that the function's own logging may have changed.
fn checked(result: c_int) -> io::Result<()> {
    match result {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        code => Err(io::Error::from_raw_os_error(code)),
    }
}

/// Reads the marks back, by the socket options the system keeps them in.
#[cfg(test)]
pub(super) mod reading {
    use std::ffi::{c_int, c_void};
    use std::os::fd::RawFd;

    const SOL_SOCKET: c_int = 0xffff;
    const SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED: c_int = 0x1126;
    const SO_NECP_ATTRIBUTES: c_int = 0x1109;
    /// The type of the attribute that holds a domain; its length follows, then the name.
    const NECP_TLV_ATTRIBUTE_DOMAIN: u8 = 7;

    extern "C" {
        fn getsockopt(fd: RawFd, level: c_int, name: c_int, value: *mut c_void, length: *mut u32) -> c_int;
    }

    pub fn is_users(fd: RawFd) -> bool {
        let mut value: c_int = 0;
        let mut length = std::mem::size_of::<c_int>() as u32;
        let value_pointer = &mut value as *mut c_int as *mut c_void;
        let result = unsafe {
            getsockopt(fd, SOL_SOCKET, SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED, value_pointer, &mut length)
        };
        result == 0 && value != 0
    }

    pub fn domain(fd: RawFd) -> Option<String> {
        // Left as it is when the socket has no attributes.
        let mut value = [0u8; 1024];
        let mut length = value.len() as u32;
        let value_pointer = value.as_mut_ptr() as *mut c_void;
        let result = unsafe { getsockopt(fd, SOL_SOCKET, SO_NECP_ATTRIBUTES, value_pointer, &mut length) };
        if result != 0 || value[0] != NECP_TLV_ATTRIBUTE_DOMAIN {
            return None;
        }
        let length = u32::from_ne_bytes([value[1], value[2], value[3], value[4]]) as usize;
        String::from_utf8(value.get(5..5 + length)?.to_vec()).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, UdpSocket};

    use super::*;

    #[test]
    fn a_socket_opened_for_a_name_is_marked_and_named() {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        assert!(!reading::is_users(socket.as_raw_fd()));
        assert_eq!(reading::domain(socket.as_raw_fd()), None);
        mark(&socket, "www.example.com").unwrap();
        assert!(reading::is_users(socket.as_raw_fd()));
        assert_eq!(reading::domain(socket.as_raw_fd()).as_deref(), Some("www.example.com"));
    }

    #[test]
    fn a_socket_opened_for_an_address_is_marked_only() {
        for address in ["192.0.2.1", "2001:db8::1", "[2001:db8::1]", "fe80::1%1"] {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            mark(&socket, address).unwrap();
            assert!(reading::is_users(socket.as_raw_fd()), "{address}");
            assert_eq!(reading::domain(socket.as_raw_fd()), None, "{address}");
        }
    }

    #[test]
    fn a_name_the_system_refuses_leaves_the_mark() {
        for name in ["under_score.example.com", "bücher.example", "a\0b.example", ""] {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            assert_eq!(mark(&socket, name).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{name:?}");
            assert!(reading::is_users(socket.as_raw_fd()), "{name:?}");
        }
    }

    #[test]
    fn a_closed_socket_is_an_error() {
        assert!(mark(&RawFd::MAX, "www.example.com").is_err());
    }
}
