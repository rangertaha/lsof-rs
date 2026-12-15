//! User, service and host names, looked up once and cached.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::net::IpAddr;

use crate::net::Proto;
use crate::proc::{parse_passwd, parse_services};

/// Name lookups for the output.
#[derive(Debug, Default)]
pub struct Names {
    users: HashMap<u32, String>,
    services: HashMap<(u16, String), String>,
    /// Resolve host names (off with -n).
    pub hosts: bool,
    /// Resolve port names (off with -P).
    pub ports: bool,
    host_cache: RefCell<HashMap<IpAddr, Option<String>>>,
}

impl Names {
    /// Reads /etc/passwd and /etc/services.
    pub fn load(hosts: bool, ports: bool) -> Names {
        Names::from_text(
            &fs::read_to_string("/etc/passwd").unwrap_or_default(),
            &fs::read_to_string("/etc/services").unwrap_or_default(),
            hosts,
            ports,
        )
    }

    pub fn from_text(passwd: &str, services: &str, hosts: bool, ports: bool) -> Names {
        Names {
            users: parse_passwd(passwd),
            services: parse_services(services),
            hosts,
            ports,
            host_cache: RefCell::default(),
        }
    }

    /// Login name for a UID.
    pub fn user(&self, uid: u32) -> Option<&str> {
        self.users.get(&uid).map(String::as_str)
    }

    /// UID for a login name.
    pub fn uid(&self, name: &str) -> Option<u32> {
        self.users
            .iter()
            .filter(|(_, n)| n.as_str() == name)
            .map(|(u, _)| *u)
            .min()
    }

    /// Port number for a service name.
    pub fn port(&self, name: &str, proto: Option<Proto>) -> Option<u16> {
        self.services
            .iter()
            .filter(|((_, p), n)| {
                n.as_str() == name && proto.is_none_or(|pr| pr.service_proto() == p)
            })
            .map(|((port, _), _)| *port)
            .min()
    }

    /// A port as lsof prints it: the service name, or the number.
    pub fn port_name(&self, port: u16, proto: Proto) -> String {
        if port == 0 {
            return "*".to_string();
        }
        if self.ports
            && let Some(n) = self
                .services
                .get(&(port, proto.service_proto().to_string()))
        {
            return n.clone();
        }
        port.to_string()
    }

    /// An address as lsof prints it: `*` for the wildcard, a host name when
    /// it has one (unless -n), IPv6 numbers in brackets. IPv4-mapped IPv6
    /// addresses are shown as IPv4.
    pub fn host(&self, ip: IpAddr) -> String {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        if ip.is_unspecified() {
            return "*".to_string();
        }
        if self.hosts {
            let cached = self
                .host_cache
                .borrow_mut()
                .entry(ip)
                .or_insert_with(|| reverse_lookup(ip))
                .clone();
            if let Some(name) = cached {
                return name;
            }
        }
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        }
    }
}

/// Reverse lookup with getnameinfo(3), so /etc/hosts and DNS are asked the
/// way the C library is configured to.
fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: the sockaddr structs are zeroed and filled in before use, the
    // lengths passed match the structs, and the output buffer is
    // NUL-terminated by getnameinfo on success.
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                libc::getnameinfo(
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = v6.octets();
                libc::getnameinfo(
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo returned 0, so `host` holds a C string.
    let name = unsafe { CStr::from_ptr(host.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

/// Forward lookup of a host name for -i @host, with getaddrinfo(3).
pub fn resolve(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (host, 0)
        .to_socket_addrs()
        .map(|it| it.map(|sa| sa.ip()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(hosts: bool, ports: bool) -> Names {
        Names::from_text(
            "root:x:0:0::/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/sh\n",
            "ssh 22/tcp\nhttps 443/tcp\nhttps 443/udp\ndomain 53/udp\ndomain 53/tcp\n",
            hosts,
            ports,
        )
    }

    #[test]
    fn users_both_ways() {
        let n = names(false, false);
        assert_eq!(n.user(1000), Some("user"));
        assert_eq!(n.user(5), None);
        assert_eq!(n.uid("root"), Some(0));
        assert_eq!(n.uid("nobody-here"), None);
    }

    #[test]
    fn ports_with_and_without_names() {
        let n = names(false, true);
        assert_eq!(n.port_name(443, Proto::Tcp), "https");
        assert_eq!(n.port_name(53, Proto::Udp), "domain");
        assert_eq!(n.port_name(8080, Proto::Tcp), "8080");
        assert_eq!(n.port_name(0, Proto::Tcp), "*");
        assert_eq!(n.port("ssh", Some(Proto::Tcp)), Some(22));
        assert_eq!(n.port("ssh", Some(Proto::Udp)), None);
        assert_eq!(n.port("https", None), Some(443));
        let n = names(false, false);
        assert_eq!(n.port_name(443, Proto::Tcp), "443");
    }

    #[test]
    fn numeric_hosts() {
        let n = names(false, false);
        assert_eq!(n.host("0.0.0.0".parse().unwrap()), "*");
        assert_eq!(n.host("::".parse().unwrap()), "*");
        assert_eq!(n.host("10.1.2.3".parse().unwrap()), "10.1.2.3");
        assert_eq!(n.host("::1".parse().unwrap()), "[::1]");
        assert_eq!(n.host("::ffff:127.0.0.1".parse().unwrap()), "127.0.0.1");
    }

    #[test]
    fn host_names_are_cached() {
        let n = names(true, false);
        let a = n.host("127.0.0.1".parse().unwrap());
        let b = n.host("127.0.0.1".parse().unwrap());
        assert_eq!(a, b);
        assert!(!a.is_empty());
        assert!(!resolve("127.0.0.1").is_empty());
        assert!(resolve("no-such-host.invalid").is_empty());
    }
}
