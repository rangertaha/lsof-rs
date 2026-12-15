//! Socket tables from /proc/net, looked up by socket inode.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Serialize;

/// Transport protocol of an Internet socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Proto {
    Tcp,
    Udp,
    UdpLite,
    Raw,
}

impl Proto {
    /// The name lsof prints in the NODE column.
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
            Proto::UdpLite => "UDPLITE",
            Proto::Raw => "raw",
        }
    }

    /// Protocol name used in /etc/services.
    pub fn service_proto(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            _ => "udp",
        }
    }
}

/// TCP state names, indexed by the kernel's state number.
const TCP_STATES: [&str; 13] = [
    "UNKNOWN",
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "TIME_WAIT",
    "CLOSE",
    "CLOSE_WAIT",
    "LAST_ACK",
    "LISTEN",
    "CLOSING",
    "NEW_SYN_RECV",
];

/// The name of a TCP state number.
pub fn tcp_state_name(st: u8) -> &'static str {
    TCP_STATES.get(st as usize).copied().unwrap_or("UNKNOWN")
}

/// True when `name` is a TCP state name lsof-rs knows (any case).
pub fn is_tcp_state(name: &str) -> bool {
    TCP_STATES[1..].iter().any(|s| s.eq_ignore_ascii_case(name))
}

/// An Internet socket from /proc/net/{tcp,udp,udplite,raw}[6].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InetSock {
    pub proto: Proto,
    /// True for a socket from a *6 table (type IPv6), even when its
    /// addresses are IPv4-mapped.
    pub v6: bool,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub state: u8,
    pub tx_queue: u64,
    pub rx_queue: u64,
}

impl InetSock {
    /// True when the remote end is set (a connected socket).
    pub fn connected(&self) -> bool {
        !self.remote.0.is_unspecified() || self.remote.1 != 0
    }
}

/// A unix socket from /proc/net/unix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnixSock {
    /// Kernel address of the socket (hashed on current kernels).
    pub addr: String,
    pub path: String,
    pub kind: String,
    pub state: String,
}

/// A socket of one of the tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sock {
    Inet(InetSock),
    Unix(UnixSock),
    Netlink(String),
    Packet(String),
}

/// All sockets of the current network namespace, by inode.
#[derive(Debug, Default)]
pub struct Sockets {
    pub by_inode: HashMap<u64, Sock>,
}

impl Sockets {
    /// Reads every table under `net` (normally /proc/net). Missing tables are
    /// skipped.
    pub fn load(net: &Path) -> Sockets {
        let mut s = Sockets::default();
        let read = |name: &str| fs::read_to_string(net.join(name)).unwrap_or_default();
        for (file, proto, v6) in [
            ("tcp", Proto::Tcp, false),
            ("tcp6", Proto::Tcp, true),
            ("udp", Proto::Udp, false),
            ("udp6", Proto::Udp, true),
            ("udplite", Proto::UdpLite, false),
            ("udplite6", Proto::UdpLite, true),
            ("raw", Proto::Raw, false),
            ("raw6", Proto::Raw, true),
        ] {
            for (inode, sock) in parse_inet(&read(file), proto, v6) {
                s.by_inode.entry(inode).or_insert(Sock::Inet(sock));
            }
        }
        for (inode, sock) in parse_unix(&read("unix")) {
            s.by_inode.entry(inode).or_insert(Sock::Unix(sock));
        }
        for (inode, name) in parse_netlink(&read("netlink")) {
            s.by_inode.entry(inode).or_insert(Sock::Netlink(name));
        }
        for (inode, name) in parse_packet(&read("packet")) {
            s.by_inode.entry(inode).or_insert(Sock::Packet(name));
        }
        s
    }

    pub fn get(&self, inode: u64) -> Option<&Sock> {
        self.by_inode.get(&inode)
    }
}

/// Parses an address:port pair as /proc/net/tcp writes it: the address in
/// hex, 32-bit words in host (little endian) order.
fn parse_addr(text: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(addr, 16).ok()?.to_le_bytes(),
        )),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Parses one of /proc/net/{tcp,udp,udplite,raw}[6] into (inode, socket).
pub fn parse_inet(text: &str, proto: Proto, v6: bool) -> Vec<(u64, InetSock)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some(local), Some(remote)) = (parse_addr(f[1]), parse_addr(f[2])) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(f[3], 16) else {
            continue;
        };
        let (tx, rx) = f[4].split_once(':').unwrap_or(("0", "0"));
        let Ok(inode) = f[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.push((
            inode,
            InetSock {
                proto,
                v6,
                local,
                remote,
                state,
                tx_queue: u64::from_str_radix(tx, 16).unwrap_or(0),
                rx_queue: u64::from_str_radix(rx, 16).unwrap_or(0),
            },
        ));
    }
    out
}

/// Parses /proc/net/unix into (inode, socket).
pub fn parse_unix(text: &str) -> Vec<(u64, UnixSock)> {
    const ACCEPTCON: u32 = 0x10000;
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        // Num RefCount Protocol Flags Type St Inode [Path]
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 7 {
            continue;
        }
        let path = f[7..].join(" ");
        let Ok(inode) = f[6].parse::<u64>() else {
            continue;
        };
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        let kind = match f[4] {
            "0001" => "STREAM",
            "0002" => "DGRAM",
            "0003" => "RAW",
            "0004" => "RDM",
            "0005" => "SEQPACKET",
            _ => "UNKNOWN",
        };
        let state = if flags & ACCEPTCON != 0 {
            "LISTEN"
        } else {
            match f[5] {
                "01" => "UNCONNECTED",
                "02" => "CONNECTING",
                "03" => "CONNECTED",
                "04" => "DISCONNECTING",
                _ => "UNKNOWN",
            }
        };
        out.push((
            inode,
            UnixSock {
                addr: format!("0x{}", f[0].trim_end_matches(':')),
                path,
                kind: kind.to_string(),
                state: state.to_string(),
            },
        ));
    }
    out
}

/// Netlink protocol names, by number.
fn netlink_name(n: u32) -> String {
    let name = match n {
        0 => "ROUTE",
        1 => "UNUSED",
        2 => "USERSOCK",
        3 => "FIREWALL",
        4 => "SOCK_DIAG",
        5 => "NFLOG",
        6 => "XFRM",
        7 => "SELINUX",
        8 => "ISCSI",
        9 => "AUDIT",
        10 => "FIB_LOOKUP",
        11 => "CONNECTOR",
        12 => "NETFILTER",
        13 => "IP6_FW",
        14 => "DNRTMSG",
        15 => "KOBJECT_UEVENT",
        16 => "GENERIC",
        18 => "SCSITRANSPORT",
        19 => "ECRYPTFS",
        20 => "RDMA",
        21 => "CRYPTO",
        22 => "SMC",
        _ => return n.to_string(),
    };
    name.to_string()
}

/// Parses /proc/net/netlink into (inode, protocol name).
pub fn parse_netlink(text: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        if let (Ok(proto), Ok(inode)) = (f[1].parse::<u32>(), f[9].parse::<u64>()) {
            out.push((inode, netlink_name(proto)));
        }
    }
    out
}

/// Parses /proc/net/packet into (inode, "type=SOCK_RAW" style name).
pub fn parse_packet(text: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        let kind = match f[2] {
            "2" => "SOCK_DGRAM",
            "3" => "SOCK_RAW",
            _ => "SOCK_PACKET",
        };
        if let Ok(inode) = f[8].parse::<u64>() {
            out.push((inode, format!("type={kind}")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = include_str!("../tests/fixtures/net/tcp");
    const TCP6: &str = include_str!("../tests/fixtures/net/tcp6");
    const UDP: &str = include_str!("../tests/fixtures/net/udp");
    const UNIX: &str = include_str!("../tests/fixtures/net/unix");
    const NETLINK: &str = include_str!("../tests/fixtures/net/netlink");
    const PACKET: &str = include_str!("../tests/fixtures/net/packet");

    #[test]
    fn tcp_v4_rows() {
        let rows = parse_inet(TCP, Proto::Tcp, false);
        assert_eq!(rows.len(), 3);
        let (inode, s) = &rows[0];
        assert_eq!(*inode, 65554139);
        assert_eq!(s.local, ("127.0.0.1".parse().unwrap(), 9100));
        assert_eq!(tcp_state_name(s.state), "LISTEN");
        assert!(!s.connected());
        let (_, c) = &rows[1];
        assert_eq!(c.remote, ("192.168.1.10".parse().unwrap(), 443));
        assert_eq!(tcp_state_name(c.state), "ESTABLISHED");
        assert_eq!((c.tx_queue, c.rx_queue), (0x20, 0x1));
        assert!(c.connected());
    }

    #[test]
    fn tcp_v6_rows() {
        let rows = parse_inet(TCP6, Proto::Tcp, true);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].1.local, ("::".parse().unwrap(), 4000));
        assert_eq!(rows[1].1.local, ("::1".parse().unwrap(), 8080));
        assert_eq!(
            rows[2].1.local.0,
            "::ffff:127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert!(rows.iter().all(|(_, s)| s.v6));
    }

    #[test]
    fn udp_rows_and_bad_lines() {
        let rows = parse_inet(UDP, Proto::Udp, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1.local, ("0.0.0.0".parse().unwrap(), 5353));
        assert_eq!(rows[1].1.remote, ("127.0.0.53".parse().unwrap(), 53));
        assert!(
            parse_inet(
                "header\n 0: zz:1 00:0 01 0:0 0 0 0 0 1\n",
                Proto::Udp,
                false
            )
            .is_empty()
        );
        assert!(parse_addr("0100007F").is_none());
        assert!(parse_addr("01007F:0050").is_none());
    }

    #[test]
    fn unix_rows() {
        let rows = parse_unix(UNIX);
        assert_eq!(rows.len(), 5);
        let (inode, s) = &rows[0];
        assert_eq!(*inode, 14016);
        assert_eq!(s.addr, "0x00000000116247fc");
        assert_eq!(s.path, "/run/user/1000/pipewire-0");
        assert_eq!((s.kind.as_str(), s.state.as_str()), ("STREAM", "LISTEN"));
        assert_eq!(rows[1].1.state, "CONNECTED");
        assert_eq!(rows[1].1.path, "");
        assert_eq!(rows[2].1.kind, "DGRAM");
        assert_eq!(rows[2].1.state, "UNCONNECTED");
        assert_eq!(rows[3].1.kind, "SEQPACKET");
        assert_eq!(rows[4].1.path, "@/tmp/.X11-unix/X0");
    }

    #[test]
    fn netlink_and_packet_rows() {
        let n = parse_netlink(NETLINK);
        assert_eq!(
            n,
            [
                (71953626, "ROUTE".to_string()),
                (15022, "KOBJECT_UEVENT".to_string()),
                (999, "99".to_string())
            ]
        );
        let p = parse_packet(PACKET);
        assert_eq!(p[0], (12580, "type=SOCK_DGRAM".to_string()));
        assert_eq!(p[1], (11902, "type=SOCK_RAW".to_string()));
    }

    #[test]
    fn state_names() {
        assert_eq!(tcp_state_name(10), "LISTEN");
        assert_eq!(tcp_state_name(200), "UNKNOWN");
        assert!(is_tcp_state("listen"));
        assert!(is_tcp_state("TIME_WAIT"));
        assert!(!is_tcp_state("UNKNOWN"));
        assert_eq!(Proto::UdpLite.name(), "UDPLITE");
        assert_eq!(Proto::Raw.service_proto(), "udp");
    }

    #[test]
    fn load_reads_a_directory() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/net");
        let s = Sockets::load(&dir);
        assert!(matches!(s.get(65554139), Some(Sock::Inet(_))));
        assert!(matches!(s.get(14016), Some(Sock::Unix(_))));
        assert!(matches!(s.get(15022), Some(Sock::Netlink(_))));
        assert!(matches!(s.get(11902), Some(Sock::Packet(_))));
        assert!(s.get(1).is_none());
    }
}
