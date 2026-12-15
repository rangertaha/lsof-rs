//! Parsers for the text files under /proc and /etc that lsof-rs reads.
//!
//! Every parser takes the file's contents, so the tests can feed them saved
//! copies.

use std::collections::HashMap;

/// Splits a Linux dev_t into major and minor numbers (glibc's encoding).
pub fn dev_split(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// Builds a dev_t from major and minor numbers (glibc's encoding).
pub fn dev_make(major: u64, minor: u64) -> u64 {
    ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
}

/// The fields of /proc/PID/stat that lsof-rs uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub pgrp: i32,
}

/// Parses /proc/PID/stat. The command name sits in parentheses and may hold
/// spaces and parentheses itself, so the fields after it are found from the
/// last `)`.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = text[open + 1..close].to_string();
    let mut rest = text[close + 1..].split_whitespace();
    let state = rest.next()?.chars().next()?;
    let ppid = rest.next()?.parse().ok()?;
    let pgrp = rest.next()?.parse().ok()?;
    Some(Stat {
        comm,
        state,
        ppid,
        pgrp,
    })
}

/// One file-backed line of /proc/PID/maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub dev: u64,
    pub inode: u64,
    pub path: String,
    pub deleted: bool,
}

/// Parses /proc/PID/maps, keeping the lines that map a file (inode not 0
/// and a name), in order and without repeats.
pub fn parse_maps(text: &str) -> Vec<Mapping> {
    let mut out: Vec<Mapping> = Vec::new();
    for line in text.lines() {
        // address perms offset dev inode path
        let mut it = line.splitn(6, ' ');
        let (Some(_), Some(_), Some(_), Some(dev), Some(inode)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let path = it.next().unwrap_or("").trim_start();
        let Ok(inode) = inode.parse::<u64>() else {
            continue;
        };
        if inode == 0 || path.is_empty() {
            continue;
        }
        let Some((maj, min)) = dev.split_once(':') else {
            continue;
        };
        let (Ok(maj), Ok(min)) = (u64::from_str_radix(maj, 16), u64::from_str_radix(min, 16))
        else {
            continue;
        };
        let (path, deleted) = match path.strip_suffix(" (deleted)") {
            Some(p) => (p.to_string(), true),
            None => (path.to_string(), false),
        };
        let dev = dev_make(maj, min);
        if out.iter().any(|m| m.dev == dev && m.inode == inode) {
            continue;
        }
        out.push(Mapping {
            dev,
            inode,
            path,
            deleted,
        });
    }
    out
}

/// The parts of /proc/PID/fdinfo/FD that lsof-rs uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FdInfo {
    pub pos: Option<u64>,
    pub flags: Option<u32>,
    /// Target descriptors of an epoll instance (`tfd:` lines).
    pub tfds: Vec<i32>,
    /// `eventfd-id:` of an eventfd.
    pub eventfd_id: Option<u64>,
    /// `Pid:` of a pidfd.
    pub pid: Option<i64>,
}

/// Parses /proc/PID/fdinfo/FD.
pub fn parse_fdinfo(text: &str) -> FdInfo {
    let mut info = FdInfo::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "pos" => info.pos = value.parse().ok(),
            "flags" => info.flags = u32::from_str_radix(value, 8).ok(),
            "tfd" => {
                if let Some(n) = value.split_whitespace().next().and_then(|v| v.parse().ok()) {
                    info.tfds.push(n);
                }
            }
            "eventfd-id" => info.eventfd_id = value.parse().ok(),
            "Pid" => info.pid = value.parse().ok(),
            _ => {}
        }
    }
    info
}

/// Kind of lock held on a file, as /proc/locks reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lock {
    pub write: bool,
    pub whole: bool,
}

impl Lock {
    /// lsof's lock character: r or w for part of a file, R or W for all of it.
    pub fn char(self) -> char {
        match (self.write, self.whole) {
            (false, false) => 'r',
            (false, true) => 'R',
            (true, false) => 'w',
            (true, true) => 'W',
        }
    }
}

/// Locks from /proc/locks, by (pid, dev, inode).
pub type Locks = HashMap<(i32, u64, u64), Lock>;

/// Parses /proc/locks. Lines for waiting locks (`->`) are skipped.
pub fn parse_locks(text: &str) -> Locks {
    let mut out = Locks::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] == "->" {
            continue;
        }
        // OFD locks belong to no process (pid -1).
        let Ok(pid) = f[4].parse::<i32>() else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let parts: Vec<&str> = f[5].split(':').collect();
        if parts.len() != 3 {
            continue;
        }
        let (Ok(maj), Ok(min), Ok(ino)) = (
            u64::from_str_radix(parts[0], 16),
            u64::from_str_radix(parts[1], 16),
            parts[2].parse::<u64>(),
        ) else {
            continue;
        };
        let lock = Lock {
            write: f[3] == "WRITE",
            whole: f[6] == "0" && f[7] == "EOF",
        };
        out.entry((pid, dev_make(maj, min), ino)).or_insert(lock);
    }
    out
}

/// Login names by UID from /etc/passwd.
pub fn parse_passwd(text: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 3 || f[0].starts_with('#') {
            continue;
        }
        if let Ok(uid) = f[2].parse::<u32>() {
            out.entry(uid).or_insert_with(|| f[0].to_string());
        }
    }
    out
}

/// Service names by (port, protocol) from /etc/services, protocol in lower
/// case ("tcp", "udp").
pub fn parse_services(text: &str) -> HashMap<(u16, String), String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut it = line.split_whitespace();
        let (Some(name), Some(spec)) = (it.next(), it.next()) else {
            continue;
        };
        let Some((port, proto)) = spec.split_once('/') else {
            continue;
        };
        if let Ok(port) = port.parse::<u16>() {
            out.entry((port, proto.to_ascii_lowercase()))
                .or_insert_with(|| name.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = include_str!("../tests/fixtures/proc/maps");
    const FDINFO_EPOLL: &str = include_str!("../tests/fixtures/proc/fdinfo-epoll");
    const LOCKS: &str = include_str!("../tests/fixtures/proc/locks");

    #[test]
    fn dev_numbers_round_trip() {
        assert_eq!(dev_split(0xfe01), (254, 1));
        assert_eq!(dev_split(0x29), (0, 41));
        for (maj, min) in [(0, 0), (8, 1), (254, 1), (259, 3), (4095, 1 << 19)] {
            assert_eq!(dev_split(dev_make(maj, min)), (maj, min));
        }
    }

    #[test]
    fn stat_with_odd_command_names() {
        let s = parse_stat("1234 (my (odd) cmd) S 1 1234 1234 0 -1 4194560 100").unwrap();
        assert_eq!(s.comm, "my (odd) cmd");
        assert_eq!((s.state, s.ppid, s.pgrp), ('S', 1, 1234));
        assert!(parse_stat("garbage").is_none());
        assert!(parse_stat(") (").is_none());
        assert!(parse_stat("1 (x) S notanumber 1").is_none());
    }

    #[test]
    fn maps_keep_files_once_in_order() {
        let m = parse_maps(MAPS);
        let paths: Vec<&str> = m.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/usr/bin/sleep",
                "/usr/lib/locale/locale-archive",
                "/usr/lib/x86_64-linux-gnu/libc.so.6",
                "/tmp/gone.so",
                "/memfd:shm",
                "anon_inode:i915.gem",
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            ]
        );
        assert_eq!(m[0].dev, dev_make(254, 1));
        assert_eq!(m[0].inode, 13501410);
        assert!(m[3].deleted && !m[2].deleted);
        // A memfd is always reported as deleted.
        assert!(m[4].deleted);
    }

    #[test]
    fn fdinfo_fields() {
        let i = parse_fdinfo("pos:\t42\nflags:\t02100002\nmnt_id:\t15\nino:\t1047\n");
        assert_eq!(i.pos, Some(42));
        assert_eq!(i.flags, Some(0o2100002));
        let e = parse_fdinfo(FDINFO_EPOLL);
        assert_eq!(e.tfds, [3, 4, 6]);
        let ev = parse_fdinfo("pos:\t0\nflags:\t02\neventfd-count:\t0\neventfd-id: 21\n");
        assert_eq!(ev.eventfd_id, Some(21));
        let p = parse_fdinfo("pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n");
        assert_eq!(p.pid, Some(4242));
        assert_eq!(parse_fdinfo("junk"), FdInfo::default());
    }

    #[test]
    fn locks_by_pid_and_inode() {
        let l = parse_locks(LOCKS);
        assert_eq!(l.len(), 3);
        let whole = l[&(1001, dev_make(254, 1), 131093)];
        assert_eq!(whole.char(), 'W');
        assert_eq!(l[&(1002, dev_make(0, 41), 77)].char(), 'r');
        assert_eq!(l[&(1003, dev_make(0, 41), 78)].char(), 'R');
        assert_eq!(
            Lock {
                write: true,
                whole: false
            }
            .char(),
            'w'
        );
    }

    #[test]
    fn passwd_and_services() {
        let p = parse_passwd(
            "# comment\nroot:x:0:0:root:/root:/bin/bash\nbad\nuser:x:1000:1000::/home/user:/bin/sh\n",
        );
        assert_eq!(p[&0], "root");
        assert_eq!(p[&1000], "user");
        assert_eq!(p.len(), 2);
        let s = parse_services(
            "# services\nssh\t\t22/tcp\t\t\t# SSH\nhttps\t\t443/tcp\nhttps\t\t443/udp\ndomain 53/udp\nbroken\nx y/tcp\n",
        );
        assert_eq!(s[&(22, "tcp".into())], "ssh");
        assert_eq!(s[&(443, "udp".into())], "https");
        assert_eq!(s[&(53, "udp".into())], "domain");
        assert!(!s.contains_key(&(53, "tcp".into())));
    }
}
