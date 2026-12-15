//! Reads the open files of processes from /proc.

use std::cell::OnceCell;
use std::ffi::CString;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::net::{InetSock, Sock, Sockets, UnixSock};
use crate::proc::{FdInfo, Locks, Mapping, parse_fdinfo, parse_locks, parse_maps, parse_stat};

/// What sits in the FD column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fd {
    Cwd,
    Rtd,
    Txt,
    Mem,
    Del,
    NoFd,
    Num(i32),
}

impl Fd {
    pub fn text(self) -> String {
        match self {
            Fd::Cwd => "cwd".into(),
            Fd::Rtd => "rtd".into(),
            Fd::Txt => "txt".into(),
            Fd::Mem => "mem".into(),
            Fd::Del => "DEL".into(),
            Fd::NoFd => "NOFD".into(),
            Fd::Num(n) => n.to_string(),
        }
    }

    pub fn num(self) -> Option<i32> {
        match self {
            Fd::Num(n) => Some(n),
            _ => None,
        }
    }
}

impl Serialize for Fd {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text())
    }
}

/// What kind of object an open file is, with what the socket tables say
/// about sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file system object (file, directory, device, named FIFO).
    Path,
    Pipe,
    AnonInode,
    Inet(InetSock),
    Unix(UnixSock),
    Netlink(String),
    Packet(String),
    /// A socket not in any table (another network namespace, or unbound);
    /// holds its protocol name.
    Sock(String),
    /// The file could not be read; the name says why.
    Error,
}

/// One open file of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub fd: Fd,
    /// r, w, u, or a space.
    pub access: char,
    /// r, R, w, W, or a space.
    pub lock: char,
    pub ftype: String,
    pub dev: Option<u64>,
    pub rdev: Option<u64>,
    pub inode: Option<u64>,
    pub size: Option<u64>,
    pub offset: Option<u64>,
    pub nlink: Option<u64>,
    pub flags: Option<u32>,
    pub name: String,
    /// Why a file could not be looked at, shown after the name in the
    /// columns ("stat: No such file or directory").
    pub note: Option<String>,
    pub kind: Kind,
}

impl File {
    fn new(fd: Fd, ftype: &str, name: String, kind: Kind) -> File {
        File {
            fd,
            access: ' ',
            lock: ' ',
            ftype: ftype.to_string(),
            dev: None,
            rdev: None,
            inode: None,
            size: None,
            offset: None,
            nlink: None,
            flags: None,
            name,
            note: None,
            kind,
        }
    }

    fn error(fd: Fd, ftype: &str, name: String) -> File {
        File::new(fd, ftype, name, Kind::Error)
    }

    fn set_stat(&mut self, md: &Metadata) {
        self.dev = Some(md.dev());
        self.inode = Some(md.ino());
        self.size = Some(md.size());
        self.nlink = Some(md.nlink());
        let ft = md.file_type();
        if ft.is_char_device() || ft.is_block_device() {
            self.rdev = Some(md.rdev());
        }
    }

    pub fn is_socket(&self) -> bool {
        matches!(
            self.kind,
            Kind::Inet(_) | Kind::Unix(_) | Kind::Netlink(_) | Kind::Packet(_) | Kind::Sock(_)
        )
    }
}

/// A process (or with -K, one of its tasks) and its open files.
#[derive(Debug, Clone)]
pub struct Process {
    pub pid: i32,
    pub tid: Option<i32>,
    pub task_cmd: Option<String>,
    pub command: String,
    pub ppid: i32,
    pub pgid: i32,
    pub uid: u32,
    pub files: Vec<File>,
}

/// The type name lsof uses for a file mode.
pub fn type_name(md: &Metadata) -> String {
    let ft = md.file_type();
    let name = if ft.is_file() {
        "REG"
    } else if ft.is_dir() {
        "DIR"
    } else if ft.is_char_device() {
        "CHR"
    } else if ft.is_block_device() {
        "BLK"
    } else if ft.is_fifo() {
        "FIFO"
    } else if ft.is_symlink() {
        "LINK"
    } else if ft.is_socket() {
        "sock"
    } else {
        return format!("{:04o}", (md.mode() & 0o170000) >> 12);
    };
    name.to_string()
}

/// The text of an error as strerror(3) words it, without Rust's
/// "(os error N)".
pub fn errstr(e: &io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Name of an anonymous inode, as lsof shows it: `[eventpoll:3,4]`,
/// `[eventfd:21]`, `[pidfd:1234]`, `inotify`.
pub fn anon_name(link: &str, info: &FdInfo) -> String {
    let base = link.strip_prefix("anon_inode:").unwrap_or(link);
    match base {
        "[eventpoll]" if !info.tfds.is_empty() => {
            // lsof sorts the first 32 targets and marks the rest with "...".
            let mut first: Vec<i32> = info.tfds.iter().take(32).copied().collect();
            first.sort_unstable();
            let list: Vec<String> = first.iter().map(i32::to_string).collect();
            let more = if info.tfds.len() > 32 { "..." } else { "" };
            format!("[eventpoll:{}{more}]", list.join(","))
        }
        "[eventfd]" => match info.eventfd_id {
            Some(id) => format!("[eventfd:{id}]"),
            None => base.to_string(),
        },
        "[pidfd]" => match info.pid {
            Some(pid) if pid > 0 => format!("[pidfd:{pid}]"),
            _ => base.to_string(),
        },
        _ => base.to_string(),
    }
}

/// The access character for open flags.
pub fn access_char(flags: u32) -> char {
    match flags & libc::O_ACCMODE as u32 {
        0 => 'r',
        1 => 'w',
        _ => 'u',
    }
}

/// The access character for the mode of a /proc/PID/fd link.
pub fn link_access(mode: u32) -> char {
    match (mode & 0o400 != 0, mode & 0o200 != 0) {
        (true, false) => 'r',
        (false, true) => 'w',
        _ => 'u',
    }
}

/// The protocol name the kernel gives a socket (the system.sockprotoname
/// attribute), for sockets that are in none of the tables.
fn sock_proto(path: &Path) -> Option<String> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let attr = c"system.sockprotoname";
    let mut buf = [0u8; 64];
    // SAFETY: both strings are NUL-terminated and the buffer length is
    // passed with the buffer.
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            attr.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    let text = &buf[..n as usize];
    let text = text.split(|b| *b == 0).next().unwrap_or(text);
    Some(String::from_utf8_lossy(text).into_owned())
}

fn bracketed(link: &str, prefix: &str) -> Option<u64> {
    link.strip_prefix(prefix)?.strip_suffix(']')?.parse().ok()
}

/// Reads processes from a /proc tree.
pub struct Scanner {
    pub root: PathBuf,
    sockets: OnceCell<Sockets>,
    locks: Locks,
}

impl Scanner {
    pub fn new(root: impl Into<PathBuf>) -> Scanner {
        let root = root.into();
        let locks = parse_locks(&fs::read_to_string(root.join("locks")).unwrap_or_default());
        Scanner {
            root,
            sockets: OnceCell::new(),
            locks,
        }
    }

    fn sockets(&self) -> &Sockets {
        self.sockets
            .get_or_init(|| Sockets::load(&self.root.join("net")))
    }

    /// PIDs of all processes, in order.
    pub fn pids(&self) -> Vec<i32> {
        let mut pids: Vec<i32> = fs::read_dir(&self.root)
            .map(|rd| {
                rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        pids.sort_unstable();
        pids
    }

    /// The process with its files, without its tasks. None when it is gone.
    pub fn process(&self, pid: i32) -> Option<Process> {
        let mut p = self.process_head(pid)?;
        p.files = self.files(&self.root.join(pid.to_string()), pid);
        Some(p)
    }

    /// The process without reading its files. None when it is gone or a
    /// zombie, which has no files left.
    pub fn process_head(&self, pid: i32) -> Option<Process> {
        let base = self.root.join(pid.to_string());
        let stat = parse_stat(&fs::read_to_string(base.join("stat")).ok()?)?;
        if stat.state == 'Z' {
            return None;
        }
        let uid = fs::metadata(&base).ok()?.uid();
        Some(Process {
            pid,
            tid: None,
            task_cmd: None,
            command: stat.comm,
            ppid: stat.ppid,
            pgid: stat.pgrp,
            uid,
            files: Vec::new(),
        })
    }

    /// The tasks (threads) of a process other than its main one, with their
    /// files.
    pub fn tasks(&self, head: &Process) -> Vec<Process> {
        let dir = self.root.join(head.pid.to_string()).join("task");
        let mut tids: Vec<i32> = fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        tids.sort_unstable();
        let mut out = Vec::new();
        for tid in tids.into_iter().filter(|t| *t != head.pid) {
            let base = dir.join(tid.to_string());
            let Some(stat) = fs::read_to_string(base.join("stat"))
                .ok()
                .and_then(|t| parse_stat(&t))
            else {
                continue;
            };
            out.push(Process {
                tid: Some(tid),
                task_cmd: Some(stat.comm),
                files: self.files(&base, head.pid),
                ..head.clone()
            });
        }
        out
    }

    /// All open files under a /proc/PID or /proc/PID/task/TID directory.
    pub fn files(&self, base: &Path, pid: i32) -> Vec<File> {
        let mut files = Vec::new();
        for (fd, link) in [(Fd::Cwd, "cwd"), (Fd::Rtd, "root")] {
            files.push(self.link_file(base, fd, link));
        }
        let txt = self.link_file(base, Fd::Txt, "exe");
        let exe_id = txt.dev.zip(txt.inode);
        files.push(txt);
        if let Ok(text) = fs::read_to_string(base.join("maps")) {
            for m in parse_maps(&text) {
                if Some((m.dev, m.inode)) == exe_id {
                    continue;
                }
                files.push(self.mapped(m, pid));
            }
        }
        match fs::read_dir(base.join("fd")) {
            Ok(rd) => {
                let mut fds: Vec<i32> = rd
                    .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect();
                fds.sort_unstable();
                for n in fds {
                    if let Some(f) = self.fd_file(base, n, pid) {
                        files.push(f);
                    }
                }
            }
            Err(e) => files.push(File::error(
                Fd::NoFd,
                "0000",
                format!("{} (opendir: {})", base.join("fd").display(), errstr(&e)),
            )),
        }
        files
    }

    /// cwd, rtd or txt.
    fn link_file(&self, base: &Path, fd: Fd, link: &str) -> File {
        let path = base.join(link);
        let target = match fs::read_link(&path) {
            Ok(t) => t,
            Err(e) => {
                return File::error(
                    fd,
                    "unknown",
                    format!("{} (readlink: {})", path.display(), errstr(&e)),
                );
            }
        };
        let name = target.to_string_lossy().into_owned();
        match fs::metadata(&path) {
            Ok(md) => {
                let mut f = File::new(fd, &type_name(&md), name, Kind::Path);
                f.set_stat(&md);
                f
            }
            Err(e) => File::error(fd, "unknown", format!("{name} (stat: {})", errstr(&e))),
        }
    }

    /// A memory-mapped file from the maps.
    fn mapped(&self, m: Mapping, pid: i32) -> File {
        if m.deleted {
            let mut f = File::new(Fd::Del, "REG", m.path, Kind::Path);
            f.dev = Some(m.dev);
            f.inode = Some(m.inode);
            return f;
        }
        let (md, note) = match fs::metadata(&m.path) {
            Ok(md) => (Some(md), None),
            Err(e) => (None, Some(format!("stat: {}", errstr(&e)))),
        };
        match md {
            Some(md) if md.ino() == m.inode => {
                let mut f = File::new(Fd::Mem, &type_name(&md), m.path, Kind::Path);
                f.set_stat(&md);
                self.apply_lock(&mut f, pid);
                f
            }
            _ => {
                let mut f = File::new(Fd::Mem, "REG", m.path, Kind::Path);
                f.dev = Some(m.dev);
                f.inode = Some(m.inode);
                f.note = note;
                f
            }
        }
    }

    fn apply_lock(&self, f: &mut File, pid: i32) {
        if let (Some(dev), Some(ino)) = (f.dev, f.inode)
            && let Some(lock) = self.locks.get(&(pid, dev, ino))
        {
            f.lock = lock.char();
        }
    }

    /// One numbered descriptor. None when it closed while being read.
    fn fd_file(&self, base: &Path, n: i32, pid: i32) -> Option<File> {
        let path = base.join("fd").join(n.to_string());
        let link = match fs::read_link(&path) {
            Ok(t) => t.to_string_lossy().into_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                return Some(File::error(
                    Fd::Num(n),
                    "unknown",
                    format!("{} (readlink: {})", path.display(), errstr(&e)),
                ));
            }
        };
        let info = fs::read_to_string(base.join("fdinfo").join(n.to_string()))
            .map(|t| parse_fdinfo(&t))
            .unwrap_or_default();
        let md = fs::metadata(&path).ok();
        let mut f = if let Some(inode) = bracketed(&link, "socket:[") {
            let mut f = match self.sockets().get(inode) {
                Some(Sock::Inet(s)) => File::new(
                    Fd::Num(n),
                    if s.v6 { "IPv6" } else { "IPv4" },
                    String::new(),
                    Kind::Inet(s.clone()),
                ),
                Some(Sock::Unix(s)) => {
                    File::new(Fd::Num(n), "unix", String::new(), Kind::Unix(s.clone()))
                }
                Some(Sock::Netlink(p)) => {
                    File::new(Fd::Num(n), "netlink", p.clone(), Kind::Netlink(p.clone()))
                }
                Some(Sock::Packet(p)) => {
                    File::new(Fd::Num(n), "pack", p.clone(), Kind::Packet(p.clone()))
                }
                None => {
                    let proto = sock_proto(&path).unwrap_or_else(|| "unknown".into());
                    let mut f = File::new(
                        Fd::Num(n),
                        "sock",
                        format!("protocol: {proto}"),
                        Kind::Sock(proto),
                    );
                    if let Some(md) = &md {
                        f.dev = Some(md.dev());
                    }
                    f
                }
            };
            f.inode = Some(inode);
            f
        } else if let Some(inode) = bracketed(&link, "pipe:[") {
            let mut f = File::new(Fd::Num(n), "FIFO", "pipe".into(), Kind::Pipe);
            if let Some(md) = &md {
                f.set_stat(md);
            }
            f.inode = Some(inode);
            f
        } else if link.starts_with("anon_inode:") {
            let mut f = File::new(
                Fd::Num(n),
                "a_inode",
                anon_name(&link, &info),
                Kind::AnonInode,
            );
            if let Some(md) = &md {
                f.set_stat(md);
            }
            f
        } else {
            match &md {
                Some(md) => {
                    let mut f = File::new(Fd::Num(n), &type_name(md), link, Kind::Path);
                    f.set_stat(md);
                    f
                }
                None => File::new(Fd::Num(n), "unknown", link, Kind::Path),
            }
        };
        f.offset = info.pos;
        f.flags = info.flags;
        // lsof takes the access mode from the permission bits of the
        // /proc link (r-x, -wx or rwx); an O_PATH descriptor has none and
        // shows as u.
        f.access = match fs::symlink_metadata(&path) {
            Ok(lmd) => link_access(lmd.mode()),
            Err(_) => info.flags.map(access_char).unwrap_or(' '),
        };
        if f.kind == Kind::Path {
            self.apply_lock(&mut f, pid);
        }
        Some(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_text() {
        assert_eq!(Fd::Cwd.text(), "cwd");
        assert_eq!(Fd::Rtd.text(), "rtd");
        assert_eq!(Fd::Txt.text(), "txt");
        assert_eq!(Fd::Mem.text(), "mem");
        assert_eq!(Fd::Del.text(), "DEL");
        assert_eq!(Fd::NoFd.text(), "NOFD");
        assert_eq!(Fd::Num(12).text(), "12");
        assert_eq!(Fd::Num(3).num(), Some(3));
        assert_eq!(Fd::Mem.num(), None);
        assert_eq!(serde_json::to_string(&Fd::Num(4)).unwrap(), "\"4\"");
    }

    #[test]
    fn anon_inode_names() {
        let mut info = FdInfo {
            tfds: vec![6, 3, 4],
            ..FdInfo::default()
        };
        assert_eq!(
            anon_name("anon_inode:[eventpoll]", &info),
            "[eventpoll:3,4,6]"
        );
        info.tfds = (0..40).rev().collect();
        let name = anon_name("anon_inode:[eventpoll]", &info);
        assert!(name.starts_with("[eventpoll:8,9,10,"), "{name}");
        assert!(name.ends_with(",39...]"), "{name}");
        let info = FdInfo {
            eventfd_id: Some(21),
            pid: Some(77),
            ..FdInfo::default()
        };
        assert_eq!(anon_name("anon_inode:[eventfd]", &info), "[eventfd:21]");
        assert_eq!(anon_name("anon_inode:[pidfd]", &info), "[pidfd:77]");
        assert_eq!(anon_name("anon_inode:inotify", &info), "inotify");
        let none = FdInfo::default();
        assert_eq!(anon_name("anon_inode:[eventfd]", &none), "[eventfd]");
        assert_eq!(anon_name("anon_inode:[pidfd]", &none), "[pidfd]");
        assert_eq!(anon_name("anon_inode:[eventpoll]", &none), "[eventpoll]");
    }

    #[test]
    fn access_from_flags() {
        assert_eq!(access_char(0o100000), 'r');
        assert_eq!(access_char(0o2000001), 'w');
        assert_eq!(access_char(0o2), 'u');
        assert_eq!(link_access(0o120500), 'r');
        assert_eq!(link_access(0o120300), 'w');
        assert_eq!(link_access(0o120700), 'u');
        assert_eq!(link_access(0o120000), 'u');
    }

    #[test]
    fn error_text_without_os_error() {
        let e = io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(errstr(&e), "Permission denied");
        assert_eq!(errstr(&io::Error::other("plain")), "plain");
    }

    #[test]
    fn bracketed_inodes() {
        assert_eq!(bracketed("socket:[123]", "socket:["), Some(123));
        assert_eq!(bracketed("pipe:[9]", "socket:["), None);
        assert_eq!(bracketed("socket:[x]", "socket:["), None);
    }

    #[test]
    fn scans_this_process() {
        let s = Scanner::new("/proc");
        let me = std::process::id() as i32;
        assert!(s.pids().contains(&me));
        let p = s.process(me).unwrap();
        assert_eq!(p.pid, me);
        assert_eq!(p.files[0].fd, Fd::Cwd);
        assert_eq!(p.files[0].ftype, "DIR");
        assert_eq!(p.files[1].fd, Fd::Rtd);
        assert_eq!(p.files[2].fd, Fd::Txt);
        assert_eq!(p.files[2].ftype, "REG");
        assert!(p.files.iter().any(|f| f.fd == Fd::Num(0)));
        assert!(s.process(i32::MAX).is_none());
        let tasks = s.tasks(&p);
        assert!(tasks.iter().all(|t| t.tid.is_some() && t.pid == me));
    }

    #[test]
    fn unreadable_directory_gives_error_rows() {
        let dir = tempfile::tempdir().unwrap();
        let s = Scanner::new(dir.path());
        let files = s.files(dir.path(), 1);
        assert_eq!(files.len(), 4);
        assert_eq!(files[0].ftype, "unknown");
        assert!(
            files[0]
                .name
                .ends_with("/cwd (readlink: No such file or directory)")
        );
        assert_eq!(files[3].fd, Fd::NoFd);
        assert_eq!(files[3].ftype, "0000");
        assert!(files.iter().all(|f| f.kind == Kind::Error));
    }
}
