//! Which processes and files get listed.
//!
//! As in lsof, the selection options are ORed unless -a is given, items of
//! one option (`-p 1,2`) are always ORed, and `^` exclusions apply first.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;

use crate::net::{InetSock, Proto, tcp_state_name};
use crate::opts::{InetSpec, Opts, StateSpec, Tasks};
use crate::scan::{File, Kind, Process};

/// A file named on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameSel {
    pub text: String,
    /// The named path is a mount point (or a block device holding one):
    /// every file on that file system matches.
    pub fs_dev: Option<u64>,
    pub dev: u64,
    pub ino: u64,
    /// The named path is a unix socket: sockets bound to it match.
    pub sock_path: Option<String>,
}

impl NameSel {
    /// Looks the name up. The error is worded the way lsof words it.
    pub fn new(text: &str, mounts: &[String]) -> Result<NameSel, String> {
        let md = fs::metadata(text)
            .map_err(|e| format!("status error on {text}: {}", crate::scan::errstr(&e)))?;
        let canon = fs::canonicalize(text)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| text.to_string());
        let ft = md.file_type();
        let fs_dev = if ft.is_block_device() {
            Some(md.rdev())
        } else if ft.is_dir() && mounts.contains(&canon) {
            Some(md.dev())
        } else {
            None
        };
        Ok(NameSel {
            text: text.to_string(),
            fs_dev,
            dev: md.dev(),
            ino: md.ino(),
            sock_path: ft.is_socket().then_some(canon),
        })
    }

    pub fn matches(&self, f: &File) -> bool {
        if let Kind::Unix(u) = &f.kind {
            return self.sock_path.as_deref() == Some(u.path.as_str());
        }
        if f.kind == Kind::Error || f.is_socket() {
            return false;
        }
        match self.fs_dev {
            Some(dev) => f.dev == Some(dev),
            None => f.dev == Some(self.dev) && f.inode == Some(self.ino),
        }
    }
}

/// Mount points from /proc/self/mountinfo, with octal escapes undone.
pub fn mount_points(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split_whitespace().nth(4))
        .map(unescape_octal)
        .collect()
}

fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && let Ok(digits) = std::str::from_utf8(&b[i + 1..i + 4])
            && let Ok(n) = u8::from_str_radix(digits, 8)
        {
            out.push(n);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A +d or +D directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirSel {
    pub dir: String,
    pub tree: bool,
}

impl DirSel {
    pub fn new(dir: &str, tree: bool) -> Result<DirSel, String> {
        let canon: PathBuf = fs::canonicalize(dir).map_err(|e| {
            format!(
                "can't stat({}) {dir}: {}",
                if tree { "+D" } else { "+d" },
                crate::scan::errstr(&e)
            )
        })?;
        if !canon.is_dir() {
            return Err(format!("not a directory: {dir}"));
        }
        Ok(DirSel {
            dir: canon.to_string_lossy().into_owned(),
            tree,
        })
    }

    pub fn matches(&self, f: &File) -> bool {
        let name = match &f.kind {
            _ if f.fd == crate::scan::Fd::Del => return false,
            Kind::Path => f.name.as_str(),
            Kind::Unix(u) => u.path.as_str(),
            _ => return false,
        };
        if name.ends_with(" (deleted)") || !name.starts_with('/') {
            return false;
        }
        if name == self.dir {
            return true;
        }
        let prefix = if self.dir.ends_with('/') {
            self.dir.clone()
        } else {
            format!("{}/", self.dir)
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            return false;
        };
        self.tree || !rest.contains('/')
    }
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    let norm = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    norm(a) == norm(b)
}

/// True when the socket passes the -s state lists.
pub fn state_ok(s: &InetSock, states: &[StateSpec]) -> bool {
    if states.is_empty() {
        return true;
    }
    let proto = if s.proto == Proto::UdpLite {
        Proto::Udp
    } else {
        s.proto
    };
    let name = tcp_state_name(s.state);
    let any_incl = states.iter().any(|st| !st.exclude);
    let mine: Vec<&StateSpec> = states.iter().filter(|st| st.proto == proto).collect();
    if mine
        .iter()
        .any(|st| st.exclude && st.states.iter().any(|x| x == name))
    {
        return false;
    }
    if any_incl {
        return mine
            .iter()
            .any(|st| !st.exclude && st.states.iter().any(|x| x == name));
    }
    true
}

/// True when the socket matches one -i address.
pub fn inet_matches(s: &InetSock, spec: &InetSpec) -> bool {
    match spec.version {
        Some(4) if s.v6 => return false,
        Some(6) if !s.v6 => return false,
        _ => {}
    }
    if spec.proto.is_some_and(|p| p != s.proto) {
        return false;
    }
    if spec.hosts.is_none() && spec.ports.is_empty() {
        return true;
    }
    let mut ends = vec![s.local];
    if s.connected() {
        ends.push(s.remote);
    }
    ends.iter().any(|(ip, port)| {
        let host_ok = spec
            .hosts
            .as_ref()
            .is_none_or(|hs| hs.iter().any(|h| same_ip(*h, *ip)));
        let port_ok =
            spec.ports.is_empty() || spec.ports.iter().any(|(a, b)| *a <= *port && *port <= *b);
        host_ok && port_ok
    })
}

/// Applies the selection options and remembers which search items were
/// found, for the exit status.
#[derive(Debug)]
pub struct Selector<'a> {
    pub opts: &'a Opts,
    pub names: Vec<NameSel>,
    pub dirs: Vec<DirSel>,
    found: HashSet<String>,
}

impl<'a> Selector<'a> {
    pub fn new(opts: &'a Opts, names: Vec<NameSel>, dirs: Vec<DirSel>) -> Selector<'a> {
        Selector {
            opts,
            names,
            dirs,
            found: HashSet::new(),
        }
    }

    /// True when no selection option was given: everything is listed.
    pub fn list_all(&self) -> bool {
        let o = self.opts;
        o.pids.incl.is_empty()
            && o.uids.is_empty()
            && o.pgids.incl.is_empty()
            && o.cmds.is_empty()
            && o.fds.is_none()
            && o.inet.is_none()
            && !o.unix
            && self.names.is_empty()
            && self.dirs.is_empty()
            && o.link_below.is_none()
    }

    /// True when tasks (threads) are listed.
    pub fn want_tasks(&self) -> bool {
        match self.opts.tasks {
            Tasks::List => true,
            Tasks::Ignore => false,
            Tasks::Default => self.list_all(),
        }
    }

    /// True when a `^` exclusion drops the process.
    pub fn excluded(&self, p: &Process) -> bool {
        let o = self.opts;
        o.pids.excl.contains(&p.pid)
            || o.uids_excl.contains(&p.uid)
            || o.pgids.excl.contains(&p.pgid)
            || o.cmds_excl
                .iter()
                .any(|c| p.command.starts_with(c.as_str()))
    }

    /// Keeps the files of `p` that are selected. Returns None when none are.
    pub fn select(&mut self, mut p: Process) -> Option<Process> {
        if self.excluded(&p) {
            return None;
        }
        let o = self.opts;
        let mut proc_keys: Vec<(String, bool)> = Vec::new();
        let mut proc_crit: Vec<bool> = Vec::new();
        if !o.pids.incl.is_empty() {
            let m = o.pids.incl.contains(&p.pid);
            proc_crit.push(m);
            proc_keys.push((format!("p{}", p.pid), m));
        }
        if !o.uids.is_empty() {
            let m = o.uids.contains(&p.uid);
            proc_crit.push(m);
            proc_keys.push((format!("u{}", p.uid), m));
        }
        if !o.pgids.incl.is_empty() {
            let m = o.pgids.incl.contains(&p.pgid);
            proc_crit.push(m);
            proc_keys.push((format!("g{}", p.pgid), m));
        }
        if !o.cmds.is_empty() {
            let hits: Vec<&String> = o
                .cmds
                .iter()
                .filter(|c| p.command.starts_with(c.as_str()))
                .collect();
            proc_crit.push(!hits.is_empty());
            for c in hits {
                proc_keys.push((format!("c{c}"), true));
            }
        }
        let list_all = self.list_all();
        let files = std::mem::take(&mut p.files);
        let mut kept = Vec::new();
        for f in files {
            let mut crit = proc_crit.clone();
            let mut keys: Vec<String> = Vec::new();
            // A -d set selects like the other options, so with OR an
            // exclusion list still lets other selections through, as in
            // lsof.
            if let Some(set) = &o.fds {
                crit.push(set.contains(&f.fd.text(), f.fd.num()) != set.exclude);
            }
            if let Some(specs) = &o.inet {
                let mut m = false;
                if let Kind::Inet(s) = &f.kind
                    && state_ok(s, &o.states)
                {
                    if specs.is_empty() {
                        m = true;
                    }
                    for (i, spec) in specs.iter().enumerate() {
                        if inet_matches(s, spec) {
                            m = true;
                            keys.push(format!("i{i}"));
                        }
                    }
                }
                crit.push(m);
            }
            if o.unix {
                crit.push(matches!(f.kind, Kind::Unix(_)));
            }
            if !self.names.is_empty() || !self.dirs.is_empty() {
                let mut m = false;
                for (i, n) in self.names.iter().enumerate() {
                    if n.matches(&f) {
                        m = true;
                        keys.push(format!("n{i}"));
                    }
                }
                for (i, d) in self.dirs.iter().enumerate() {
                    if d.matches(&f) {
                        m = true;
                        keys.push(format!("d{i}"));
                    }
                }
                crit.push(m);
            }
            if let Some(n) = o.link_below {
                crit.push(f.nlink.is_some_and(|k| k < n) && f.fd.num().is_some());
            }
            let selected = if list_all {
                true
            } else if o.and {
                crit.iter().all(|c| *c)
            } else {
                crit.iter().any(|c| *c)
            };
            if selected {
                for (k, m) in &proc_keys {
                    if *m {
                        self.found.insert(k.clone());
                    }
                }
                self.found.extend(keys);
                kept.push(f);
            }
        }
        if kept.is_empty() {
            return None;
        }
        p.files = kept;
        Some(p)
    }

    /// Search items given on the command line that matched nothing.
    pub fn missing(&self) -> Vec<String> {
        let o = self.opts;
        let mut out = Vec::new();
        for pid in &o.pids.incl {
            if !self.found.contains(&format!("p{pid}")) {
                out.push(format!("PID {pid}"));
            }
        }
        for (uid, name) in o.uids.iter().zip(&o.users_text) {
            if !self.found.contains(&format!("u{uid}")) {
                out.push(format!("user {name}"));
            }
        }
        for g in &o.pgids.incl {
            if !self.found.contains(&format!("g{g}")) {
                out.push(format!("PGID {g}"));
            }
        }
        for c in &o.cmds {
            if !self.found.contains(&format!("c{c}")) {
                out.push(format!("command {c}"));
            }
        }
        if let Some(specs) = &o.inet {
            for (i, s) in specs.iter().enumerate() {
                if !self.found.contains(&format!("i{i}")) {
                    out.push(format!("Internet address {}", s.text));
                }
            }
        }
        for (i, n) in self.names.iter().enumerate() {
            if !self.found.contains(&format!("n{i}")) {
                out.push(format!("file {}", n.text));
            }
        }
        for (i, d) in self.dirs.iter().enumerate() {
            if !self.found.contains(&format!("d{i}")) {
                out.push(format!("directory {}", d.dir));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::Names;
    use crate::net::UnixSock;
    use crate::scan::Fd;

    fn opts(args: &[&str]) -> Opts {
        let names = Names::from_text("root:x:0:0::/:/bin/sh\n", "http 80/tcp\n", false, false);
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Opts::parse(&a, &names).unwrap()
    }

    fn file(fd: Fd, kind: Kind) -> File {
        File {
            fd,
            access: 'u',
            lock: ' ',
            ftype: "REG".into(),
            dev: Some(41),
            rdev: None,
            inode: Some(7),
            size: Some(0),
            offset: Some(0),
            nlink: Some(1),
            flags: None,
            name: "/tmp/a/b".into(),
            note: None,
            kind,
        }
    }

    fn tcp(local: &str, lport: u16, remote: &str, rport: u16, state: u8) -> InetSock {
        InetSock {
            proto: Proto::Tcp,
            v6: false,
            local: (local.parse().unwrap(), lport),
            remote: (remote.parse().unwrap(), rport),
            state,
            tx_queue: 0,
            rx_queue: 0,
        }
    }

    fn proc_with(pid: i32, uid: u32, files: Vec<File>) -> Process {
        Process {
            pid,
            tid: None,
            task_cmd: None,
            command: "sleep".into(),
            ppid: 1,
            pgid: pid,
            uid,
            files,
        }
    }

    #[test]
    fn everything_without_options() {
        let o = opts(&[]);
        let mut s = Selector::new(&o, vec![], vec![]);
        assert!(s.list_all() && s.want_tasks());
        let p = s.select(proc_with(5, 0, vec![file(Fd::Cwd, Kind::Path)]));
        assert!(p.is_some());
        assert!(s.missing().is_empty());
        assert!(s.select(proc_with(5, 0, vec![])).is_none());
    }

    #[test]
    fn or_and_and() {
        let net = file(
            Fd::Num(3),
            Kind::Inet(tcp("127.0.0.1", 80, "0.0.0.0", 0, 10)),
        );
        let reg = file(Fd::Num(4), Kind::Path);
        // OR: all of pid 5, and the network file of pid 6.
        let o = opts(&["-p", "5", "-i"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        assert!(!s.want_tasks());
        let p = s
            .select(proc_with(5, 0, vec![net.clone(), reg.clone()]))
            .unwrap();
        assert_eq!(p.files.len(), 2);
        let p = s
            .select(proc_with(6, 0, vec![net.clone(), reg.clone()]))
            .unwrap();
        assert_eq!(p.files.len(), 1);
        // AND: only the network file of pid 5.
        let o = opts(&["-a", "-p", "5", "-i"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s
            .select(proc_with(5, 0, vec![net.clone(), reg.clone()]))
            .unwrap();
        assert_eq!(p.files.len(), 1);
        assert!(s.select(proc_with(6, 0, vec![net, reg])).is_none());
        assert!(s.missing().is_empty());
    }

    #[test]
    fn exclusions_come_first() {
        let o = opts(&["-p", "^5", "-u", "^0"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        assert!(s.list_all());
        assert!(
            s.select(proc_with(5, 1000, vec![file(Fd::Cwd, Kind::Path)]))
                .is_none()
        );
        assert!(
            s.select(proc_with(6, 0, vec![file(Fd::Cwd, Kind::Path)]))
                .is_none()
        );
        assert!(
            s.select(proc_with(6, 1000, vec![file(Fd::Cwd, Kind::Path)]))
                .is_some()
        );
        let o = opts(&["-c", "^sl", "-g", "^9"]);
        let s = Selector::new(&o, vec![], vec![]);
        assert!(s.excluded(&proc_with(1, 0, vec![])));
        let mut p = proc_with(1, 0, vec![]);
        p.command = "bash".into();
        p.pgid = 9;
        assert!(s.excluded(&p));
    }

    #[test]
    fn fd_sets_select_and_exclude() {
        let files = vec![
            file(Fd::Cwd, Kind::Path),
            file(Fd::Num(0), Kind::Path),
            file(Fd::Num(3), Kind::Path),
        ];
        let o = opts(&["-a", "-p", "5", "-d", "0-2"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s.select(proc_with(5, 0, files.clone())).unwrap();
        assert_eq!(p.files.len(), 1);
        let o = opts(&["-d", "^cwd"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s.select(proc_with(5, 0, files.clone())).unwrap();
        assert_eq!(p.files.len(), 2);
        // ORed with -p, the exclusion does not hide files of that process.
        let o = opts(&["-p", "5", "-d", "^cwd"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s.select(proc_with(5, 0, files)).unwrap();
        assert_eq!(p.files.len(), 3);
    }

    #[test]
    fn missing_items_are_reported() {
        let o = opts(&[
            "-p", "5,6", "-u", "root", "-g", "8", "-c", "zz", "-i", ":80",
        ]);
        let mut s = Selector::new(&o, vec![], vec![]);
        s.select(proc_with(5, 1000, vec![file(Fd::Cwd, Kind::Path)]));
        let m = s.missing();
        assert_eq!(
            m,
            [
                "PID 6",
                "user root",
                "PGID 8",
                "command zz",
                "Internet address :80"
            ]
        );
    }

    #[test]
    fn inet_matching() {
        let listen = tcp("127.0.0.1", 8080, "0.0.0.0", 0, 10);
        let conn = tcp("10.0.0.2", 50000, "10.0.0.9", 80, 1);
        let spec = |t: &str| {
            crate::opts::parse_inet(t, &Names::from_text("", "http 80/tcp\n", false, false))
                .unwrap()
        };
        assert!(inet_matches(&listen, &spec("TCP")));
        assert!(!inet_matches(&listen, &spec("UDP")));
        assert!(inet_matches(&listen, &spec(":8080")));
        assert!(inet_matches(&listen, &spec("@127.0.0.1:8000-9000")));
        assert!(!inet_matches(&listen, &spec("@127.0.0.2")));
        assert!(inet_matches(&conn, &spec(":http")));
        assert!(inet_matches(&conn, &spec("@10.0.0.9:80")));
        assert!(!inet_matches(&conn, &spec("@10.0.0.9:50000")));
        assert!(inet_matches(&conn, &spec("4")));
        assert!(!inet_matches(&conn, &spec("6")));
        let mut v6 = listen.clone();
        v6.v6 = true;
        v6.local.0 = "::ffff:127.0.0.1".parse().unwrap();
        assert!(!inet_matches(&v6, &spec("4")));
        assert!(inet_matches(&v6, &spec("@127.0.0.1")));
    }

    #[test]
    fn state_lists() {
        let listen = tcp("127.0.0.1", 8080, "0.0.0.0", 0, 10);
        let est = tcp("127.0.0.1", 8080, "127.0.0.1", 9, 1);
        let mut udp = est.clone();
        udp.proto = Proto::Udp;
        let st = |t: &str| crate::opts::parse_state(t).unwrap();
        assert!(state_ok(&listen, &[]));
        assert!(state_ok(&listen, &[st("TCP:LISTEN")]));
        assert!(!state_ok(&est, &[st("TCP:LISTEN")]));
        assert!(!state_ok(&udp, &[st("TCP:LISTEN")]));
        assert!(!state_ok(&listen, &[st("TCP:^LISTEN")]));
        assert!(state_ok(&udp, &[st("TCP:^LISTEN")]));
        assert!(state_ok(&udp, &[st("UDP:ESTABLISHED")]));
        let mut lite = udp.clone();
        lite.proto = Proto::UdpLite;
        assert!(state_ok(&lite, &[st("UDP:ESTABLISHED")]));
        // -s without -i has no effect on the listing.
        let o = opts(&["-sTCP:LISTEN", "-p", "5"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s.select(proc_with(5, 0, vec![file(Fd::Num(3), Kind::Inet(est))]));
        assert!(p.is_some());
    }

    #[test]
    fn unix_and_links() {
        let unix = file(
            Fd::Num(3),
            Kind::Unix(UnixSock {
                addr: "0x1".into(),
                path: "/run/x.sock".into(),
                kind: "STREAM".into(),
                state: "LISTEN".into(),
            }),
        );
        let mut gone = file(Fd::Num(4), Kind::Path);
        gone.nlink = Some(0);
        let o = opts(&["-U"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s
            .select(proc_with(5, 0, vec![unix.clone(), gone.clone()]))
            .unwrap();
        assert_eq!(p.files.len(), 1);
        let o = opts(&["+L1"]);
        let mut s = Selector::new(&o, vec![], vec![]);
        let p = s.select(proc_with(5, 0, vec![unix.clone(), gone])).unwrap();
        assert_eq!(p.files[0].fd, Fd::Num(4));
        let n = NameSel {
            text: "/run/x.sock".into(),
            fs_dev: None,
            dev: 1,
            ino: 1,
            sock_path: Some("/run/x.sock".into()),
        };
        assert!(n.matches(&unix));
    }

    #[test]
    fn names_and_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "x").unwrap();
        let md = fs::metadata(&path).unwrap();
        let mut f = file(Fd::Num(3), Kind::Path);
        f.dev = Some(md.dev());
        f.inode = Some(md.ino());
        let canon = fs::canonicalize(&path).unwrap();
        f.name = canon.to_string_lossy().into_owned();
        let n = NameSel::new(path.to_str().unwrap(), &[]).unwrap();
        assert!(n.matches(&f));
        assert!(n.fs_dev.is_none());
        let mut other = f.clone();
        other.inode = Some(1);
        assert!(!n.matches(&other));
        let err = NameSel::new("/no/such/file", &[]).unwrap_err();
        assert_eq!(
            err,
            "status error on /no/such/file: No such file or directory"
        );
        // A mount point matches everything on its file system.
        let d = dir.path().to_str().unwrap();
        let canon_dir = fs::canonicalize(d).unwrap().to_string_lossy().into_owned();
        let m = NameSel::new(d, std::slice::from_ref(&canon_dir)).unwrap();
        assert!(m.matches(&other));

        let tree = DirSel::new(d, true).unwrap();
        let top = DirSel::new(d, false).unwrap();
        assert!(tree.matches(&f) && top.matches(&f));
        let mut deep = f.clone();
        deep.name = format!("{canon_dir}/sub/x");
        assert!(tree.matches(&deep) && !top.matches(&deep));
        let mut deleted = f.clone();
        deleted.name.push_str(" (deleted)");
        assert!(!tree.matches(&deleted));
        let mut same = f.clone();
        same.name = canon_dir.clone();
        assert!(top.matches(&same));
        let mut elsewhere = f.clone();
        elsewhere.name = "/elsewhere".into();
        assert!(!tree.matches(&elsewhere));
        assert!(DirSel::new("/no/such/dir", true).is_err());
        assert!(DirSel::new(path.to_str().unwrap(), true).is_err());
        assert!(!tree.matches(&file(Fd::Num(1), Kind::Pipe)));
    }

    #[test]
    fn mountinfo_points() {
        let text = "22 1 254:1 / / rw,relatime - ext4 /dev/root rw\n\
                    40 22 0:41 / /tmp rw - tmpfs tmpfs rw\n\
                    41 22 0:42 / /mnt/with\\040space rw - tmpfs tmpfs rw\n";
        assert_eq!(mount_points(text), ["/", "/tmp", "/mnt/with space"]);
        assert_eq!(unescape_octal("a\\134b"), "a\\b");
        assert_eq!(unescape_octal("end\\"), "end\\");
    }
}
