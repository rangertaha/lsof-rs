//! lsof's column, field (-F), terse (-t) and JSON output.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::names::Names;
use crate::net::{InetSock, Proto, tcp_state_name};
use crate::opts::Opts;
use crate::proc::dev_split;
use crate::scan::{File, Kind, Process};

/// Offsets up to this many decimal digits are printed as 0t<dec>, longer
/// ones as 0x<hex> (lsof's default for -o).
const OFFSET_DIGITS: usize = 8;

/// Escapes control characters the way lsof does: `\n`, `\t`, `^X`.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push('^');
                out.push(char::from_u32(c as u32 + 0x40).unwrap_or('?'));
            }
            '\x7f' => out.push_str("^?"),
            c => out.push(c),
        }
    }
    out
}

/// An offset as lsof prints it.
pub fn offset_text(off: u64) -> String {
    let dec = off.to_string();
    if dec.len() <= OFFSET_DIGITS {
        format!("0t{dec}")
    } else {
        format!("0x{off:x}")
    }
}

fn dev_text(dev: u64) -> String {
    let (maj, min) = dev_split(dev);
    format!("{maj},{min}")
}

/// True for files whose SIZE/OFF column shows the offset by default.
fn offset_type(f: &File) -> bool {
    f.is_socket() || matches!(f.ftype.as_str(), "CHR" | "BLK" | "FIFO")
}

/// The DEVICE column.
pub fn device(f: &File) -> String {
    match &f.kind {
        Kind::Error => String::new(),
        Kind::Inet(_) => f.inode.map(|i| i.to_string()).unwrap_or_default(),
        Kind::Unix(u) => u.addr.clone(),
        Kind::Netlink(_) | Kind::Packet(_) => String::new(),
        _ => f.rdev.or(f.dev).map(dev_text).unwrap_or_default(),
    }
}

/// The NODE column.
pub fn node(f: &File) -> String {
    match &f.kind {
        Kind::Error => String::new(),
        Kind::Inet(s) => s.proto.name().to_string(),
        _ => f.inode.map(|i| i.to_string()).unwrap_or_default(),
    }
}

/// The SIZE/OFF (or SIZE, or OFFSET) column.
pub fn size_off(f: &File, opts: &Opts) -> String {
    if f.kind == Kind::Error {
        return String::new();
    }
    let size = || {
        if offset_type(f) {
            String::new()
        } else {
            f.size.map(|s| s.to_string()).unwrap_or_default()
        }
    };
    let off = || {
        if f.fd.num().is_some() {
            f.offset.map(offset_text).unwrap_or_default()
        } else {
            String::new()
        }
    };
    if opts.offset {
        off()
    } else if opts.size {
        size()
    } else if f.fd.num().is_some() && offset_type(f) {
        off()
    } else {
        size()
    }
}

/// The header of the SIZE/OFF column.
pub fn size_off_title(opts: &Opts) -> &'static str {
    if opts.offset {
        "OFFSET"
    } else if opts.size {
        "SIZE"
    } else {
        "SIZE/OFF"
    }
}

fn endpoint(names: &Names, (ip, port): (std::net::IpAddr, u16), proto: Proto) -> String {
    format!("{}:{}", names.host(ip), names.port_name(port, proto))
}

/// Addresses of an Internet socket: `local[->remote]`.
pub fn inet_addrs(s: &InetSock, names: &Names) -> String {
    let mut out = endpoint(names, s.local, s.proto);
    if s.connected() {
        out.push_str("->");
        out.push_str(&endpoint(names, s.remote, s.proto));
    }
    out
}

/// The NAME column. `with_state` adds the TCP or unix socket state, as the
/// column does; field output keeps it for the T field.
pub fn name(f: &File, names: &Names, with_state: bool) -> String {
    let text = match &f.kind {
        Kind::Inet(s) => {
            let mut n = inet_addrs(s, names);
            if with_state {
                n.push(' ');
                if s.proto == Proto::Tcp {
                    let _ = write!(n, "({})", tcp_state_name(s.state));
                }
            }
            n
        }
        Kind::Unix(u) => {
            let mut n = String::new();
            if !u.path.is_empty() {
                n.push_str(&u.path);
                n.push(' ');
            }
            let _ = write!(n, "type={}", u.kind);
            if with_state {
                let _ = write!(n, " ({})", u.state);
            }
            n
        }
        _ => f.name.clone(),
    };
    escape(&text)
}

/// The command name cut to the COMMAND column width. Spaces are shown as
/// `\x20`, as lsof does, so the columns stay apart, and an escape that
/// does not fit is left out whole.
pub fn cut(s: &str, width: Option<usize>) -> String {
    let w = match width.unwrap_or(9) {
        0 => usize::MAX,
        w => w.max(7),
    };
    let mut out = String::new();
    for c in s.chars() {
        let piece = if c == ' ' {
            "\\x20".to_string()
        } else {
            escape(&c.to_string())
        };
        if out.chars().count() + piece.chars().count() > w {
            break;
        }
        out.push_str(&piece);
    }
    out
}

fn user(p: &Process, names: &Names, numeric: bool) -> String {
    if numeric {
        return p.uid.to_string();
    }
    names
        .user(p.uid)
        .map(str::to_string)
        .unwrap_or_else(|| p.uid.to_string())
}

/// Columns of one output line.
struct Row {
    cells: Vec<String>,
    fd: String,
    mode: String,
}

/// The listing in lsof's columns, with its header.
pub fn columns(procs: &[Process], names: &Names, opts: &Opts) -> String {
    let tasks = procs.iter().any(|p| p.tid.is_some());
    let mut titles: Vec<&str> = vec!["COMMAND", "PID"];
    if tasks {
        titles.extend(["TID", "TASKCMD"]);
    }
    if opts.show_ppid {
        titles.push("PPID");
    }
    if opts.show_pgid {
        titles.push("PGID");
    }
    titles.push("USER");
    let lead = titles.len();
    titles.extend(["TYPE", "DEVICE", size_off_title(opts)]);
    if opts.show_nlink {
        titles.push("NLINK");
    }
    titles.push("NODE");

    let mut rows = Vec::new();
    for p in procs {
        for f in &p.files {
            let mut cells = vec![cut(&p.command, opts.cmd_width), p.pid.to_string()];
            if tasks {
                cells.push(p.tid.map(|t| t.to_string()).unwrap_or_default());
                cells.push(
                    p.task_cmd
                        .as_deref()
                        .map(|c| cut(c, opts.cmd_width))
                        .unwrap_or_default(),
                );
            }
            if opts.show_ppid {
                cells.push(p.ppid.to_string());
            }
            if opts.show_pgid {
                cells.push(p.pgid.to_string());
            }
            cells.push(user(p, names, opts.numeric_uid));
            cells.push(f.ftype.clone());
            cells.push(device(f));
            cells.push(size_off(f, opts));
            if opts.show_nlink {
                cells.push(f.nlink.map(|n| n.to_string()).unwrap_or_default());
            }
            cells.push(node(f));
            let mut n = name(f, names, !opts.no_tcp_info);
            if let Some(note) = &f.note {
                let _ = write!(n, " ({note})");
            }
            cells.push(n);
            rows.push(Row {
                cells,
                fd: f.fd.text(),
                // A locked mapping shows as mem-r: the dash stands in for
                // the access mode it does not have.
                mode: match (f.access, f.lock) {
                    (' ', ' ') => "  ".to_string(),
                    (' ', l) => format!("-{l}"),
                    (a, l) => format!("{a}{l}"),
                },
            });
        }
    }

    let ncols = titles.len();
    let mut widths: Vec<usize> = titles.iter().map(|t| t.len()).collect();
    if opts.numeric_uid {
        // lsof leaves room for eight digits of UID.
        widths[lead - 1] = 8;
    }
    // The FD title is right-aligned with the descriptor numbers and sticks
    // out to the left when they are all one digit, as in lsof.
    let mut fd_width = 0;
    for r in &rows {
        for (w, c) in widths.iter_mut().zip(&r.cells[..ncols]) {
            *w = (*w).max(c.chars().count());
        }
        fd_width = fd_width.max(r.fd.len());
    }
    // Left-aligned: COMMAND and TASKCMD. Everything else is right-aligned.
    let left = |t: &str| t == "COMMAND" || t == "TASKCMD";
    let mut out = String::new();
    let mut line = |cells: &[String], fd: &str, mode: &str, name: &str| {
        let mut l = String::new();
        for (i, (c, w)) in cells.iter().zip(&widths).enumerate() {
            if i > 0 {
                l.push(' ');
            }
            if i == lead {
                let _ = write!(l, "{fd:>fd_width$}{mode} ");
            }
            let pad = w.saturating_sub(c.chars().count());
            if left(titles[i]) {
                l.push_str(c);
                l.extend(std::iter::repeat_n(' ', pad));
            } else {
                l.extend(std::iter::repeat_n(' ', pad));
                l.push_str(c);
            }
        }
        l.push(' ');
        l.push_str(name);
        out.push_str(&l);
        out.push('\n');
    };
    let heads: Vec<String> = titles.iter().map(|t| t.to_string()).collect();
    line(&heads, "FD", "  ", "NAME");
    for r in &rows {
        line(&r.cells[..ncols], &r.fd, &r.mode, &r.cells[ncols]);
    }
    out
}

/// The PIDs, one a line, for -t.
pub fn terse(procs: &[Process]) -> String {
    let mut out = String::new();
    let mut last = None;
    for p in procs {
        if last != Some(p.pid) {
            let _ = writeln!(out, "{}", p.pid);
            last = Some(p.pid);
        }
    }
    out
}

/// Field output for -F, with the fields in `set`.
pub fn fields(procs: &[Process], names: &Names, opts: &Opts, set: &str) -> String {
    let nul = set.contains('0');
    let term = if nul { '\0' } else { '\n' };
    let has = |c: char| set.contains(c);
    let mut out = String::new();
    let push = |out: &mut String, id: char, v: &str| {
        out.push(id);
        out.push_str(v);
        out.push(term);
    };
    for p in procs {
        push(&mut out, 'p', &p.pid.to_string());
        if let Some(tid) = p.tid {
            if has('K') {
                push(&mut out, 'K', &tid.to_string());
            }
            if has('M') {
                push(&mut out, 'M', &escape(p.task_cmd.as_deref().unwrap_or("")));
            }
        }
        if has('g') {
            push(&mut out, 'g', &p.pgid.to_string());
        }
        if has('R') {
            push(&mut out, 'R', &p.ppid.to_string());
        }
        if has('c') {
            push(&mut out, 'c', &escape(&p.command));
        }
        if has('u') {
            push(&mut out, 'u', &p.uid.to_string());
        }
        if has('L')
            && let Some(login) = names.user(p.uid)
        {
            push(&mut out, 'L', login);
        }
        if nul {
            out.push('\n');
        }
        for f in &p.files {
            if has('f') {
                push(&mut out, 'f', &f.fd.text());
            }
            if has('a') {
                push(&mut out, 'a', &f.access.to_string());
            }
            if has('l') {
                push(&mut out, 'l', &f.lock.to_string());
            }
            if has('t') {
                push(&mut out, 't', &f.ftype);
            }
            if has('G')
                && let Some(fl) = f.flags
            {
                push(&mut out, 'G', &format!("0x{fl:x};0x0"));
            }
            let socket_dev = matches!(f.kind, Kind::Inet(_) | Kind::Unix(_));
            if has('D')
                && !socket_dev
                && let Some(dev) = f.dev
            {
                push(&mut out, 'D', &format!("0x{dev:x}"));
            }
            if has('r')
                && let Some(rdev) = f.rdev
            {
                push(&mut out, 'r', &format!("0x{rdev:x}"));
            }
            if has('d') && socket_dev {
                push(&mut out, 'd', &device(f));
            }
            if has('s')
                && !offset_type(f)
                && let Some(size) = f.size
            {
                push(&mut out, 's', &size.to_string());
            }
            if has('o')
                && f.fd.num().is_some()
                && let Some(off) = f.offset
            {
                push(&mut out, 'o', &offset_text(off));
            }
            if has('i')
                && !matches!(f.kind, Kind::Inet(_))
                && let Some(ino) = f.inode
            {
                push(&mut out, 'i', &ino.to_string());
            }
            if has('k')
                && let Some(k) = f.nlink
            {
                push(&mut out, 'k', &k.to_string());
            }
            if has('P')
                && let Kind::Inet(s) = &f.kind
            {
                push(&mut out, 'P', s.proto.name());
            }
            if has('n') {
                push(&mut out, 'n', &name(f, names, false));
            }
            if has('T') && !opts.no_tcp_info {
                match &f.kind {
                    Kind::Inet(s) => {
                        if s.proto == Proto::Tcp {
                            push(&mut out, 'T', &format!("ST={}", tcp_state_name(s.state)));
                        }
                        push(&mut out, 'T', &format!("QR={}", s.rx_queue));
                        push(&mut out, 'T', &format!("QS={}", s.tx_queue));
                    }
                    Kind::Unix(u) => push(&mut out, 'T', &format!("ST={}", u.state)),
                    _ => {}
                }
            }
            if nul {
                out.push('\n');
            }
        }
    }
    out
}

fn ip_json(names: &Names, (ip, port): (std::net::IpAddr, u16), proto: Proto) -> Value {
    json!({
        "address": ip.to_string(),
        "port": port,
        "name": endpoint(names, (ip, port), proto),
    })
}

/// One file as JSON.
pub fn file_json(f: &File, names: &Names) -> Value {
    let opt_char = |c: char| {
        if c == ' ' {
            Value::Null
        } else {
            Value::String(c.to_string())
        }
    };
    let dev = device(f);
    let mut v = json!({
        "fd": f.fd.text(),
        "access": opt_char(f.access),
        "lock": opt_char(f.lock),
        "type": f.ftype,
        "device": if dev.is_empty() { Value::Null } else { Value::String(dev) },
        "size": if offset_type(f) { None } else { f.size },
        "offset": if f.fd.num().is_some() { f.offset } else { None },
        "links": f.nlink,
        "inode": f.inode,
        "name": name(f, names, false),
    });
    match &f.kind {
        Kind::Inet(s) => {
            v["protocol"] = json!(s.proto.name());
            v["local"] = ip_json(names, s.local, s.proto);
            if s.connected() {
                v["remote"] = ip_json(names, s.remote, s.proto);
            }
            if s.proto == Proto::Tcp {
                v["state"] = json!(tcp_state_name(s.state));
            }
        }
        Kind::Unix(u) => {
            v["path"] = if u.path.is_empty() {
                Value::Null
            } else {
                json!(u.path)
            };
            v["socket_type"] = json!(u.kind);
            v["state"] = json!(u.state);
        }
        Kind::Error => v["error"] = json!(true),
        _ => {}
    }
    v
}

/// The listing as a JSON document.
pub fn to_json(procs: &[Process], names: &Names) -> String {
    let list: Vec<Value> = procs
        .iter()
        .map(|p| {
            let mut v = json!({
                "command": p.command,
                "pid": p.pid,
                "ppid": p.ppid,
                "pgid": p.pgid,
                "uid": p.uid,
                "user": names.user(p.uid),
                "files": p.files.iter().map(|f| file_json(f, names)).collect::<Vec<_>>(),
            });
            if let Some(tid) = p.tid {
                v["tid"] = json!(tid);
                v["task_command"] = json!(p.task_cmd);
            }
            v
        })
        .collect();
    let mut s = serde_json::to_string_pretty(&json!({ "processes": list }))
        .expect("the listing serializes");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::UnixSock;
    use crate::proc::dev_make;
    use crate::scan::Fd;

    fn names() -> Names {
        Names::from_text(
            "user:x:1000:1000::/:/bin/sh\n",
            "http 80/tcp\ndomain 53/udp\n",
            false,
            true,
        )
    }

    fn opts(args: &[&str]) -> Opts {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Opts::parse(&a, &names()).unwrap()
    }

    fn file(fd: Fd, ftype: &str, kind: Kind, name: &str) -> File {
        File {
            fd,
            access: if fd.num().is_some() { 'r' } else { ' ' },
            lock: ' ',
            ftype: ftype.into(),
            dev: Some(dev_make(254, 1)),
            rdev: None,
            inode: Some(4242),
            size: Some(1234),
            offset: Some(7),
            nlink: Some(1),
            flags: Some(0o2100000),
            name: name.into(),
            note: None,
            kind,
        }
    }

    fn inet(proto: Proto, state: u8, connected: bool) -> InetSock {
        InetSock {
            proto,
            v6: false,
            local: ("127.0.0.1".parse().unwrap(), 80),
            remote: if connected {
                ("10.0.0.1".parse().unwrap(), 53)
            } else {
                ("0.0.0.0".parse().unwrap(), 0)
            },
            state,
            tx_queue: 1,
            rx_queue: 2,
        }
    }

    fn sample() -> Vec<Process> {
        let mut chr = file(Fd::Num(0), "CHR", Kind::Path, "/dev/null");
        chr.rdev = Some(dev_make(1, 3));
        let mut sock = file(
            Fd::Num(3),
            "IPv4",
            Kind::Inet(inet(Proto::Tcp, 10, false)),
            "",
        );
        sock.access = 'u';
        let mut unix = file(
            Fd::Num(10),
            "unix",
            Kind::Unix(UnixSock {
                addr: "0x00000000af474f2c".into(),
                path: "/run/x.sock".into(),
                kind: "STREAM".into(),
                state: "LISTEN".into(),
            }),
            "",
        );
        unix.access = 'u';
        unix.lock = 'W';
        vec![Process {
            pid: 42,
            tid: None,
            task_cmd: None,
            command: "a-long-command-name".into(),
            ppid: 1,
            pgid: 42,
            uid: 1000,
            files: vec![file(Fd::Cwd, "DIR", Kind::Path, "/tmp"), chr, sock, unix],
        }]
    }

    #[test]
    fn column_layout_matches_lsof() {
        let out = columns(&sample(), &names(), &opts(&[]));
        // The host name of 127.0.0.1 is not looked up with these Names.
        let expected = "\
COMMAND   PID USER  FD   TYPE             DEVICE SIZE/OFF NODE NAME
a-long-co  42 user cwd    DIR              254,1     1234 4242 /tmp
a-long-co  42 user   0r   CHR                1,3      0t7 4242 /dev/null
a-long-co  42 user   3u  IPv4               4242      0t7  TCP 127.0.0.1:http (LISTEN)
a-long-co  42 user  10uW unix 0x00000000af474f2c      0t7 4242 /run/x.sock type=STREAM (LISTEN)
";
        assert_eq!(out, expected);
    }

    #[test]
    fn optional_columns() {
        let mut procs = sample();
        procs[0].files.truncate(1);
        let mut mem = file(Fd::Mem, "REG", Kind::Path, "anon_inode:x");
        mem.lock = 'r';
        mem.note = Some("stat: No such file or directory".into());
        procs[0].files.push(mem);
        let mut task = procs[0].clone();
        task.tid = Some(43);
        task.task_cmd = Some("worker".into());
        procs.push(task);
        let out = columns(
            &procs,
            &names(),
            &opts(&["-g", "-R", "+L", "-l", "+c", "0"]),
        );
        let mut lines = out.lines();
        assert_eq!(
            lines.next().unwrap(),
            "COMMAND             PID TID TASKCMD PPID PGID     USER  FD   TYPE DEVICE SIZE/OFF NLINK NODE NAME"
        );
        assert_eq!(
            lines.next().unwrap(),
            "a-long-command-name  42                1   42     1000 cwd    DIR  254,1     1234     1 4242 /tmp"
        );
        assert_eq!(
            lines.next().unwrap(),
            "a-long-command-name  42                1   42     1000 mem-r  REG  254,1     1234     1 4242 anon_inode:x (stat: No such file or directory)"
        );
        assert_eq!(
            lines.next().unwrap(),
            "a-long-command-name  42  43 worker     1   42     1000 cwd    DIR  254,1     1234     1 4242 /tmp"
        );
    }

    #[test]
    fn size_and_offset_modes() {
        let p = sample();
        let chr = &p[0].files[1];
        let dir = &p[0].files[0];
        assert_eq!(size_off(chr, &opts(&[])), "0t7");
        assert_eq!(size_off(chr, &opts(&["-s"])), "");
        assert_eq!(size_off(dir, &opts(&["-s"])), "1234");
        assert_eq!(size_off(dir, &opts(&["-o"])), "");
        assert_eq!(size_off(chr, &opts(&["-o"])), "0t7");
        assert_eq!(size_off_title(&opts(&["-o"])), "OFFSET");
        assert_eq!(size_off_title(&opts(&["-s"])), "SIZE");
        assert_eq!(offset_text(99_999_999), "0t99999999");
        assert_eq!(offset_text(100_000_000), "0x5f5e100");
    }

    #[test]
    fn names_of_sockets() {
        let n = names();
        let udp = file(
            Fd::Num(4),
            "IPv4",
            Kind::Inet(inet(Proto::Udp, 1, true)),
            "",
        );
        assert_eq!(name(&udp, &n, true), "127.0.0.1:80->10.0.0.1:domain ");
        assert_eq!(name(&udp, &n, false), "127.0.0.1:80->10.0.0.1:domain");
        let anon = file(
            Fd::Num(5),
            "unix",
            Kind::Unix(UnixSock {
                addr: "0x1".into(),
                path: String::new(),
                kind: "DGRAM".into(),
                state: "UNCONNECTED".into(),
            }),
            "",
        );
        assert_eq!(name(&anon, &n, true), "type=DGRAM (UNCONNECTED)");
        let nl = file(
            Fd::Num(6),
            "netlink",
            Kind::Netlink("ROUTE".into()),
            "ROUTE",
        );
        assert_eq!(device(&nl), "");
        assert_eq!(node(&nl), "4242");
        let err = file(Fd::Cwd, "unknown", Kind::Error, "/proc/1/cwd (readlink: x)");
        assert_eq!(
            (device(&err), node(&err), size_off(&err, &opts(&[]))),
            (String::new(), String::new(), String::new())
        );
    }

    #[test]
    fn escapes_and_cuts() {
        assert_eq!(escape("a\nb\tc\x01d\x7f"), "a\\nb\\tc^Ad^?");
        assert_eq!(escape("cr\r"), "cr\\r");
        assert_eq!(cut("abcdefghijkl", None), "abcdefghi");
        assert_eq!(cut("abcdefghijkl", Some(3)), "abcdefg");
        assert_eq!(cut("abc", Some(0)), "abc");
        assert_eq!(cut("RDD Process", None), "RDD\\x20Pr");
        assert_eq!(cut("Isolated Web Co", None), "Isolated");
    }

    #[test]
    fn terse_pids_once() {
        let mut procs = sample();
        procs.push(procs[0].clone());
        let mut other = procs[0].clone();
        other.pid = 7;
        procs.push(other);
        assert_eq!(terse(&procs), "42\n7\n");
    }

    #[test]
    fn field_output() {
        let o = opts(&["-F"]);
        let out = fields(&sample(), &names(), &o, &o.field_set().unwrap());
        let expected = "p42\ng42\nR1\nca-long-command-name\nu1000\nLuser\n\
fcwd\na \nl \ntDIR\nG0x88000;0x0\nD0xfe01\ns1234\ni4242\nk1\nn/tmp\n\
f0\nar\nl \ntCHR\nG0x88000;0x0\nD0xfe01\no0t7\ni4242\nk1\nn/dev/null\n\
f3\nau\nl \ntIPv4\nG0x88000;0x0\nd4242\no0t7\nk1\nPTCP\nn127.0.0.1:http\nTST=LISTEN\nTQR=2\nTQS=1\n\
f10\nau\nlW\ntunix\nG0x88000;0x0\nd0x00000000af474f2c\no0t7\ni4242\nk1\nn/run/x.sock type=STREAM\nTST=LISTEN\n";
        assert_eq!(out, expected);
        let o = opts(&["-F0pn"]);
        let out = fields(&sample()[..1], &names(), &o, &o.field_set().unwrap());
        assert!(out.starts_with("p42\0\nn/tmp\0\nn/dev/null\0\n"), "{out:?}");
        let mut t = sample();
        t[0].tid = Some(43);
        t[0].task_cmd = Some("w".into());
        t[0].files.clear();
        let out = fields(&t, &names(), &o, "pKMr");
        assert_eq!(out, "p42\nK43\nMw\n");
    }

    #[test]
    fn json_document() {
        let mut procs = sample();
        procs[0].tid = Some(43);
        procs[0].task_cmd = Some("w".into());
        let mut udp = procs[0].files[2].clone();
        udp.kind = Kind::Inet(inet(Proto::Udp, 1, true));
        procs[0].files.push(udp);
        procs[0].files.push(file(
            Fd::Txt,
            "unknown",
            Kind::Error,
            "/proc/42/exe (readlink: x)",
        ));
        let v: Value = serde_json::from_str(&to_json(&procs, &names())).unwrap();
        let p = &v["processes"][0];
        assert_eq!(p["pid"], 42);
        assert_eq!(p["tid"], 43);
        assert_eq!(p["user"], "user");
        let files = p["files"].as_array().unwrap();
        assert_eq!(files[0]["fd"], "cwd");
        assert_eq!(files[0]["access"], Value::Null);
        assert_eq!(files[1]["device"], "1,3");
        assert_eq!(files[1]["size"], Value::Null);
        assert_eq!(files[2]["protocol"], "TCP");
        assert_eq!(files[2]["state"], "LISTEN");
        assert_eq!(files[2]["local"]["port"], 80);
        assert_eq!(files[3]["path"], "/run/x.sock");
        assert_eq!(files[3]["lock"], "W");
        assert_eq!(files[4]["remote"]["name"], "10.0.0.1:domain");
        assert_eq!(files[5]["error"], true);
    }
}
