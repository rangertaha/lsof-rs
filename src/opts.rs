//! lsof's command line: options start with `-` or `+`, may be grouped
//! (`-nPi`), and several take an optional value that must be attached
//! (`-iTCP`, `-sTCP:LISTEN`, `-Fpcn`) or can follow as the next word when it
//! looks like one.

use std::net::IpAddr;

use crate::names::{Names, resolve};
use crate::net::{Proto, is_tcp_state};

/// A comma-separated set of numbers, some excluded with `^`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdSet {
    pub incl: Vec<i32>,
    pub excl: Vec<i32>,
}

impl IdSet {
    fn add(&mut self, list: &str, opt: &str) -> Result<(), String> {
        for item in list.split(',').filter(|s| !s.is_empty()) {
            let (neg, num) = match item.strip_prefix('^') {
                Some(n) => (true, n),
                None => (false, item),
            };
            let n: i32 = num
                .parse()
                .map_err(|_| format!("illegal {opt} specification: {item}"))?;
            if neg {
                self.excl.push(n);
            } else {
                self.incl.push(n);
            }
        }
        Ok(())
    }
}

/// One member of a -d set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdItem {
    Name(String),
    Range(i32, i32),
}

/// The -d set: either all inclusions or all exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FdSet {
    pub items: Vec<FdItem>,
    pub exclude: bool,
}

impl FdSet {
    fn parse(list: &str) -> Result<FdSet, String> {
        let mut set = FdSet::default();
        let mut seen_incl = false;
        let mut seen_excl = false;
        for item in list.split(',').filter(|s| !s.is_empty()) {
            let (neg, body) = match item.strip_prefix('^') {
                Some(b) => (true, b),
                None => (false, item),
            };
            if neg {
                seen_excl = true;
            } else {
                seen_incl = true;
            }
            let fd = if let Some((a, b)) = body.split_once('-') {
                match (a.parse::<i32>(), b.parse::<i32>()) {
                    (Ok(a), Ok(b)) if a <= b => FdItem::Range(a, b),
                    _ => return Err(format!("invalid FD range: {item}")),
                }
            } else if let Ok(n) = body.parse::<i32>() {
                FdItem::Range(n, n)
            } else if body.is_empty() {
                return Err(format!("invalid FD: {item}"));
            } else {
                FdItem::Name(body.to_string())
            };
            set.items.push(fd);
        }
        if seen_incl && seen_excl {
            return Err(format!("-d: mixed exclusions and inclusions: {list}"));
        }
        set.exclude = seen_excl;
        Ok(set)
    }

    /// True when the set names this FD text (`cwd`, `3`, ...). `fd` stands
    /// for every numbered descriptor.
    pub fn contains(&self, text: &str, num: Option<i32>) -> bool {
        self.items.iter().any(|it| match it {
            FdItem::Range(a, b) => num.is_some_and(|n| *a <= n && n <= *b),
            FdItem::Name(n) if n == "fd" => num.is_some(),
            FdItem::Name(n) => n.eq_ignore_ascii_case(text),
        })
    }
}

/// One -i address: `[46][protocol][@host][:port,...]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InetSpec {
    pub text: String,
    pub version: Option<u8>,
    pub proto: Option<Proto>,
    pub hosts: Option<Vec<IpAddr>>,
    pub ports: Vec<(u16, u16)>,
}

/// One -s protocol and its states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSpec {
    pub proto: Proto,
    pub states: Vec<String>,
    pub exclude: bool,
}

/// How tasks (threads) are listed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Tasks {
    /// Listed in the list-everything case only, as lsof does.
    #[default]
    Default,
    /// -K: listed for every selected process.
    List,
    /// -Ki: never listed.
    Ignore,
}

/// Repeat mode (-r and +r).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeat {
    pub secs: u64,
    /// +r: stop once nothing is listed.
    pub until_empty: bool,
}

/// Field identifiers -F accepts.
pub const FIELD_CHARS: &str = "acdDfgGiKklLmMnoOpPrRsStTuz0";
/// Fields printed by -F without a list (lsof's default set).
pub const DEFAULT_FIELDS: &str = "pgRcuLKMfaltGDdsoikPnT";

/// The parsed command line.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub and: bool,
    pub pids: IdSet,
    pub pgids: IdSet,
    pub uids: Vec<u32>,
    pub uids_excl: Vec<u32>,
    pub users_text: Vec<String>,
    pub cmds: Vec<String>,
    pub cmds_excl: Vec<String>,
    pub fds: Option<FdSet>,
    /// -i given; the addresses (empty for "any Internet file").
    pub inet: Option<Vec<InetSpec>>,
    pub unix: bool,
    pub names: Vec<String>,
    /// +d and +D directories, with true for +D (whole tree).
    pub dirs: Vec<(String, bool)>,
    pub states: Vec<StateSpec>,
    /// +L N: files with fewer than N links.
    pub link_below: Option<u64>,
    pub show_nlink: bool,
    pub show_pgid: bool,
    pub show_ppid: bool,
    pub terse: bool,
    pub numeric_uid: bool,
    pub no_hosts: bool,
    pub no_ports: bool,
    pub size: bool,
    pub offset: bool,
    pub no_tcp_info: bool,
    pub fields: Option<String>,
    pub tasks: Tasks,
    pub repeat: Option<Repeat>,
    pub no_warnings: bool,
    pub cmd_width: Option<usize>,
    pub json: bool,
    pub help: bool,
    pub version: bool,
    pub man: bool,
    pub completions: Option<String>,
}

fn looks_like_inet(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    s.starts_with(['4', '6', '@', ':']) || l.starts_with("tcp") || l.starts_with("udp")
}

fn looks_like_state(s: &str) -> bool {
    s.split_once(':')
        .is_some_and(|(p, _)| p.eq_ignore_ascii_case("tcp") || p.eq_ignore_ascii_case("udp"))
}

fn is_id_list(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c == '^')
}

/// Parses an -i address.
pub fn parse_inet(spec: &str, names: &Names) -> Result<InetSpec, String> {
    let err = |why: &str| format!("{why} in: -i {spec}");
    let mut out = InetSpec {
        text: spec.to_string(),
        ..InetSpec::default()
    };
    let mut s = spec;
    if let Some(r) = s.strip_prefix('4') {
        out.version = Some(4);
        s = r;
    } else if let Some(r) = s.strip_prefix('6') {
        out.version = Some(6);
        s = r;
    }
    let upper = s.to_ascii_uppercase();
    for (name, proto) in [
        ("UDPLITE", Proto::UdpLite),
        ("TCP", Proto::Tcp),
        ("UDP", Proto::Udp),
    ] {
        if upper.starts_with(name) {
            out.proto = Some(proto);
            s = &s[name.len()..];
            break;
        }
    }
    if let Some(r) = s.strip_prefix('@') {
        let (host, rest) = if let Some(r6) = r.strip_prefix('[') {
            let end = r6.find(']').ok_or_else(|| err("missing ]"))?;
            (&r6[..end], &r6[end + 1..])
        } else {
            match r.find(':') {
                Some(i) => (&r[..i], &r[i..]),
                None => (r, ""),
            }
        };
        if host.is_empty() {
            return Err(err("missing host"));
        }
        let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => resolve(host),
        };
        let addrs: Vec<IpAddr> = addrs
            .into_iter()
            .filter(|a| match out.version {
                Some(4) => a.is_ipv4(),
                Some(6) => a.is_ipv6(),
                _ => true,
            })
            .collect();
        if addrs.is_empty() {
            return Err(err(&format!("unknown host name ({host})")));
        }
        out.hosts = Some(addrs);
        s = rest;
    }
    if let Some(r) = s.strip_prefix(':') {
        for item in r.split(',') {
            let range = if let Some((a, b)) = item.split_once('-') {
                match (a.parse::<u16>(), b.parse::<u16>()) {
                    (Ok(a), Ok(b)) if a <= b => (a, b),
                    _ => return Err(err(&format!("bad port range {item}"))),
                }
            } else if let Ok(p) = item.parse::<u16>() {
                (p, p)
            } else {
                let p = names.port(item, out.proto).ok_or_else(|| {
                    let proto = out.proto.map_or("tcp", Proto::service_proto);
                    err(&format!("unknown service {item} for {proto}"))
                })?;
                (p, p)
            };
            out.ports.push(range);
        }
        s = "";
    }
    if !s.is_empty() {
        return Err(err("unknown protocol or bad address"));
    }
    Ok(out)
}

/// Parses an -s protocol:state list.
pub fn parse_state(spec: &str) -> Result<StateSpec, String> {
    let (proto, list) = spec
        .split_once(':')
        .ok_or_else(|| format!("missing protocol state names: {spec}"))?;
    let proto = match proto.to_ascii_uppercase().as_str() {
        "TCP" => Proto::Tcp,
        "UDP" => Proto::Udp,
        _ => return Err(format!("unsupported protocol name: {proto}")),
    };
    let mut states = Vec::new();
    let mut incl = false;
    let mut excl = false;
    for item in list.split(',').filter(|s| !s.is_empty()) {
        let name = match item.strip_prefix('^') {
            Some(n) => {
                excl = true;
                n
            }
            None => {
                incl = true;
                item
            }
        };
        if !is_tcp_state(name) {
            return Err(format!("unknown state name: {name} in: -s {spec}"));
        }
        states.push(name.to_ascii_uppercase());
    }
    if states.is_empty() {
        return Err(format!("no state names in: -s {spec}"));
    }
    if incl && excl {
        return Err(format!(
            "mixed state inclusions and exclusions in: -s {spec}"
        ));
    }
    Ok(StateSpec {
        proto,
        states,
        exclude: excl,
    })
}

impl Opts {
    /// Parses the arguments (without the program name).
    pub fn parse(args: &[String], names: &Names) -> Result<Opts, String> {
        let mut o = Opts::default();
        let mut i = 0;
        let mut users: Vec<String> = Vec::new();
        let mut inet: Vec<InetSpec> = Vec::new();
        let mut any_inet = false;
        while i < args.len() {
            let arg = &args[i];
            i += 1;
            if arg == "--" {
                o.names.extend(args[i..].iter().cloned());
                break;
            }
            if let Some(long) = arg.strip_prefix("--") {
                let (key, val) = match long.split_once('=') {
                    Some((k, v)) => (k, Some(v.to_string())),
                    None => (long, None),
                };
                match key {
                    "json" => o.json = true,
                    "help" => o.help = true,
                    "version" => o.version = true,
                    "man" => o.man = true,
                    "completions" => {
                        let v = match val {
                            Some(v) => v,
                            None if i < args.len() => {
                                i += 1;
                                args[i - 1].clone()
                            }
                            None => return Err("--completions needs a shell name".into()),
                        };
                        o.completions = Some(v);
                    }
                    _ => return Err(format!("unknown option: {arg}")),
                }
                continue;
            }
            let plus = arg.starts_with('+');
            if !(plus || arg.starts_with('-')) || arg.len() < 2 {
                // As in lsof, options end at the first name.
                o.names.extend(args[i - 1..].iter().cloned());
                break;
            }
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                j += 1;
                let rest: String = chars[j..].iter().collect();
                let opt = format!("{}{c}", if plus { '+' } else { '-' });
                // Value that must be given, attached or as the next word.
                let mut required = |j: &mut usize| -> Result<String, String> {
                    if !rest.is_empty() {
                        *j = chars.len();
                        Ok(rest.clone())
                    } else if i < args.len() {
                        i += 1;
                        Ok(args[i - 1].clone())
                    } else {
                        Err(format!("no value given for {opt}"))
                    }
                };
                match (plus, c) {
                    (_, 'a') => o.and = true,
                    (_, 'b') | (_, 'C') | (_, 'O') | (_, 'V') | (_, 'M') => {}
                    (false, 'c') => {
                        for c in required(&mut j)?.split(',').filter(|s| !s.is_empty()) {
                            if c.len() > 1 && c.starts_with('/') && c.ends_with('/') {
                                return Err(format!(
                                    "regular expressions in -c are not supported: {c}"
                                ));
                            }
                            match c.strip_prefix('^') {
                                Some(x) => o.cmds_excl.push(x.to_string()),
                                None => o.cmds.push(c.to_string()),
                            }
                        }
                    }
                    (true, 'c') => {
                        let w = required(&mut j)?;
                        let w: usize = w.parse().map_err(|_| format!("bad +c width: {w}"))?;
                        o.cmd_width = Some(w);
                    }
                    (false, 'd') => o.fds = Some(FdSet::parse(&required(&mut j)?)?),
                    (true, 'd') => o.dirs.push((required(&mut j)?, false)),
                    (true, 'D') => o.dirs.push((required(&mut j)?, true)),
                    (_, 'g') => {
                        o.show_pgid = true;
                        if is_id_list(&rest) {
                            o.pgids.add(&rest, "PGID")?;
                            j = chars.len();
                        } else if rest.is_empty() && i < args.len() && is_id_list(&args[i]) {
                            o.pgids.add(&args[i], "PGID")?;
                            i += 1;
                        }
                    }
                    (_, 'h') | (_, '?') => o.help = true,
                    (_, 'i') => {
                        any_inet = true;
                        let spec = if !rest.is_empty() {
                            j = chars.len();
                            Some(rest.clone())
                        } else if i < args.len() && looks_like_inet(&args[i]) {
                            i += 1;
                            Some(args[i - 1].clone())
                        } else {
                            None
                        };
                        if let Some(spec) = spec {
                            inet.push(parse_inet(&spec, names)?);
                        }
                    }
                    (_, 'K') => {
                        if rest.starts_with('i') {
                            o.tasks = Tasks::Ignore;
                            j += 1;
                        } else {
                            o.tasks = Tasks::List;
                        }
                    }
                    (_, 'l') => o.numeric_uid = true,
                    (_, 'L') => {
                        o.show_nlink = plus;
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        j += digits.len();
                        if plus && let Ok(n) = digits.parse::<u64>() {
                            o.link_below = (n > 0).then_some(n);
                        }
                    }
                    (_, 'n') => o.no_hosts = true,
                    (_, 'o') => {
                        o.offset = true;
                        j += rest.chars().take_while(char::is_ascii_digit).count();
                    }
                    (_, 'P') => o.no_ports = true,
                    (_, 'p') => o.pids.add(&required(&mut j)?, "PID")?,
                    (_, 'R') => o.show_ppid = true,
                    (_, 'r') => {
                        let mut secs = 15;
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        if !digits.is_empty() {
                            secs = digits.parse().unwrap_or(15);
                            j += digits.len();
                        } else if rest.is_empty()
                            && i < args.len()
                            && !args[i].is_empty()
                            && args[i].chars().all(|c| c.is_ascii_digit())
                        {
                            secs = args[i].parse().unwrap_or(15);
                            i += 1;
                        }
                        o.repeat = Some(Repeat {
                            secs: secs.max(1),
                            until_empty: plus,
                        });
                    }
                    (_, 's') => {
                        let spec = if !rest.is_empty() {
                            j = chars.len();
                            Some(rest.clone())
                        } else if i < args.len() && looks_like_state(&args[i]) {
                            i += 1;
                            Some(args[i - 1].clone())
                        } else {
                            None
                        };
                        match spec {
                            Some(s) => o.states.push(parse_state(&s)?),
                            None => o.size = true,
                        }
                    }
                    (_, 'S') => j += rest.chars().take_while(char::is_ascii_digit).count(),
                    (_, 'T') => {
                        o.no_tcp_info = true;
                        j += rest.chars().take_while(|c| "fqs".contains(*c)).count();
                    }
                    (_, 't') => o.terse = true,
                    (_, 'U') => o.unix = true,
                    (_, 'u') => {
                        for u in required(&mut j)?.split(',').filter(|s| !s.is_empty()) {
                            users.push(u.to_string());
                        }
                    }
                    (_, 'v') => o.version = true,
                    (_, 'w') => o.no_warnings = !plus,
                    (_, 'x') => j += rest.chars().take_while(|c| "fl".contains(*c)).count(),
                    (false, 'F') => {
                        let f = if !rest.is_empty() {
                            j = chars.len();
                            rest.clone()
                        } else if i < args.len()
                            && !args[i].is_empty()
                            && args[i].chars().all(|c| FIELD_CHARS.contains(c))
                        {
                            i += 1;
                            args[i - 1].clone()
                        } else {
                            String::new()
                        };
                        if let Some(bad) = f.chars().find(|c| !FIELD_CHARS.contains(*c)) {
                            return Err(format!("unknown field: {bad}"));
                        }
                        o.fields = Some(f);
                    }
                    _ => return Err(format!("unsupported option: {opt}")),
                }
            }
        }
        for u in &users {
            let (neg, name) = match u.strip_prefix('^') {
                Some(n) => (true, n),
                None => (false, u.as_str()),
            };
            let uid = match name.parse::<u32>() {
                Ok(n) => n,
                Err(_) => names
                    .uid(name)
                    .ok_or_else(|| format!("can't get UID for {name}"))?,
            };
            if neg {
                o.uids_excl.push(uid);
            } else {
                o.uids.push(uid);
                o.users_text.push(name.to_string());
            }
        }
        if any_inet {
            o.inet = Some(inet);
        }
        Ok(o)
    }

    /// The fields -F prints: lsof's default set when none were named, and
    /// always the PID.
    pub fn field_set(&self) -> Option<String> {
        let f = self.fields.as_ref()?;
        let mut set = if f.chars().all(|c| c == '0') {
            format!("{DEFAULT_FIELDS}{f}")
        } else {
            f.clone()
        };
        if !set.contains('p') {
            set.insert(0, 'p');
        }
        Some(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Names {
        Names::from_text(
            "root:x:0:0::/:/bin/sh\nuser:x:1000:1000::/:/bin/sh\n",
            "ssh 22/tcp\nhttp 80/tcp\ndomain 53/udp\n",
            false,
            false,
        )
    }

    fn parse(args: &[&str]) -> Result<Opts, String> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Opts::parse(&a, &names())
    }

    #[test]
    fn grouped_flags() {
        let o = parse(&["-nPlt"]).unwrap();
        assert!(o.no_hosts && o.no_ports && o.numeric_uid && o.terse);
        let o = parse(&["-aUw", "+w"]).unwrap();
        assert!(o.and && o.unix && !o.no_warnings);
    }

    #[test]
    fn pid_and_pgid_lists() {
        let o = parse(&["-p", "1,^2", "-p3"]).unwrap();
        assert_eq!(o.pids.incl, [1, 3]);
        assert_eq!(o.pids.excl, [2]);
        assert!(parse(&["-p", "abc"]).is_err());
        assert!(parse(&["-p"]).is_err());
        let o = parse(&["-g"]).unwrap();
        assert!(o.show_pgid && o.pgids.incl.is_empty());
        let o = parse(&["-g", "5,^6"]).unwrap();
        assert_eq!(
            (o.pgids.incl.clone(), o.pgids.excl.clone()),
            (vec![5], vec![6])
        );
        let o = parse(&["-g7", "/tmp"]).unwrap();
        assert_eq!(o.pgids.incl, [7]);
        assert_eq!(o.names, ["/tmp"]);
    }

    #[test]
    fn users_by_name_and_number() {
        let o = parse(&["-u", "root,^user,42"]).unwrap();
        assert_eq!(o.uids, [0, 42]);
        assert_eq!(o.uids_excl, [1000]);
        assert_eq!(
            parse(&["-u", "nosuch"]).unwrap_err(),
            "can't get UID for nosuch"
        );
    }

    #[test]
    fn commands() {
        let o = parse(&["-c", "ssh", "-c^bash,zsh"]).unwrap();
        assert_eq!(o.cmds, ["ssh", "zsh"]);
        assert_eq!(o.cmds_excl, ["bash"]);
        assert!(parse(&["-c", "/re/"]).is_err());
        let o = parse(&["+c", "0"]).unwrap();
        assert_eq!(o.cmd_width, Some(0));
        assert!(parse(&["+c", "x"]).is_err());
    }

    #[test]
    fn fd_sets() {
        let o = parse(&["-d", "cwd,0-2,5"]).unwrap();
        let s = o.fds.unwrap();
        assert!(!s.exclude);
        assert!(s.contains("cwd", None));
        assert!(s.contains("1", Some(1)));
        assert!(s.contains("5", Some(5)));
        assert!(!s.contains("4", Some(4)));
        assert!(!s.contains("txt", None));
        let s = parse(&["-d^0-2"]).unwrap().fds.unwrap();
        assert!(s.exclude && s.contains("2", Some(2)));
        let s = parse(&["-d", "fd"]).unwrap().fds.unwrap();
        assert!(s.contains("9", Some(9)) && !s.contains("cwd", None));
        assert!(parse(&["-d", "1,^2"]).is_err());
        assert!(parse(&["-d", "5-2"]).is_err());
        assert!(parse(&["-d", "^"]).is_err());
    }

    #[test]
    fn inet_specs() {
        let o = parse(&["-i"]).unwrap();
        assert_eq!(o.inet, Some(vec![]));
        let o = parse(&["-i", "TCP:22", "-i4udp"]).unwrap();
        let i = o.inet.unwrap();
        assert_eq!(i[0].proto, Some(Proto::Tcp));
        assert_eq!(i[0].ports, [(22, 22)]);
        assert_eq!(i[1].version, Some(4));
        assert_eq!(i[1].proto, Some(Proto::Udp));
        let s = parse_inet("6tcp@[::1]:http,1000-2000", &names()).unwrap();
        assert_eq!(s.version, Some(6));
        assert_eq!(s.hosts, Some(vec!["::1".parse().unwrap()]));
        assert_eq!(s.ports, [(80, 80), (1000, 2000)]);
        let s = parse_inet("@127.0.0.1", &names()).unwrap();
        assert_eq!(s.hosts, Some(vec!["127.0.0.1".parse().unwrap()]));
        let s = parse_inet("UDPLITE", &names()).unwrap();
        assert_eq!(s.proto, Some(Proto::UdpLite));
        assert!(parse_inet("tcp:nosuchservice", &names()).is_err());
        assert!(parse_inet("tcp:9-1", &names()).is_err());
        assert!(parse_inet("sctp", &names()).is_err());
        assert!(parse_inet("@", &names()).is_err());
        assert!(parse_inet("@[::1", &names()).is_err());
        assert!(parse_inet("4@[::1]", &names()).is_err());
        assert!(parse_inet("@no-such-host.invalid", &names()).is_err());
        // A file name after -i is not taken as an address.
        let o = parse(&["-i", "/tmp"]).unwrap();
        assert_eq!(o.names, ["/tmp"]);
    }

    #[test]
    fn state_filters_and_size() {
        let o = parse(&["-sTCP:LISTEN,established"]).unwrap();
        assert_eq!(o.states[0].states, ["LISTEN", "ESTABLISHED"]);
        assert!(!o.size);
        let o = parse(&["-s", "tcp:^LISTEN"]).unwrap();
        assert!(o.states[0].exclude);
        let o = parse(&["-s", "/tmp"]).unwrap();
        assert!(o.size && o.states.is_empty());
        assert!(parse(&["-sTCP:BOGUS"]).is_err());
        assert!(parse(&["-sTCP:LISTEN,^CLOSE"]).is_err());
        assert!(parse(&["-sSCTP:LISTEN"]).is_err());
        assert!(parse(&["-sTCP"]).is_err());
        assert!(parse(&["-sTCP:"]).is_err());
    }

    #[test]
    fn fields_and_output_modes() {
        let o = parse(&["-Fpcn"]).unwrap();
        assert_eq!(o.field_set().unwrap(), "pcn");
        let o = parse(&["-F", "cn"]).unwrap();
        assert_eq!(o.field_set().unwrap(), "pcn");
        let o = parse(&["-F"]).unwrap();
        assert_eq!(o.field_set().unwrap(), DEFAULT_FIELDS);
        let o = parse(&["-F0"]).unwrap();
        assert!(o.field_set().unwrap().ends_with('0'));
        assert!(parse(&["-Fq"]).is_err());
        assert!(parse(&[]).unwrap().field_set().is_none());
        let o = parse(&["-o", "-T", "-R", "+L1", "-x", "-S", "-b"]).unwrap();
        assert!(o.offset && o.no_tcp_info && o.show_ppid && o.show_nlink);
        assert_eq!(o.link_below, Some(1));
        let o = parse(&["+L"]).unwrap();
        assert!(o.show_nlink && o.link_below.is_none());
    }

    #[test]
    fn tasks_and_repeat() {
        assert_eq!(parse(&["-K"]).unwrap().tasks, Tasks::List);
        assert_eq!(parse(&["-Ki"]).unwrap().tasks, Tasks::Ignore);
        assert_eq!(parse(&[]).unwrap().tasks, Tasks::Default);
        let r = parse(&["-r"]).unwrap().repeat.unwrap();
        assert_eq!((r.secs, r.until_empty), (15, false));
        let r = parse(&["+r", "2"]).unwrap().repeat.unwrap();
        assert_eq!((r.secs, r.until_empty), (2, true));
        let r = parse(&["-r1"]).unwrap().repeat.unwrap();
        assert_eq!(r.secs, 1);
    }

    #[test]
    fn dirs_names_and_long_options() {
        let o = parse(&["+D", "/tmp", "+d/var", "file", "-p", "1"]).unwrap();
        assert_eq!(
            o.dirs,
            [("/tmp".to_string(), true), ("/var".to_string(), false)]
        );
        assert_eq!(o.names, ["file", "-p", "1"]);
        assert!(o.pids.incl.is_empty());
        let o = parse(&["--", "-p"]).unwrap();
        assert_eq!(o.names, ["-p"]);
        let o = parse(&["--json", "--help", "--version", "-h", "-v"]).unwrap();
        assert!(o.json && o.help && o.version);
        let o = parse(&["--man", "--completions=bash"]).unwrap();
        assert!(o.man);
        assert_eq!(o.completions.as_deref(), Some("bash"));
        let o = parse(&["--completions", "zsh"]).unwrap();
        assert_eq!(o.completions.as_deref(), Some("zsh"));
        assert!(parse(&["--completions"]).is_err());
        assert!(parse(&["--bogus"]).is_err());
        assert!(parse(&["-Q"]).is_err());
        assert_eq!(parse(&["-"]).unwrap().names, ["-"]);
    }
}
