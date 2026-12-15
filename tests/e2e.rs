//! End-to-end tests: runs lsof-rs against a child process that holds known
//! files and checks that they are found with the right TYPE and NAME.

mod common;

use std::fs;
use std::process::{Command, Output};

use assert_cmd::cargo::cargo_bin;
use common::Holder;
use serde_json::Value;

#[test]
fn holder() {
    common::holder_body();
}

fn lsof(args: &[&str]) -> Output {
    Command::new(cargo_bin("lsof-rs"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(args: &[&str]) -> String {
    String::from_utf8(lsof(args).stdout).unwrap()
}

/// Rows of the column output, split into words, without the header.
fn rows(args: &[&str]) -> Vec<Vec<String>> {
    stdout(args)
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().map(str::to_string).collect())
        .collect()
}

/// The row whose NAME contains `name`.
fn row_named(rows: &[Vec<String>], name: &str) -> Vec<String> {
    rows.iter()
        .find(|r| r.join(" ").contains(name))
        .unwrap_or_else(|| panic!("no row for {name} in {rows:#?}"))
        .clone()
}

#[test]
fn finds_a_regular_file() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let rows = rows(&["-p", &pid]);
    let r = row_named(&rows, &h.path("held.txt"));
    assert_eq!(r[1], pid);
    assert!(r[3].ends_with('r'), "{r:?}");
    assert_eq!(r[4], "REG");
    assert_eq!(r[6], "512", "size of the file: {r:?}");
    // The cwd, root directory and program come first.
    assert_eq!(rows[0][3], "cwd");
    assert_eq!(rows[1][3], "rtd");
    assert_eq!(rows[2][3], "txt");
    assert!(rows.iter().any(|r| r[3] == "mem"));
}

#[test]
fn finds_tcp_and_udp_sockets() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let rows = rows(&["-n", "-P", "-a", "-p", &pid, "-i"]);
    let listen = row_named(&rows, &format!("127.0.0.1:{} (LISTEN)", h.port));
    assert_eq!(listen[4], "IPv4");
    assert_eq!(listen[7], "TCP");
    assert!(listen[3].ends_with('u'));
    let est: Vec<&Vec<String>> = rows
        .iter()
        .filter(|r| r.join(" ").contains("(ESTABLISHED)"))
        .collect();
    assert_eq!(est.len(), 2, "both ends of the connection: {rows:?}");
    assert!(
        est.iter()
            .any(|r| r[8].ends_with(&format!("->127.0.0.1:{}", h.port)))
    );
    let udp = row_named(&rows, &format!("127.0.0.1:{}", h.udp_port));
    assert_eq!(udp[7], "UDP");
    if h.port6 != 0 {
        let v6 = row_named(&rows, &format!("[::1]:{} (LISTEN)", h.port6));
        assert_eq!(v6[4], "IPv6");
    }
}

#[test]
fn filters_by_port_protocol_and_state() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let port = format!(":{}", h.port);
    let rows = rows(&["-n", "-P", "-a", "-p", &pid, "-i", &port]);
    assert_eq!(rows.len(), 3, "listener and both connection ends: {rows:?}");
    let rows = self::rows(&["-a", "-p", &pid, "-iTCP", "-sTCP:LISTEN"]);
    assert!(rows.iter().all(|r| r.join(" ").ends_with("(LISTEN)")));
    assert!(!rows.is_empty());
    let rows = self::rows(&["-a", "-p", &pid, "-iUDP"]);
    assert_eq!(rows.len(), 1);
    let rows = self::rows(&["-a", "-p", &pid, "-i4", "-n"]);
    assert!(rows.iter().all(|r| r[4] == "IPv4"));
    let rows = self::rows(&["-a", "-p", &pid, "-i", "@127.0.0.1", "-n"]);
    assert_eq!(rows.len(), 4);
    let out = lsof(&["-a", "-p", &pid, "-i", ":1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn finds_unix_sockets_and_pipes() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let rows = rows(&["-a", "-p", &pid, "-U"]);
    let r = row_named(&rows, &h.path("s.sock"));
    assert_eq!(r[4], "unix");
    assert!(r[5].starts_with("0x"));
    assert!(r.join(" ").ends_with("type=STREAM (LISTEN)"));
    // The socket file named on the command line.
    let rows = self::rows(&["-a", "-p", &pid, &h.path("s.sock")]);
    assert_eq!(rows.len(), 1);

    let all = self::rows(&["-p", &pid]);
    let pipes: Vec<&Vec<String>> = all
        .iter()
        .filter(|r| r[4] == "FIFO" && r[8] == "pipe")
        .collect();
    assert!(pipes.len() >= 2, "{all:?}");
    assert!(pipes.iter().any(|r| r[3].ends_with('r')));
    assert!(pipes.iter().any(|r| r[3].ends_with('w')));
}

#[test]
fn finds_deleted_files() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let rows = rows(&["-a", "-p", &pid, "+L1"]);
    let r = row_named(&rows, "gone.txt (deleted)");
    assert_eq!(r[4], "REG");
    assert_eq!(r[7], "0", "NLINK: {r:?}");
}

#[test]
fn names_and_directories() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let held = h.path("held.txt");
    assert_eq!(stdout(&["-t", &held]).trim(), pid);
    let dir = h.path("");
    let dir = dir.trim_end_matches('/');
    let rows = rows(&["-a", "-p", &pid, "+D", dir]);
    assert!(rows.iter().any(|r| r.join(" ").contains("held.txt")));
    assert!(rows.iter().any(|r| r.join(" ").contains("s.sock")));
    assert!(!rows.iter().any(|r| r.join(" ").contains("gone.txt")));
    let top = self::rows(&["-a", "-p", &pid, "+d", dir]);
    assert_eq!(top.len(), rows.len());
    let out = lsof(&["/no/such/file"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("status error on /no/such/file: No such file or directory")
    );
    let out = lsof(&["+D", "/no/such/dir", "-p", &pid]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn process_selections() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after = &stat[stat.rfind(')').unwrap() + 2..];
    let pgid = after.split(' ').nth(2).unwrap().to_string();
    let comm = &stat[stat.find('(').unwrap() + 1..stat.rfind(')').unwrap()];
    let uid = fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Uid:")
                .map(|v| v.split_whitespace().next().unwrap().to_string())
        })
        .unwrap();

    let t = stdout(&[
        "-t",
        "-a",
        "-p",
        &pid,
        "-g",
        &pgid,
        "-u",
        &uid,
        "-c",
        &comm[..3],
    ]);
    assert_eq!(t.trim(), pid);
    let t = stdout(&["-t", "-a", "-p", &pid, "-c", "^zzz-not-this"]);
    assert_eq!(t.trim(), pid);
    let t = stdout(&["-t", "-a", "-p", &format!("{pid},^{pid}"), "-u", &uid]);
    assert!(t.is_empty());
    let rows = rows(&["-l", "-g", "-R", "-p", &pid]);
    assert_eq!(rows[0][2], std::process::id().to_string(), "PPID");
    assert_eq!(rows[0][3], pgid, "PGID");
    assert_eq!(rows[0][4], uid, "numeric USER");
    let out = lsof(&["-p", "999999999"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let out = lsof(&["-u", "no-such-user-for-lsof-rs"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("can't get UID"));
}

#[test]
fn fd_sets() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let rows = rows(&["-a", "-p", &pid, "-d", "cwd,0-2"]);
    let fds: Vec<&str> = rows.iter().map(|r| r[3].as_str()).collect();
    assert_eq!(fds[0], "cwd");
    assert_eq!(fds.len(), 4, "{fds:?}");
    let rows = self::rows(&["-a", "-p", &pid, "-d", "^mem,^txt,^DEL"]);
    assert!(rows.iter().all(|r| r[3] != "mem" && r[3] != "txt"));
    let out = lsof(&["-d", "1,^2"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn field_and_terse_output() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let out = stdout(&["-Fpcfn", "-a", "-p", &pid, "-d", "cwd"]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], format!("p{pid}"));
    assert!(lines[1].starts_with('c'));
    assert_eq!(lines[2], "fcwd");
    assert!(lines[3].starts_with("n/"));
    let out = stdout(&[
        "-F",
        "-a",
        "-p",
        &pid,
        "-i",
        &format!(":{}", h.port),
        "-sTCP:LISTEN",
    ]);
    for want in ["tIPv4", "PTCP", "TST=LISTEN", "TQR=0", "TQS=0", "au"] {
        assert!(out.lines().any(|l| l == want), "{want} in {out}");
    }
    let out = stdout(&["-F0", "-a", "-p", &pid, "-d", "0"]);
    assert!(out.starts_with(&format!("p{pid}\0")));
    assert_eq!(stdout(&["-t", "-a", "-p", &pid, "-i"]).trim(), pid);
}

#[test]
fn json_output() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let out = stdout(&["--json", "-n", "-a", "-p", &pid, "-i"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    let p = &v["processes"][0];
    assert_eq!(p["pid"].to_string(), pid);
    let files = p["files"].as_array().unwrap();
    let listen = files
        .iter()
        .find(|f| f["state"] == "LISTEN" && f["local"]["port"] == h.port)
        .unwrap();
    assert_eq!(listen["protocol"], "TCP");
    assert_eq!(listen["type"], "IPv4");
    assert_eq!(listen["local"]["address"], "127.0.0.1");
    let out = stdout(&["--json", "-p", "999999999"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["processes"].as_array().unwrap().len(), 0);
}

#[test]
fn sizes_offsets_and_tasks() {
    let h = Holder::start();
    let pid = h.pid.to_string();
    let head = stdout(&["-s", "-p", &pid]);
    assert!(head.lines().next().unwrap().contains(" SIZE "));
    let head = stdout(&["-o", "-p", &pid]);
    assert!(head.lines().next().unwrap().contains(" OFFSET "));
    let out = lsof(&["-K", "-a", "-p", &pid, "-d", "cwd"]);
    assert_eq!(out.status.code(), Some(0));
    let out = lsof(&["-Ki", "-a", "-p", &pid, "-d", "cwd"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 2);
    let out = lsof(&["-T", "-n", "-P", "-a", "-p", &pid, "-iTCP", "-sTCP:LISTEN"]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("(LISTEN)"));
}

#[test]
fn repeat_until_gone() {
    let mut child = Command::new("sleep").arg("2").spawn().unwrap();
    let pid = child.id().to_string();
    let out = lsof(&["+r1", "-t", "-p", &pid]);
    let _ = child.wait();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with(&format!("{pid}\n=======\n")), "{text}");
    assert_eq!(out.status.code(), Some(0));
    let out = lsof(&["+r1", "-F", "p", "-p", "999999999"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn unreadable_processes() {
    // PID 1 belongs to root; as anyone else its files cannot be read.
    if fs::read_link("/proc/1/cwd").is_ok() {
        return;
    }
    let out = stdout(&["-p", "1"]);
    assert!(out.contains("/proc/1/cwd (readlink: Permission denied)"));
    assert!(out.contains("NOFD"));
    let out = lsof(&["-w", "-p", "1"]);
    assert!(out.stdout.is_empty());
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn help_version_and_usage_errors() {
    let out = lsof(&["-h"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage: lsof-rs"));
    let out = lsof(&["-v"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("lsof-rs {}\n", env!("CARGO_PKG_VERSION"))
    );
    let out = lsof(&["-Q"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported option: -Q"));
    let out = lsof(&["--man"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains(".SH EXIT STATUS"));
    for shell in ["bash", "zsh", "fish"] {
        let out = lsof(&["--completions", shell]);
        assert!(out.status.success() && !out.stdout.is_empty());
    }
    let out = lsof(&["--completions", "nosh"]);
    assert_eq!(out.status.code(), Some(1));
}
