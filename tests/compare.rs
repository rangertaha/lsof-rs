//! Side by side with the lsof installed on the system, on a child process
//! that holds known files. Ignored by default, since it needs lsof:
//!
//!     cargo test --test compare -- --ignored

mod common;

use std::path::Path;
use std::process::Command;

use assert_cmd::cargo::cargo_bin;
use common::Holder;

#[test]
fn holder() {
    common::holder_body();
}

fn find_lsof() -> Option<String> {
    ["/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof", "/sbin/lsof"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .map(str::to_string)
}

/// Output without trailing blanks, and with SIZE/OFF masked on the lines for
/// the holder's stdin, stdout and stderr, which the test harness owns.
fn normalize(out: &[u8]) -> String {
    String::from_utf8_lossy(out)
        .lines()
        .map(|l| {
            let mut w: Vec<&str> = l.split_whitespace().collect();
            if w.len() > 6 && ["0r", "0u", "1w", "1u", "2w", "2u"].contains(&w[3]) {
                w[6] = "*";
            }
            w.join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn compare(h: &Holder, args: &[&str]) {
    let Some(lsof) = find_lsof() else {
        eprintln!("lsof not found, skipping");
        return;
    };
    let pid = h.pid.to_string();
    // Names end the options, so the PID goes first.
    let mut full: Vec<&str> = vec!["-p", &pid];
    full.extend(args);
    let ours = Command::new(cargo_bin("lsof-rs"))
        .args(&full)
        .output()
        .unwrap();
    let theirs = Command::new(&lsof).args(&full).output().unwrap();
    assert_eq!(ours.status.code(), theirs.status.code(), "{full:?}");
    assert_eq!(
        normalize(&ours.stdout),
        normalize(&theirs.stdout),
        "{full:?}"
    );
}

#[test]
#[ignore = "needs lsof"]
fn same_listing_as_lsof() {
    let h = Holder::start();
    let port = format!(":{}", h.port);
    let held = h.path("held.txt");
    let sock = h.path("s.sock");
    for args in [
        &[][..],
        &["-n", "-P"],
        &["-l"],
        &["-s"],
        &["-o"],
        &["-g", "-R"],
        &["-a", "-i"],
        &["-a", "-i4"],
        &["-a", "-iUDP"],
        &["-a", "-iTCP", "-sTCP:LISTEN"],
        &["-a", "-i", &port],
        &["-a", "-U"],
        &["-a", "-d", "0-12"],
        &["-a", "-d", "^mem,^txt"],
        &["-a", "+L1"],
        &["-a", &held],
        &["-a", &sock],
        &["-F"],
        &["-Fpcfn"],
        &["-t", "-a", "-i"],
    ] {
        compare(&h, args);
    }
}
