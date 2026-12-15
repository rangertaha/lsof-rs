//! A child process that holds known open files, for the tests to look for.
//!
//! The test binary runs itself again with only the `holder` test selected
//! and LSOF_RS_HOLDER set; that test opens the files, prints their details
//! and waits for its stdin to close.

#![allow(dead_code)]

use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use tempfile::TempDir;

/// Body of the `holder` test: does nothing unless LSOF_RS_HOLDER names a
/// directory.
pub fn holder_body() {
    let Ok(dir) = env::var("LSOF_RS_HOLDER") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let held = dir.join("held.txt");
    fs::write(&held, "lsof-rs\n".repeat(64)).unwrap();
    let f1 = File::open(&held).unwrap();
    let gone = dir.join("gone.txt");
    let f2 = File::create(&gone).unwrap();
    fs::remove_file(&gone).unwrap();
    let lst = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lst.local_addr().unwrap().port();
    let cli = TcpStream::connect(lst.local_addr().unwrap()).unwrap();
    let (srv, _) = lst.accept().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let l6 = TcpListener::bind("[::1]:0").ok();
    let port6 = l6.as_ref().map_or(0, |l| l.local_addr().unwrap().port());
    let ux = UnixListener::bind(dir.join("s.sock")).unwrap();
    let (r, w) = io::pipe().unwrap();
    println!("READY {port} {udp_port} {port6}");
    let mut sink = Vec::new();
    let _ = io::stdin().read_to_end(&mut sink);
    drop((f1, f2, lst, cli, srv, udp, l6, ux, r, w));
}

/// A running holder process.
pub struct Holder {
    child: Child,
    pub dir: TempDir,
    pub pid: u32,
    pub port: u16,
    pub udp_port: u16,
    /// Port of the IPv6 listener on ::1, 0 when IPv6 is not available.
    pub port6: u16,
}

impl Holder {
    pub fn start() -> Holder {
        let dir = tempfile::Builder::new()
            .prefix("lsof-rs-test.")
            .tempdir_in("/tmp")
            .unwrap();
        let mut child = Command::new(env::current_exe().unwrap())
            .args(["holder", "--exact", "--nocapture", "--test-threads=1"])
            .env("LSOF_RS_HOLDER", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut lines = BufReader::new(out).lines();
        let ready = loop {
            let line = lines.next().expect("holder exited").unwrap();
            // libtest prints "test holder ... " in front on the same line.
            if let Some(i) = line.find("READY ") {
                break line[i + 6..].to_string();
            }
        };
        let n: Vec<u16> = ready.split(' ').map(|s| s.parse().unwrap()).collect();
        Holder {
            pid: child.id(),
            child,
            dir,
            port: n[0],
            udp_port: n[1],
            port6: n[2],
        }
    }

    pub fn path(&self, name: &str) -> String {
        fs::canonicalize(self.dir.path())
            .unwrap()
            .join(name)
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
