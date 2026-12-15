# lsof-rs

[![Build](https://github.com/rangertaha/lsof-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/lsof-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/lsof-rs/coverage.json)](https://rangertaha.github.io/lsof-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/lsof-rs)](https://github.com/rangertaha/lsof-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/lsof-rs.svg)](https://crates.io/crates/lsof-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/lsof-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/lsof-rs/status.svg)](https://deps.rs/repo/github/rangertaha/lsof-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/lsof-rs/total)](https://github.com/rangertaha/lsof-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/lsof-rs)](https://github.com/rangertaha/lsof-rs/stargazers)

Lists the open files of Linux processes: regular files, directories,
devices, pipes, anonymous inodes, memory-mapped files and IPv4, IPv6, unix
and netlink sockets. It reads /proc directly and prints lsof's columns, so
its output lines up with lsof's (see [Compared with lsof](#compared-with-lsof)).

* cwd, root directory, program, memory-mapped and deleted files (`DEL`, `(deleted)`) of every process, and its tasks with `-K`
* Sockets resolved through /proc/net/{tcp,tcp6,udp,udp6,udplite,raw,unix,netlink,packet}, with TCP and unix socket states
* Selection by PID (`-p`), user (`-u`), command (`-c`), process group (`-g`), descriptor (`-d`), Internet address (`-i`), unix socket (`-U`), file name, mount point and directory (`+d`, `+D`), ORed or ANDed with `-a`
* TCP and UDP state filters (`-sTCP:LISTEN`), deleted files (`+L1`)
* lsof's columns, field output for scripts (`-F`), PIDs only (`-t`) or `--json`
* Repeat mode (`-r`, `+r`), host and port names or numbers (`-n`, `-P`), UIDs (`-l`)
* Exit status 1 when nothing was found, as in lsof

![lsof-rs listing the files of a process](docs/images/lsof-rs.png)

## Requirements

* Linux with /proc
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)

As with lsof, only your own processes can be read in full. For other users'
processes the cwd, root directory and program show as `unknown` and the
descriptors as `NOFD`; run it as root to see everything.

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/lsof-rs/releases) page. All of them
hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i lsof-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i lsof-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install lsof-rs
```

From source:

```bash
git clone https://github.com/rangertaha/lsof-rs
cd lsof-rs
cargo build --release
```

## Usage

```
lsof-rs [OPTIONS] [NAMES]...
```

The examples below run against a test process that holds a log file, a
deleted file, TCP and UDP sockets, a unix socket, a pipe and an eventfd.
`-l` shows UIDs instead of login names.

Who has port 8080 open:

```
$ lsof-rs -l -i :8080
COMMAND     PID     USER FD   TYPE   DEVICE SIZE/OFF NODE NAME
python3 1381253     1000 5u  IPv4 72786757      0t0  TCP localhost:http-alt (LISTEN)
python3 1381253     1000 6u  IPv4 72786758      0t0  TCP localhost:40326->localhost:http-alt (ESTABLISHED)
python3 1381253     1000 7u  IPv4 72786759      0t0  TCP localhost:http-alt->localhost:40326 (ESTABLISHED)
```

All Internet files of one process, without host and port names:

```
$ lsof-rs -l -nP -a -p 1381253 -i
COMMAND     PID     USER FD   TYPE   DEVICE SIZE/OFF NODE NAME
python3 1381253     1000 5u  IPv4 72786757      0t0  TCP 127.0.0.1:8080 (LISTEN)
python3 1381253     1000 6u  IPv4 72786758      0t0  TCP 127.0.0.1:40326->127.0.0.1:8080 (ESTABLISHED)
python3 1381253     1000 7u  IPv4 72786759      0t0  TCP 127.0.0.1:8080->127.0.0.1:40326 (ESTABLISHED)
python3 1381253     1000 8u  IPv4 72786760      0t0  UDP 127.0.0.1:5353
python3 1381253     1000 9u  IPv6 72786761      0t0  TCP [::1]:8443 (LISTEN)
```

Listening TCP sockets only:

```
$ lsof-rs -l -a -p 1381253 -iTCP -sTCP:LISTEN
COMMAND     PID     USER FD   TYPE   DEVICE SIZE/OFF NODE NAME
python3 1381253     1000 5u  IPv4 72786757      0t0  TCP localhost:http-alt (LISTEN)
python3 1381253     1000 9u  IPv6 72786761      0t0  TCP localhost:8443 (LISTEN)
```

Files that were deleted while still open, and unix sockets:

```
$ lsof-rs -l -a -p 1381253 +L1
COMMAND     PID     USER FD   TYPE DEVICE SIZE/OFF NLINK    NODE NAME
python3 1381253     1000 4w   REG   0,41        0     0 5149688 /tmp/lsof-rs-demo/cache.db (deleted)
$ lsof-rs -l -a -p 1381253 -U
COMMAND     PID     USER FD   TYPE             DEVICE SIZE/OFF     NODE NAME
python3 1381253     1000 10u  unix 0x00000000451b6f96      0t0 72786762 /tmp/lsof-rs-demo/app.sock type=STREAM (LISTEN)
```

Which processes have a file open, for scripts:

```
$ lsof-rs -t /tmp/lsof-rs-demo/access.log
1381253
```

Field output, one field a line (`p` PID, `c` command, `f` descriptor, `n`
name, `T` TCP information):

```
$ lsof-rs -a -p 1381253 -d 5 -F pcfnT
p1381253
cpython3
f5
nlocalhost:http-alt
TST=LISTEN
TQR=0
TQS=0
```

JSON:

```
$ lsof-rs --json -nP -a -p 1381253 -d 5
{
  "processes": [
    {
      "command": "python3",
      "pid": 1381253,
      "ppid": 1,
      "pgid": 1381247,
      "uid": 1000,
      ...
      "files": [
        {
          "fd": "5",
          "access": "u",
          "lock": null,
          "type": "IPv4",
          "device": "72786757",
...
```

The selection options are ORed, as in lsof: `-p 1 -i` lists every file of
PID 1 and every Internet file of any process. `-a` ANDs them. Items starting
with `^` are excluded first: `-u ^root`, `-p ^1`, `-d ^mem`. Options end at
the first name, so put file names last.

The exit status is 0 when files were listed and every PID, user, command,
address and file asked for was found, and 1 otherwise:

```
$ lsof-rs -p 999999999
$ echo $?
1
```

`-r SECS` repeats the listing every SECS seconds (default 15) with a
`=======` line between runs (`m` in field output); `+r` stops once nothing is
listed.

## Compared with lsof

This is a clean-room reimplementation for Linux, written from the lsof man
page, proc(5) and black-box comparison, not from lsof's source. On a test
process holding a regular file, a deleted file, a directory, TCP and UDP
sockets over IPv4 and IPv6, a unix socket, a pipe, an eventfd and a second
thread, the output matches lsof 4.99.4 in all 35 cases of
`scripts/compare.sh` (609 of 609 lines): the default listing, `-n -P`, `-l`,
`-s`, `-o`, `-g -R`, `-i` with versions, protocols, ports, hosts and states,
`-U`, `-d` sets, `-c`, `-u`, `+L1`, file names, `+d`, `+D`, `-F`, `-F0`,
`-t` and the exit status for found, missing and invalid items. `make compare`
runs it and the ignored test `tests/compare.rs`. A listing of every process
of one user differs only in processes that started or ended between the two
runs.

| lsof | lsof-rs |
|---|---|
| `-p`, `-u`, `-c`, `-g`, `-d` with `^` exclusions | same |
| `-i [46][proto][@host][:port,...]`, `-U`, `-s p:s` | same |
| `-a`, `-t`, `-l`, `-n`, `-P`, `-s`, `-o`, `-R`, `-T`, `-w`, `+w` | same |
| `-F` and `-F0` | same fields and order |
| file names, mount points, `+d`, `+D`, `+L` | same |
| `+c W`, `-r`, `+r` | same; no `m<fmt>` marker format |
| `-K` | lists the tasks of the selected processes; lsof without `-a` also selects every task of every process |
| `-c /regex/` | not supported |
| `+E`, `-E`, `-N`, `+m`, `-Z` | not supported |
| `-b`, `-C`, `-O`, `-S`, `-V`, `-x` | accepted and ignored |
| no JSON | `--json` |

Other differences:

* `+D` matches the path names /proc reports instead of walking the tree and
  calling stat on every file below it, so it does not follow symbolic links
  inside the directory.
* Sockets in other network namespaces show as `sock` with their protocol
  name, as lsof shows them, since /proc/net only lists the current one.
* Raw and packet sockets get a simple NAME of their own.

## Documentation

The docs site at https://rangertaha.github.io/lsof-rs/ is published by the
Pages workflow when a release is tagged. `lsof-rs -h` and the man page in
the packages list every option. See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* `-c /regex/` command matching
* `+E` and `-E`: the other ends of pipes and unix sockets
* `-K` selecting tasks the way lsof does without `-a`
* `-N` for NFS files, `+m` mount supplements, `-Z` SELinux contexts
* lsof's names for raw, packet, SCTP and other sockets
* Locks from OFD (`OFDLCK`) entries in /proc/locks
* The `m<fmt>` time format for `-r` markers
