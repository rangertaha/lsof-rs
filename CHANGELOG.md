# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Open files of Linux processes read from /proc: cwd, root directory,
  program, memory-mapped files (mem, and DEL when deleted), numbered
  descriptors, and the files of tasks with -K.
- Types REG, DIR, CHR, BLK, FIFO, LINK, a_inode (eventpoll with its
  targets, eventfd, pidfd, signalfd, inotify), IPv4, IPv6, unix, netlink,
  pack and sock, with access modes and locks from /proc/locks.
- Sockets resolved through /proc/net/{tcp,tcp6,udp,udp6,udplite,raw,raw6,
  unix,netlink,packet}, with TCP and unix socket states, host names through
  the C library and port names from /etc/services (-n, -P to turn off).
- lsof's selection options: -p, -u, -c, -g and -d with ^ exclusions, -i
  [46][proto][@host][:port,...], -U, -s TCP:LISTEN state filters, file
  names, mount points, +d, +D and +L, ORed or ANDed with -a.
- lsof's columns (COMMAND PID TID TASKCMD PPID PGID USER FD TYPE DEVICE
  SIZE/OFF NLINK NODE NAME) and -l, -s, -o, -g, -R, -T, +c; field output
  with -F and -F0, PIDs with -t, and --json.
- Repeat mode with -r and +r, -w to hide unreadable processes, and exit
  status 1 when nothing or not every item asked for was found.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.
- Unit tests against saved /proc files, end-to-end tests against a child
  process holding known files, and a side-by-side comparison with lsof.

[Unreleased]: https://github.com/rangertaha/lsof-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/lsof-rs/releases/tag/v0.1.0
