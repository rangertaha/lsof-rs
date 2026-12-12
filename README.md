# lsof-rs

A Rust rewrite of lsof. Lists open files, sockets and pipes per process by reading /proc.

This is a placeholder. Nothing works yet.

## Build

```
cargo build --release
```

## TODO

* Open files, cwd, mmaps and deleted-but-open files per process
* Filter by pid, user, command, path, port
* JSON output
