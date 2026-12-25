# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make              # list the targets
make build        # cargo build --release
make check        # fmt-check, clippy and the tests, as CI runs them
make e2e          # end-to-end tests against a child process holding known files
make compare      # side-by-side comparison with the installed lsof
make cov          # line coverage (needs cargo-llvm-cov)
```

You can also run the tools directly:

```bash
cargo test
cargo run -- -p $$
```

The /proc parsers are tested against saved files in `tests/fixtures`. The
e2e tests start a copy of the test binary that opens a file, a deleted file,
TCP, UDP and unix sockets and a pipe, and check that lsof-rs finds them. The
comparison needs lsof and Python 3 installed; its test is `#[ignore]`d.

## Code style

Run these before opening a pull request:

```bash
make fmt
make lint
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

This is a clean-room reimplementation. Do not copy or translate code from
lsof. Work from the lsof man page, proc(5) and black-box comparison: the
comparison script runs both programs on the same process and diffs the
output; it never reads lsof's source.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
