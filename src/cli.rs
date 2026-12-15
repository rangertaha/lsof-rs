//! The documented command line, for --help, the man page and shell
//! completions. lsof's options start with `-` or `+` and take attached
//! optional values, which clap cannot parse, so `opts` parses them and this
//! only describes them.

use clap::{Arg, ArgAction, Command};

pub const ABOUT: &str = "List open files, sockets and pipes of Linux processes.";

/// Options that start with `+`, which clap cannot describe: (option, help).
pub const PLUS_OPTIONS: [(&str, &str); 6] = [
    (
        "+c W",
        "COMMAND column width (default 9, 0 for the whole name)",
    ),
    ("+d DIR", "Files open in DIR, not below it"),
    ("+D DIR", "Files open in DIR and below it"),
    (
        "+L [N]",
        "Show the NLINK column; with N, select files with fewer than N links (+L1: deleted files)",
    ),
    (
        "+r [SECS]",
        "Repeat every SECS seconds (default 15) until nothing is listed",
    ),
    ("+w", "Show warnings and unreadable processes (the default)"),
];

/// PLUS_OPTIONS as a block of help text.
pub fn plus_options_text() -> String {
    let mut s = String::from("Options starting with +:");
    for (opt, help) in PLUS_OPTIONS {
        s.push_str(&format!("\n  {opt:<10} {help}"));
    }
    s
}

pub const SELECTION: &str = "\
Selection: with no options every open file of every process is listed. The selection \
options (-p, -u, -g, -c, -d, -i, -U, +L N, file names, +d and +D) are ORed unless -a \
is given, which ANDs them. Items of one option are ORed: -p 1,2. Items starting with ^ \
(-p ^1, -u ^root, -g ^5, -c ^cmd, -d ^0-2, -s TCP:^LISTEN) are excluded before anything \
else is applied.";

pub const OUTPUT: &str = "\
Output: the columns of lsof, COMMAND PID [TID TASKCMD] [PPID] [PGID] USER FD TYPE DEVICE \
SIZE/OFF [NLINK] NODE NAME. FD is cwd, rtd (root directory), txt (program), mem \
(memory-mapped file), DEL (deleted mapped file), NOFD (descriptors not readable) or the \
descriptor number followed by r, w or u and a lock character. -F prints one field a \
line for scripts, -t only PIDs, --json a JSON document.";

pub const EXIT_STATUS: &str = "\
Exit status: 0 when files were listed and every PID, user, command, address and file \
named was found, 1 otherwise or on an error.";

/// The command description used by --help, the man page and completions.
pub fn command() -> Command {
    let flag = |id: &'static str, short: char, help: &'static str| {
        Arg::new(id)
            .short(short)
            .action(ArgAction::SetTrue)
            .help(help)
    };
    let value = |id: &'static str, short: char, name: &'static str, help: &'static str| {
        Arg::new(id)
            .short(short)
            .value_name(name)
            .action(ArgAction::Append)
            .help(help)
    };
    let optional = |id: &'static str, short: char, name: &'static str, help: &'static str| {
        Arg::new(id)
            .short(short)
            .value_name(name)
            .num_args(0..=1)
            .action(ArgAction::Append)
            .help(help)
    };
    Command::new("lsof-rs")
        .version(env!("CARGO_PKG_VERSION"))
        .about(ABOUT)
        .override_usage("lsof-rs [OPTIONS] [NAMES]...")
        .disable_help_flag(true)
        .disable_version_flag(true)
        .after_help(format!(
            "{}\n\n{SELECTION}\n\n{EXIT_STATUS}",
            plus_options_text()
        ))
        .args([
            flag(
                "and",
                'a',
                "AND the selection options instead of ORing them",
            ),
            flag("noblock", 'b', "Accepted for compatibility (no effect)"),
            value(
                "command",
                'c',
                "CMD",
                "Processes whose command starts with CMD (^CMD excludes)",
            ),
            value(
                "fds",
                'd',
                "FDS",
                "File descriptors: cwd,rtd,txt,mem,DEL,0-2,... (^ excludes)",
            ),
            optional(
                "fields",
                'F',
                "FIELDS",
                "Field output for scripts: p c u f t n ... (0 for NUL)",
            ),
            optional(
                "pgid",
                'g',
                "PGIDS",
                "Show the PGID column; with PGIDS, select process groups",
            ),
            flag("help", 'h', "Print help"),
            optional(
                "inet",
                'i',
                "ADDR",
                "Internet files: [46][TCP|UDP][@host][:port,...]",
            ),
            optional(
                "tasks",
                'K',
                "i",
                "List tasks (threads); -Ki never lists them",
            ),
            flag("uid", 'l', "Show user IDs instead of login names"),
            flag("nohost", 'n', "Do not resolve host names"),
            flag("offset", 'o', "Show file offsets in the OFFSET column"),
            flag(
                "noport",
                'P',
                "Do not resolve port numbers to service names",
            ),
            value(
                "pid",
                'p',
                "PIDS",
                "Processes by PID, comma-separated (^PID excludes)",
            ),
            flag("ppid", 'R', "Show the PPID column"),
            optional(
                "repeat",
                'r',
                "SECS",
                "Repeat every SECS seconds (default 15) until interrupted",
            ),
            optional(
                "size",
                's',
                "PROTO:STATES",
                "Show file sizes; with TCP:LISTEN and -i, select by state",
            ),
            flag("terse", 't', "Print only the PIDs, for scripts"),
            flag("notcp", 'T', "Leave TCP and unix socket states out of NAME"),
            flag("unix", 'U', "Unix domain sockets"),
            value(
                "user",
                'u',
                "USERS",
                "Processes of these login names or UIDs (^ excludes)",
            ),
            flag("version", 'v', "Print version"),
            flag("nowarn", 'w', "Suppress warnings and unreadable processes"),
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Print the listing as JSON"),
            Arg::new("names")
                .value_name("NAMES")
                .num_args(0..)
                .help("Files, directories or mount points to list open instances of"),
        ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_valid() {
        command().debug_assert();
    }

    #[test]
    fn help_mentions_plus_options() {
        let help = command().render_help().to_string();
        assert!(help.contains("+D DIR"));
        assert!(help.contains("-i"));
        assert!(help.contains("--json"));
    }
}
