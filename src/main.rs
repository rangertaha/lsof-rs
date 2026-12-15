use std::env;
use std::fs;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

use lsof_rs::cli;
use lsof_rs::names::Names;
use lsof_rs::opts::Opts;
use lsof_rs::output;
use lsof_rs::select::{DirSel, NameSel, Selector, mount_points};

const BIN: &str = "lsof-rs";

/// Exit status when nothing was found or something went wrong.
const FAILED: i32 = 1;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    let mut names = Names::load(true, true);
    let opts = match Opts::parse(args, &names) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{BIN}: {e}\nTry '{BIN} -h' for more information.");
            return FAILED;
        }
    };
    if opts.help {
        let help = cli::command().render_help().to_string();
        return finish(print(help.as_bytes()));
    }
    if opts.version {
        return finish(print(
            format!("{BIN} {}\n", env!("CARGO_PKG_VERSION")).as_bytes(),
        ));
    }
    if opts.man {
        return finish(man_page().and_then(|p| print(&p)));
    }
    if let Some(shell) = &opts.completions {
        let Ok(shell) = shell.parse::<clap_complete::Shell>() else {
            eprintln!("{BIN}: unknown shell: {shell}");
            return FAILED;
        };
        // Generated into memory: writing straight to stdout panics on errors.
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut cli::command(), BIN, &mut script);
        return finish(print(&script));
    }
    names.hosts = !opts.no_hosts;
    names.ports = !opts.no_ports;

    let mut failed = false;
    let mounts = mount_points(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let mut sels = Vec::new();
    for n in &opts.names {
        match NameSel::new(n, &mounts) {
            Ok(s) => sels.push(s),
            Err(e) => {
                if !opts.terse {
                    eprintln!("{BIN}: {e}");
                }
                failed = true;
            }
        }
    }
    let mut dirs = Vec::new();
    for (d, tree) in &opts.dirs {
        match DirSel::new(d, *tree) {
            Ok(s) => dirs.push(s),
            Err(e) => {
                if !opts.terse {
                    eprintln!("{BIN}: {e}");
                }
                failed = true;
            }
        }
    }
    // Every name given was bad: nothing to look for.
    if failed && sels.is_empty() && dirs.is_empty() && !opts.names.is_empty() {
        return FAILED;
    }

    let fields = opts.field_set();
    let mut ever = false;
    loop {
        let mut sel = Selector::new(&opts, sels.clone(), dirs.clone());
        let listing = lsof_rs::list("/proc", &mut sel);
        let text = if opts.terse {
            output::terse(&listing.procs)
        } else if let Some(set) = &fields {
            output::fields(&listing.procs, &names, &opts, set)
        } else if opts.json {
            output::to_json(&listing.procs, &names)
        } else if listing.procs.is_empty() {
            String::new()
        } else {
            output::columns(&listing.procs, &names, &opts)
        };
        if let Err(e) = print(text.as_bytes()) {
            eprintln!("{BIN}: {e}");
            return FAILED;
        }
        ever |= listing.any();
        if opts.repeat.is_none() {
            if !listing.any() || !sel.missing().is_empty() {
                failed = true;
            }
            break;
        }
        let r = opts.repeat.expect("checked above");
        if r.until_empty && !listing.any() {
            break;
        }
        let marker = if fields.is_some() { "m\n" } else { "=======\n" };
        if print(marker.as_bytes()).is_err() {
            break;
        }
        thread::sleep(Duration::from_secs(r.secs));
    }
    if failed || !ever { FAILED } else { 0 }
}

fn man_page() -> io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(cli::command());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    man.render_options_section(&mut page)?;
    page.extend_from_slice(b".SH PLUS OPTIONS\n");
    for (opt, help) in cli::PLUS_OPTIONS {
        page.extend_from_slice(format!(".TP\n\\fB{}\\fR\n{}\n", roff(opt), roff(help)).as_bytes());
    }
    for (title, text) in [
        ("SELECTION", cli::SELECTION),
        ("OUTPUT", cli::OUTPUT),
        ("EXIT STATUS", cli::EXIT_STATUS),
    ] {
        page.extend_from_slice(format!(".SH {title}\n.PP\n{}\n", roff(text)).as_bytes());
    }
    page.extend_from_slice(b".SH SEE ALSO\n.PP\nlsof(8), proc(5)\n");
    man.render_version_section(&mut page)?;
    Ok(page)
}

/// Escapes backslashes, dashes (so options copy as typed), and dots that
/// would start a request.
fn roff(text: &str) -> String {
    text.replace('\\', "\\e")
        .replace('-', "\\-")
        .replace("\n.", "\n\\&.")
}

fn print(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => r,
    }
}

fn finish(r: io::Result<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{BIN}: {e}");
            FAILED
        }
    }
}
