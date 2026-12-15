//! A Linux-only lsof: lists the open files of processes by reading /proc.

pub mod cli;
pub mod names;
pub mod net;
pub mod opts;
pub mod output;
pub mod proc;
pub mod scan;
pub mod select;

use scan::{Kind, Process, Scanner};
use select::Selector;

/// One pass over /proc.
#[derive(Debug, Default)]
pub struct Listing {
    pub procs: Vec<Process>,
    /// Files that were selected but left out by -w (unreadable processes);
    /// they still count as found for the exit status.
    pub suppressed: usize,
}

impl Listing {
    /// True when something was selected, shown or not.
    pub fn any(&self) -> bool {
        !self.procs.is_empty() || self.suppressed > 0
    }
}

/// Lists the selected processes and files under `root` (normally /proc).
pub fn list(root: &str, sel: &mut Selector) -> Listing {
    let scanner = Scanner::new(root);
    let tasks = sel.want_tasks();
    let mut out = Listing::default();
    for pid in scanner.pids() {
        let Some(head) = scanner.process_head(pid) else {
            continue;
        };
        if sel.excluded(&head) {
            continue;
        }
        let mut all = Vec::new();
        let base = scanner.root.join(pid.to_string());
        let mut main = head.clone();
        main.files = scanner.files(&base, pid);
        all.push(main);
        if tasks {
            all.extend(scanner.tasks(&head));
        }
        for p in all {
            let Some(mut p) = sel.select(p) else {
                continue;
            };
            if sel.opts.no_warnings {
                let before = p.files.len();
                p.files.retain(|f| f.kind != Kind::Error);
                out.suppressed += before - p.files.len();
                if p.files.is_empty() {
                    continue;
                }
            }
            out.procs.push(p);
        }
    }
    out
}
