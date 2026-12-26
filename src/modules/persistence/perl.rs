//! Perl's own search path. `/etc/perl` is the first folder of `@INC` on Debian, so a `strict.pm`
//! or `warnings.pm` there runs in every Perl program, those root, apt and debconf run included.
//! `/usr/local/lib/<multiarch>/perl` and `/usr/local/share/perl` follow, before the
//! packages' folders. Files are only read.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, clip};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// The packages' own folder of settings for Perl, first in `@INC`.
const ETC: &str = "/etc/perl";

/// The administrator's folders, where modules installed with cpan are common.
const LOCAL: [&str; 2] = [concat!("/usr/local/lib/", crate::multiarch!(), "/perl"), "/usr/local/share/perl"];

/// At most this many files of one folder, this many folders deep, and this much of a module read.
const FILES: usize = 2000;
const DEPTH: usize = 10;
const BYTES: u64 = 1024 * 1024;

/// Is this a file Perl loads: a module (`.pmc` is taken before `.pm` of the same name), a script
/// or compiled code (`auto/X/X.so`)?
fn is_code(path: &str) -> bool {
    [".pm", ".pmc", ".pl", ".so"].iter().any(|e| path.ends_with(e))
}

/// The files below a folder as Perl finds them, sorted, at most [`FILES`] (said when cut). A link
/// to a file or a folder counts by its own name, as Perl loads `/etc/perl/x.pm` that leads to
/// `/opt/x.pm`; where it leads is looked up inside the system looked at, and a folder reached
/// twice is walked once.
fn files_below(ctx: &ScanCtx, dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut folders = vec![(dir.to_string(), 0usize)];
    let mut cut = false;
    while let Some((folder, depth)) = folders.pop() {
        if !ctx.sys.exists(&folder) || !ctx.sys.may_read(&folder) {
            continue;
        }
        let Ok(real) = ctx.sys.canonicalize_real(&ctx.sys.path(&folder)) else { continue };
        if !seen.insert(real.clone()) {
            continue;
        }
        for e in ctx.sys.walk(&real).max_depth(DEPTH - depth).filter_map(|e| e.ok()) {
            if crate::deadline::passed() {
                return out;
            }
            // the entry's name below the folder as it was reached
            let below = e.path().strip_prefix(&real).unwrap_or(e.path());
            let name = if below.as_os_str().is_empty() {
                folder.clone()
            } else {
                format!("{}/{}", folder.trim_end_matches('/'), below.display())
            };
            let kind = e.file_type();
            let linked = kind.is_symlink().then(|| ctx.sys.metadata(&name).ok()).flatten();
            if kind.is_file() || linked.as_ref().is_some_and(|m| m.is_file()) {
                if out.len() >= FILES {
                    cut = true;
                    break;
                }
                out.push(name);
            } else if linked.is_some_and(|m| m.is_dir()) && depth + e.depth() < DEPTH {
                folders.push((name, depth + e.depth()));
            }
        }
    }
    if cut {
        ctx.sys.note_cut_short(dir, FILES);
    }
    out.sort();
    out.dedup();
    out
}

/// What a Perl module does that no ordinary one does: a reverse shell (a socket made the program's
/// input and a shell started), or a line the command analysis finds Critical (a download run, a
/// program in `/dev/shm`, base64 decoded and run). Library code names `/tmp`, sockets and `system`
/// all the time, so only these count, and only in the code (not in the documentation).
/// The code of a Perl file: its documentation (POD, from a line starting with `=` to `=cut`) and what
/// follows `__END__` or `__DATA__` left out, as Perl leaves them out. Documentation after a line
/// that ends in `}` stays in: the `}` may close a block or a hash subscript (`$h{a}` and then
/// `=system(…)` on the next line is code), so it is judged too.
fn code_of(text: &str) -> String {
    let mut out = String::new();
    let mut pod = false;
    // whether the code so far ends a statement, so that a new one may begin
    let mut at_statement = true;
    // whether the last code line ended in `}`, and so whether the documentation now open may be code
    let (mut after_brace, mut doubtful) = (false, false);
    for line in text.lines() {
        if line == "__END__" || line == "__DATA__" {
            break;
        }
        // documentation starts only where a statement could start: `=system(…)` on the line after
        // `my $x` is code
        if line.starts_with('=') && line[1..].starts_with(|c: char| c.is_ascii_alphabetic()) && (pod || at_statement) {
            if !pod {
                doubtful = after_brace;
            }
            pod = !line.starts_with("=cut");
            if doubtful {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        if !pod && !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            let end = line.trim_end();
            at_statement = end.ends_with(';') || end.ends_with('{') || end.ends_with('}');
            after_brace = end.ends_with('}');
        }
        if !pod || doubtful {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

pub(crate) fn perl_code_issues(ctx: &ScanCtx, text: &str) -> Vec<String> {
    let text = &code_of(text);
    let mut out = Vec::new();
    let socket = text.contains("IO::Socket") || text.contains("socket(") || text.contains("use Socket");
    let input = ["STDIN", "STDOUT"]
        .iter()
        .any(|h| text.contains(&format!("open({h},")) || text.contains(&format!("open {h},")))
        && text.contains(">&");
    let shell = ["/bin/sh", "/bin/bash", "sh -i", "bash -i"].iter().any(|s| text.contains(s));
    if socket && input && shell {
        out.push("a reverse shell: a network socket made the program's input and a shell started".to_string());
    }
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(20_000) {
        // a path in a temporary folder is a socket or a file name in library code (`/tmp/.X11-unix`)
        let critical = analyze_command(line, ctx.cfg)
            .into_iter()
            .filter(|i| i.severity == Severity::Critical && !i.reason.starts_with("runs from"));
        for issue in critical {
            if !out.contains(&issue.reason) {
                out.push(issue.reason);
            }
        }
    }
    out
}

pub fn check_perl(ctx: &ScanCtx, col: &mut Collector) {
    // /etc/perl: every file is recorded; a module no package installed as it is, is High
    let etc = files_below(ctx, ETC);
    for file in &etc {
        record(ctx, col, file);
    }
    let code: Vec<String> = etc.iter().filter(|f| is_code(f)).cloned().collect();
    if !code.is_empty() && ctx.sys.exists("/var/lib/dpkg/status") {
        let shipped = crate::pkgverify::owners(ctx.sys, &code, crate::pkgverify::Check::Content);
        for file in code.iter().filter(|f| !shipped.contains_key(*f)) {
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-PERL-MODULE", format!("A Perl module that no package installed as it is: {file}"))
                    .path(file)
                    .evidence(format!("{file} is in {ETC}, the first folder Perl looks in, and no package ships it unchanged"))
                    .about([file.clone()])
                    .description("Perl looks in /etc/perl before its own folders. A module there with the name of a common one (strict, warnings, File::Temp) runs in every Perl program, those that root, apt and debconf run included. Packages put only settings there.")
                    .verify(Verify::cmd("dpkg -S").arg(file))
                    .verify(Verify::cmd("cat").arg(file)),
            );
        }
    }
    // /usr/local: own modules are common, so each is recorded and judged by what it does
    for dir in LOCAL {
        for file in files_below(ctx, dir) {
            record(ctx, col, &file);
            if !(file.ends_with(".pm") || file.ends_with(".pmc") || file.ends_with(".pl")) {
                continue;
            }
            let Ok(text) = ctx.sys.read_string_max(&file, BYTES) else { continue };
            let issues = perl_code_issues(ctx, &text);
            if issues.is_empty() {
                continue;
            }
            col.push(
                Finding::new(Severity::Critical, MODULE, "PERS-PERL-MODULE", format!("A Perl module that acts like a backdoor: {file}"))
                    .path(&file)
                    .evidence(clip(&format!("{file}: {}", issues.join("; ")), 600))
                    .about([file.clone()])
                    .description("Perl looks in /usr/local before the packages' folders, so a module here is loaded in place of the system's own of the same name, by every Perl program that uses it.")
                    .verify(Verify::cmd("cat").arg(&file)),
            );
        }
    }
}
