//! Perl's own search path. `/etc/perl` is the first folder of `@INC` on Debian, so a `strict.pm`
//! or `warnings.pm` there runs in every Perl program, those root, apt and debconf run included.
//! `/usr/local/lib/<multiarch>/perl` and `/usr/local/share/perl` follow, before the
//! packages' folders. Files are only read.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, capped, clip};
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

/// Is this a file Perl loads: a module, a script or compiled code (`auto/X/X.so`)?
fn is_code(path: &str) -> bool {
    [".pm", ".pl", ".so"].iter().any(|e| path.ends_with(e))
}

/// The files below a folder, sorted, at most [`FILES`] (said when cut).
fn files_below(ctx: &ScanCtx, dir: &str) -> Vec<String> {
    if !ctx.sys.exists(dir) || !ctx.sys.may_read(dir) {
        return Vec::new();
    }
    let walk =
        ctx.sys.walk(&ctx.sys.path(dir)).max_depth(DEPTH).filter_map(|e| e.ok()).filter(|e| e.file_type().is_file());
    let mut out: Vec<String> = capped(ctx.sys, walk, FILES, dir).map(|e| ctx.sys.display(e.path())).collect();
    out.sort();
    out
}

/// What a Perl module does that no ordinary one does: a reverse shell (a socket made the program's
/// input and a shell started), or a line the command analysis finds Critical (a download run, a
/// program in `/dev/shm`, base64 decoded and run). Library code names `/tmp`, sockets and `system`
/// all the time, so only these count, and only in the code (not in the documentation).
/// The code of a Perl file: its documentation (POD, from a line starting with `=` to `=cut`) and what
/// follows `__END__` or `__DATA__` left out, as Perl leaves them out.
fn code_of(text: &str) -> String {
    let mut out = String::new();
    let mut pod = false;
    for line in text.lines() {
        if line == "__END__" || line == "__DATA__" {
            break;
        }
        if line.starts_with('=') && line[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            pod = !line.starts_with("=cut");
            continue;
        }
        if !pod {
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
            if !(file.ends_with(".pm") || file.ends_with(".pl")) {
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
