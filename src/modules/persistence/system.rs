//! PAM, shell files, accounts and sudo.

use super::{check_perms, issue_finding, record, record_as, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, analyze_user_command, clip, max_severity, mode_string, reasons, writable_by_others, CmdIssue,
};
use crate::modules::{Collector, ScanCtx};
use crate::procinfo::Account;
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::os::unix::fs::MetadataExt;

// ---------------------------------------------------------------- PAM

/// libpam's names of the values a module returns, in its order (`_pam_token_returns`), with
/// `default` last. A name in a control is the first of these that the text starts with.
pub const PAM_RETURNS: [&str; 33] = [
    "success",
    "open_err",
    "symbol_err",
    "service_err",
    "system_err",
    "buf_err",
    "perm_denied",
    "auth_err",
    "cred_insufficient",
    "authinfo_unavail",
    "user_unknown",
    "maxtries",
    "new_authtok_reqd",
    "acct_expired",
    "session_err",
    "cred_unavail",
    "cred_expired",
    "cred_err",
    "no_module_data",
    "conv_err",
    "authtok_err",
    "authtok_recover_err",
    "authtok_lock_busy",
    "authtok_disable_aging",
    "try_again",
    "ignore",
    "abort",
    "authtok_expired",
    "module_unknown",
    "bad_item",
    "conv_again",
    "incomplete",
    "default",
];

/// The space of C's `isspace`, which libpam skips inside a control.
fn c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// The `value=action` pairs of a control in brackets (without them), read as libpam's
/// `_pam_parse_control` reads them: spaces around `=` and between pairs, names and actions as they
/// are written (case matters), a jump of 1 to 2147483647. `None` when it does not parse: libpam
/// then makes every answer `bad`.
pub fn pam_control_pairs(text: &str) -> Option<Vec<(&'static str, String)>> {
    const ACTIONS: [&str; 6] = ["ignore", "ok", "done", "bad", "die", "reset"];
    let mut rest = text;
    let mut pairs = Vec::new();
    loop {
        rest = rest.trim_start_matches(c_space);
        if rest.is_empty() {
            return Some(pairs);
        }
        let name = *PAM_RETURNS.iter().find(|name| rest.starts_with(**name))?;
        rest = rest[name.len()..].trim_start_matches(c_space).strip_prefix('=')?.trim_start_matches(c_space);
        let action = if let Some(word) = ACTIONS.iter().find(|word| rest.starts_with(**word)) {
            rest = &rest[word.len()..];
            word.to_string()
        } else {
            let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            let jump = rest[..digits].parse::<u64>().ok().filter(|n| (1..=i32::MAX as u64).contains(n))?;
            rest = &rest[digits..];
            jump.to_string()
        };
        pairs.push((name, action));
    }
}

/// The controls libpam knows by name; any other control is a list of `value=action` pairs.
const PAM_CONTROL_WORDS: [&str; 6] = ["required", "requisite", "sufficient", "optional", "include", "substack"];

/// One word of a PAM line and what follows it.
fn pam_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    (end > 0).then(|| (&text[..end], &text[end..]))
}

/// One word of a PAM line as libpam's `_pam_StrTok` reads it, and what follows it: a word that
/// begins with `[` runs to the first `]` (`\]` stands for `]`), whatever spaces it holds, without
/// the brackets, and the next word may follow the `]` directly. This holds for the type, the
/// control and the module alike.
fn pam_word(text: &str) -> Option<(String, &str)> {
    let text = text.trim_start();
    let Some(inner) = text.strip_prefix('[') else {
        return pam_token(text).map(|(word, rest)| (word.to_string(), rest));
    };
    let mut word = String::new();
    let mut end = inner.len();
    let mut chars = inner.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if inner[i + 1..].starts_with(']') => {
                word.push(']');
                chars.next();
            }
            ']' => {
                end = i + 1;
                break;
            }
            c => word.push(c),
        }
    }
    Some((word, &inner[end..]))
}

/// (type, control, module, arguments) from a PAM line, read as libpam reads it: each of the first
/// three words by `pam_word`, so any of them may stand in brackets (`auth sufficient
/// [pam_permit.so]` is `pam_permit.so`). The six control words are given back in small letters
/// (libpam reads `SUFFICIENT` as `sufficient`); any other control that parses (`pam_control_pairs`),
/// with brackets or without, written plainly, `[success=1 default=ignore]`; one that does not, in
/// brackets as it stands.
pub fn parse_pam_line(line: &str) -> Option<(String, String, String, Vec<String>)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('@') {
        return None;
    }
    let (ty, rest) = pam_word(t)?;
    let (text, rest) = pam_word(rest)?;
    // libpam compares the six words without regard to case (`strcasecmp`), in brackets or not;
    // anything else is read as `value=action` pairs, also without brackets
    let control = match PAM_CONTROL_WORDS.iter().find(|word| word.eq_ignore_ascii_case(&text)) {
        Some(word) => word.to_string(),
        None => match pam_control_pairs(&text) {
            Some(pairs) => {
                format!(
                    "[{}]",
                    pairs.iter().map(|(name, action)| format!("{name}={action}")).collect::<Vec<_>>().join(" ")
                )
            }
            None => format!("[{text}]"),
        },
    };
    let (module, rest) = pam_word(rest)?;
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for c in rest.trim().chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c)
            }
            ']' => {
                depth -= 1;
                cur.push(c)
            }
            c if c.is_whitespace() && depth <= 0 => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    // libpam takes one `-` off the type (`--auth` is a type it does not know)
    Some((ty.strip_prefix('-').unwrap_or(&ty).to_lowercase(), control, module, args))
}

pub const PAM_DIRS: [&str; 4] = [
    concat!("/usr/lib/", crate::multiarch!(), "/security"),
    concat!("/lib/", crate::multiarch!(), "/security"),
    "/usr/lib/security",
    "/lib/security",
];

/// A PAM file's lines as PAM reads them. Everything from the first `#` on is a comment, whatever
/// comes before it, and it is cut away *before* the end of the line is looked at: a `\` after a `#`
/// continues nothing. A line that then ends in `\` goes on with the next. Each is the line number it
/// began on and its text; lines with nothing left are not listed.
pub fn pam_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        let part = raw.split('#').next().unwrap_or("").trim_end();
        if let Some(before) = part.strip_suffix('\\') {
            joined.push_str(before);
            joined.push(' ');
            pending = Some((start, joined));
        } else {
            joined.push_str(part);
            if !joined.trim().is_empty() {
                out.push((start, joined));
            }
        }
    }
    out.extend(pending.filter(|(_, joined)| !joined.trim().is_empty()));
    out
}

/// A path with `.` and `..` worked out, as the kernel would, without looking at the disk.
fn normalized(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A path as the kernel walks it: links followed first, then `..` taken from where they led, so a
/// link inside a folder that leads out of it is seen to. What does not exist is only normalized.
pub(super) fn walked(ctx: &ScanCtx, path: &str) -> String {
    match ctx.sys.canonicalize_real(&ctx.sys.path(path)) {
        Ok(real) => ctx.sys.display(&real),
        Err(_) => normalized(path),
    }
}

/// Is `path`, as walked, inside the folder, as walked?
pub(super) fn walks_inside(ctx: &ScanCtx, folder: &str, path: &str) -> bool {
    walked(ctx, path).starts_with(&format!("{}/", walked(ctx, folder).trim_end_matches('/')))
}

/// Where the include named on a PAM line leads: PAM puts `/etc/pam.d/` in front of a name that is
/// not absolute, and does not stop a `..` in it.
fn included_file(name: &str) -> String {
    if name.starts_with('/') {
        name.to_string()
    } else {
        format!("/etc/pam.d/{name}")
    }
}

/// How far a control skips: the largest `N` in `success=N` or `ok=N` of `[...]`, 0 for none.
fn pam_jump(control: &str) -> u32 {
    control
        .trim_matches(|c| c == '[' || c == ']')
        .split_whitespace()
        .filter_map(|word| {
            let (key, value) = word.split_once('=')?;
            (key == "success" || key == "ok").then(|| value.parse::<u32>().ok()).flatten()
        })
        .max()
        .unwrap_or(0)
}

/// A condition that holds for every account, given to `pam_succeed_if` (`uid >= 0`). There are
/// many ways to write one, so the check does not depend on this: any `pam_succeed_if` that lets an
/// auth line through or jumps is pointed out; this only makes it Critical.
pub(super) fn always_true(args: &[String]) -> bool {
    let text: String = args.iter().flat_map(|a| a.chars()).filter(|c| !c.is_whitespace()).collect();
    text.contains("uid>=0") || text.contains("gid>=0")
}

pub fn check_pam(ctx: &ScanCtx, col: &mut Collector) {
    // the stacks as a whole first: a line that a PERS-PAM-BYPASS finding names is not told again below
    let bypassing = super::pam_eval::check(ctx, col);
    let mut files: Vec<String> =
        super::listed(ctx, col, "/etc/pam.d").into_iter().map(|n| format!("/etc/pam.d/{n}")).collect();
    files.push("/etc/pam.conf".into());
    let mut seen: HashSet<String> = files.iter().cloned().collect();
    let mut module_files: BTreeSet<String> = BTreeSet::new();
    // the files from here on in the list were added by an include
    let listed = files.len();
    let walked_dirs: Vec<String> = PAM_DIRS.iter().map(|d| walked(ctx, d)).collect();
    let mut at = 0;
    let mut cut = false;
    while at < files.len() {
        let path = files[at].clone();
        at += 1;
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if at > listed {
            record_as(ctx, col, &path, "include");
        } else {
            record(ctx, col, &path);
        }
        check_perms(ctx, col, &path, "PERS-PAM-PERMS", "PAM file");
        for (lineno, line) in pam_lines(&text) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_txt = if path == "/etc/pam.conf" && !trimmed.starts_with('@') {
                // pam.conf has the service name first
                trimmed.split_once(char::is_whitespace).map(|(_, r)| r).unwrap_or("")
            } else {
                trimmed
            };
            let ev = format!("{path}:{lineno}: {trimmed}");
            // the line itself, wherever it is in the file
            let about = [format!("{path}: {trimmed}")];
            let verify = vec![Verify::cmd("cat").arg(&path), Verify::cmd("dpkg -V libpam-modules libpam-runtime")];
            // another file is read here: `@include name`, `auth include name`, `auth substack name`
            let included = if let Some(rest) = line_txt.strip_prefix("@include") {
                rest.split_whitespace().next().map(str::to_string)
            } else {
                parse_pam_line(line_txt)
                    .filter(|(_, control, _, _)| control == "include" || control == "substack")
                    .map(|(_, _, name, _)| name)
            };
            if let Some(name) = included {
                // where the kernel takes the name: links followed, then `..`
                let target = included_file(&name);
                let real = walked(ctx, &target);
                if !walks_inside(ctx, "/etc/pam.d", &target) {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-PAM-INCLUDE", format!("PAM file includes {real}, outside /etc/pam.d"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description("PAM reads the file as part of the login rules, as root. Debian's own files only include files in /etc/pam.d. The included file is read below like any PAM file.")
                            .verify_all(verify.clone())
                            .verify(Verify::cmd("ls -l").arg(&target)),
                    );
                }
                if seen.insert(real.clone()) {
                    super::add_included(col, &mut files, listed, "PAM", &mut cut, real);
                }
                continue;
            }
            let Some((ty, control, module, args)) = parse_pam_line(line_txt) else { continue };
            let modname = crate::procinfo::basename(&module).trim_end_matches(".so").to_string();
            let ctl = control.to_lowercase();
            let lets_through = ctl == "sufficient" || ctl.contains("success=done") || ctl.contains("default=done");
            let jump = pam_jump(&ctl);
            let told = bypassing.contains(&format!("{path}:{lineno}"));
            if modname == "pam_permit" && (ty == "auth" || ty == "account") && lets_through && !told {
                col.push(
                    Finding::new(Severity::Critical, MODULE, "PERS-PAM-PERMIT", format!("pam_permit.so lets logins through in {path}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description("pam_permit always succeeds. As 'sufficient' in auth/account you can log in without the right password – a classic PAM backdoor. (Debian's default 'required pam_permit.so' after pam_deny is normal.)")
                        .verify_all(verify.clone()),
                );
            }
            let succeed_if = modname == "pam_succeed_if" && ty == "auth" && (lets_through || jump > 0);
            if ((matches!(ty.as_str(), "auth" | "account") && modname == "pam_permit" && jump > 0) || succeed_if)
                && !told
            {
                // pam_succeed_if can be given a condition that is always true in more ways than
                // can be listed, so every one that lets auth through or jumps is pointed out
                let severity = if succeed_if && !always_true(&args) { Severity::High } else { Severity::Critical };
                col.push(
                    Finding::new(
                        severity,
                        MODULE,
                        "PERS-PAM-JUMP",
                        format!("{modname} skips or ends the password check in {path}"),
                    )
                    .evidence(ev.clone())
                    .about(&about)
                    .description("A module that succeeds, with a control that ends the check or jumps over the lines after it, steps past pam_unix and pam_deny, and the login ends on Debian's 'required pam_permit.so': whoever logs in gets in without the password when the condition holds (always, for pam_permit).")
                    .verify_all(verify.clone()),
                );
            }
            if modname == "pam_exec" {
                let cmd = args
                    .iter()
                    .filter(|a| !a.contains('=') || a.starts_with('/'))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                let issues = analyze_command(&cmd, ctx.cfg);
                let sev = max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium);
                col.push(
                    Finding::new(sev, MODULE, "PERS-PAM-EXEC", format!("pam_exec runs a program in {path}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description(format!(
                            "pam_exec runs an external program at login – sometimes used to steal passwords (expose_authtok).{}",
                            if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) }
                        ))
                        .verify_all(verify.clone()),
                );
            }
            // PAM puts the module folder in front of a path that is not absolute and does not stop a
            // `..`; judge the path as the kernel walks it (links too), not as it is written
            let climbs = module.split('/').any(|part| part == "..");
            let real = if module.starts_with('/') { walked(ctx, &module) } else { module.clone() };
            // a file that is there is judged where it really is; one that is not, by what is written
            let outside = module.starts_with('/')
                && if ctx.sys.exists(&module) {
                    !walked_dirs.iter().any(|d| real.starts_with(&format!("{d}/")))
                } else {
                    !PAM_DIRS.iter().any(|d| real.starts_with(&format!("{d}/")))
                };
            if climbs || outside {
                col.push(
                    Finding::new(Severity::High, MODULE, "PERS-PAM-PATH", format!("PAM module from an unusual path: {module}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description(if climbs {
                            "The module path climbs out of the module folder with '..', which PAM follows: the line loads a file that is not where its name says. PAM modules are loaded into the login with root privileges."
                        } else {
                            "PAM modules are loaded into the login with root privileges. A module outside the normal directories (links followed) is very suspicious."
                        })
                        .verify_all(verify.clone())
                        .verify(Verify::cmd("dpkg -S").arg(&module)),
                );
            } else if !ctx.cfg.allowed_pam_modules.contains(&modname) {
                col.push(
                    Finding::new(
                        Severity::Medium,
                        MODULE,
                        "PERS-PAM-UNKNOWN",
                        format!("Unknown PAM module {modname} in {path}"),
                    )
                    .evidence(ev.clone())
                    .about(&about)
                    .description(
                        "The module is not in the list of known PAM modules. Check which package it comes from.",
                    )
                    .verify_all(verify.clone())
                    .verify(Verify::cmd("dpkg -S").arg(format!("{modname}.so"))),
                );
            }
            if !climbs {
                if module.starts_with('/') {
                    module_files.insert(real);
                } else {
                    module_files.extend(PAM_DIRS.iter().map(|d| format!("{d}/{}", module.trim_start_matches("./"))));
                }
            }
        }
    }
    // a module that no package installed: the name on its line proves nothing about the file
    if ctx.sys.exists("/var/lib/dpkg/status") {
        let mut real_files = HashSet::new();
        let mut present: Vec<String> = Vec::new();
        for file in &module_files {
            // one file under several names (/lib is /usr/lib) is looked at once
            let Ok(canon) = ctx.sys.canonicalize_real(&ctx.sys.path(file)) else { continue };
            if real_files.insert(canon) {
                present.push(file.clone());
            }
        }
        let owned = crate::pkgverify::owned_paths(ctx.sys, &present);
        for file in present.iter().filter(|f| !owned.contains(*f)) {
            col.push(
                Finding::new(Severity::Medium, MODULE, "PERS-PAM-UNOWNED", format!("A PAM module that no package installed: {file}"))
                    .evidence(file.clone())
                    .about([file])
                    .description("A PAM module is loaded into every login as root. This one is used by a PAM file but no installed package lists it with its checksum, so its name says nothing about what it is.")
                    .verify(Verify::cmd("dpkg -S").arg(file))
                    .verify(Verify::cmd("dpkg -V libpam-modules")),
            );
        }
    }
    // the module files themselves are hashed into the baseline, so replaced modules are detected
    let mut seen = HashSet::new();
    for dir in PAM_DIRS {
        let Ok(canon) = ctx.sys.canonicalize_real(&ctx.sys.path(dir)) else { continue };
        if !seen.insert(canon) {
            continue;
        }
        for name in ctx.sys.dir_names(dir) {
            if !name.ends_with(".so") {
                continue;
            }
            let p = format!("{dir}/{name}");
            record(ctx, col, &p);
            if let Ok(m) = ctx.sys.metadata(&p) {
                if writable_by_others(&m) || (ctx.sys.is_live() && m.uid() != 0) {
                    col.push(
                        Finding::new(
                            Severity::Critical,
                            MODULE,
                            "PERS-PAM-PERMS",
                            format!("PAM module can be changed by others than root: {p}"),
                        )
                        .evidence(format!("{p} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                        .description("Whoever can overwrite a PAM module controls every login.")
                        .verify(Verify::cmd("stat").arg(&p)),
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------- shell files

/// Commands that ask for a password: an alias or a shell function of the same name runs instead of
/// them, and sees the password typed.
const REPLACED_COMMANDS: [&str; 9] = ["sudo", "su", "ssh", "passwd", "pkexec", "doas", "run0", "scp", "gpg"];

/// The commands of [`REPLACED_COMMANDS`] that a line of a shell file defines a function for:
/// `sudo() {`, `sudo () {`, `function sudo {`, `function su() {`, also after a `;`, and every name
/// of zsh's `function a b {`.
fn replacing_functions(line: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for part in line.split(';') {
        let part = part.trim();
        let (names, keyword) = match part.strip_prefix("function") {
            Some(rest) if rest.starts_with(char::is_whitespace) => (rest.trim_start(), true),
            _ => (part, false),
        };
        // the names end at `(` or `{`, or at the end of the line after `function`
        let end = names.find(['(', '{']).unwrap_or(names.len());
        let (head, rest) = names.split_at(end);
        let defines = rest.starts_with("()")
            || rest.starts_with("( )")
            || (keyword && (rest.starts_with('{') || rest.is_empty()));
        if !defines {
            continue;
        }
        let listed: Vec<&str> = head.split_whitespace().collect();
        // without `function`, only one name stands before `()`
        if !keyword && listed.len() != 1 {
            continue;
        }
        for name in listed {
            if let Some(known) = REPLACED_COMMANDS.iter().find(|n| **n == name) {
                if !out.contains(known) {
                    out.push(*known);
                }
            }
        }
    }
    out
}

/// Hidden folders of a home that programs install their commands in, and that are put first in the
/// search path for that reason (`~/.local/bin`, `~/.cargo/bin` …).
const USUAL_HIDDEN_BINS: [&str; 18] = [
    ".local/bin",
    ".cargo/bin",
    ".bun/bin",
    ".deno/bin",
    ".npm-global/bin",
    ".yarn/bin",
    ".pyenv/bin",
    ".pyenv/shims",
    ".rbenv/bin",
    ".rbenv/shims",
    ".nvm",
    ".sdkman",
    ".dotnet/tools",
    ".poetry/bin",
    ".volta/bin",
    ".config/composer/vendor/bin",
    ".local/share/pnpm",
    ".juliaup/bin",
];

/// A word of a start file with `$HOME`, `${HOME}` and `~` written out as the home folder, and
/// without quotes.
fn with_home(word: &str, home: &str) -> String {
    let word = word.trim_matches(|c| c == '"' || c == '\'');
    let word = word.replace("${HOME}", home).replace("$HOME", home);
    match word.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{home}{rest}"),
        _ => word,
    }
}

/// Does the path have a hidden folder that is not one of [`USUAL_HIDDEN_BINS`] of the home?
fn odd_hidden(path: &str, home: &str) -> bool {
    let inside = path.strip_prefix(home).and_then(|r| r.strip_prefix('/'));
    if inside.is_some_and(|rest| {
        USUAL_HIDDEN_BINS.iter().any(|usual| rest == *usual || rest.starts_with(&format!("{usual}/")))
    }) {
        return false;
    }
    path.split('/').any(|part| part.starts_with('.') && part != "." && part != "..")
}

/// What a line of a start file does to the shell besides its commands: a hidden folder, or one
/// that others can change, put before the system's in the search path; a command run before every
/// command (`trap … DEBUG`); a hidden file outside the home folder read as part of the start file.
/// At most this many folders of one search path are judged.
const PATH_FOLDERS: usize = 200;

fn shell_line_extras(
    ctx: &ScanCtx,
    people: &super::python::Accounts,
    trusted: &BTreeSet<u32>,
    line: &str,
    home: &str,
) -> Vec<CmdIssue> {
    let mut out = Vec::new();
    // every assignment of every command on the line (`true && export A=1 PATH=…`, `declare -x`)
    for (_, value) in super::hooks::assignments(line).into_iter().filter(|(name, _)| name == "PATH") {
        out.extend(search_path_issues(ctx, people, trusted, &value, home));
    }
    // every command of the line (`true && trap … DEBUG`, `[ -t 0 ] && . /x`)
    for part in super::hooks::shell_commands(line) {
        let words = super::hooks::command_body(part);
        if words.first().is_some_and(|w| w == "trap") && words.len() > 2 && words.last().is_some_and(|w| w == "DEBUG") {
            out.push(CmdIssue {
                severity: Severity::Medium,
                reason: "runs a command before every command typed (trap … DEBUG)".into(),
            });
        }
        let sourced = words.first().is_some_and(|w| w == "." || w == "source");
        if let Some(file) = words.get(1).filter(|_| sourced) {
            let file = with_home(file, home);
            if file.starts_with('/') && !file.starts_with(&format!("{home}/")) && odd_hidden(&file, home) {
                out.push(CmdIssue {
                    severity: Severity::High,
                    reason: format!("reads the hidden file {file}, outside the home folder, as part of the start file"),
                });
            }
        }
    }
    out
}

/// What a search path does: a folder others can change, or a hidden one, before the old path.
fn search_path_issues(
    ctx: &ScanCtx,
    people: &super::python::Accounts,
    trusted: &BTreeSet<u32>,
    value: &str,
    home: &str,
) -> Vec<CmdIssue> {
    let mut out = Vec::new();
    // the folders before the old search path come first
    // each folder once, and at most PATH_FOLDERS of them
    let mut judged: HashSet<&str> = HashSet::new();
    for folder in value.split(':').take_while(|f| !matches!(*f, "$PATH" | "${PATH}")) {
        if !judged.insert(folder) {
            continue;
        }
        if judged.len() > PATH_FOLDERS {
            out.push(CmdIssue {
                severity: Severity::Medium,
                reason: format!(
                    "sets a search path of more than {PATH_FOLDERS} folders; the scanner judged the first {PATH_FOLDERS}"
                ),
            });
            break;
        }
        let folder = with_home(folder, home);
        if folder.contains('$') || folder.is_empty() {
            continue;
        }
        if let Some(why) =
            folder.starts_with('/').then(|| super::python::writable_by(ctx, people, trusted, &folder)).flatten()
        {
            if !folder.starts_with(&format!("{home}/")) {
                out.push(CmdIssue {
                    severity: Severity::High,
                    reason: format!("puts {folder}, which others can change, first in the search path: {why}"),
                });
                continue;
            }
        }
        if odd_hidden(&folder, home) {
            out.push(CmdIssue {
                severity: Severity::Medium,
                reason: format!("puts the hidden folder {folder} first in the search path"),
            });
        }
    }
    out
}

/// Aliases that take the place of a command that takes a password, in every command of the line
/// and every word of each `alias` (`[ -t 0 ] && alias ll='ls -l' sudo=/x`).
fn replacing_aliases(line: &str) -> Vec<CmdIssue> {
    let mut out = Vec::new();
    for command in super::hooks::shell_commands(line) {
        let words = super::hooks::command_body(command);
        if words.first().is_none_or(|w| w != "alias") {
            continue;
        }
        for target in &words[1..] {
            if let Some(name) =
                REPLACED_COMMANDS.iter().find(|n| target.strip_prefix(**n).is_some_and(|r| r.starts_with('=')))
            {
                out.push(CmdIssue { severity: Severity::High, reason: format!("alias that replaces {name}") });
            }
        }
    }
    out
}

/// The files a user's shell reads besides its start files: bash's completions (`~/.bash_completion`,
/// the files of `~/.local/share/bash-completion/completions`, loaded when a command is completed)
/// and fish's `conf.d` and `functions` (at every start, and when a function is called).
fn completion_and_fish_files(ctx: &ScanCtx, home: &str) -> Vec<String> {
    const FOLDERS: [&str; 3] =
        [".local/share/bash-completion/completions", ".config/fish/conf.d", ".config/fish/functions"];
    let mut out = vec![format!("{home}/.bash_completion")];
    for folder in FOLDERS {
        let folder = format!("{home}/{folder}");
        let names = ctx.sys.dir_names(&folder);
        out.extend(
            crate::modules::common::capped(ctx.sys, names.into_iter(), 500, &folder).map(|n| format!("{folder}/{n}")),
        );
    }
    out
}

/// PAM's file of variables for every login.
const PAM_ENV: &str = "/etc/security/pam_env.conf";

pub fn check_shell_files(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let mut files: Vec<String> = crate::modules::common::SYSTEM_SHELL_FILES.map(String::from).to_vec();
    // PAM sets what it names for every login, as /etc/environment (`LD_PRELOAD DEFAULT=/x`)
    files.push(PAM_ENV.to_string());
    for n in ctx.sys.dir_names("/etc/profile.d") {
        files.push(format!("/etc/profile.d/{n}"));
    }
    for (_, _, home) in homes {
        for f in crate::modules::common::HOME_SHELL_FILES {
            files.push(format!("{home}/{f}"));
        }
        files.extend(completion_and_fish_files(ctx, home));
    }
    let people = super::python::accounts(ctx);
    let trusted: BTreeSet<u32> = super::python::copy_owner(ctx).into_iter().collect();
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        // the home folder the file is in, for `~` and `$HOME` ("/" for the system's files)
        let home = homes.iter().map(|(_, _, h)| h.as_str()).find(|h| path.starts_with(&format!("{h}/"))).unwrap_or("/");
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut told: HashSet<(Severity, String)> = HashSet::new();
        let mut lines = Vec::new();
        // /etc/environment is read by pam_env, not by a shell: its search path is the whole value,
        // and aliases, functions, traps and `source` mean nothing there
        let environment = path == "/etc/environment";
        if environment {
            for (line, _, value) in super::hooks::pam_env_file_values(&text).into_iter().filter(|(_, n, _)| n == "PATH")
            {
                let found = search_path_issues(ctx, &people, &trusted, &value, home);
                if !found.is_empty() {
                    lines.push(line);
                }
                for i in found {
                    if told.insert((i.severity, i.reason.clone())) {
                        issues.push(i);
                    }
                }
            }
        }
        for line in text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // files in a home folder naturally mention that folder
            let own = path.starts_with("/home/") || path.starts_with("/root/");
            let judged = if own { analyze_user_command(line, ctx.cfg) } else { analyze_command(line, ctx.cfg) };
            // a tunnel started at every login is reported at its own level
            let mut found: Vec<CmdIssue> = judged
                .into_iter()
                .filter(|i| i.severity >= Severity::High || crate::modules::common::opens_a_tunnel(i))
                .collect();
            if !environment {
                found.extend(replacing_aliases(line));
                for name in replacing_functions(line) {
                    found.push(CmdIssue {
                        severity: Severity::High,
                        reason: format!("shell function that replaces {name}"),
                    });
                }
                found.extend(shell_line_extras(ctx, &people, &trusted, line, home));
            }
            if (path == "/etc/environment" || path == PAM_ENV) && line.contains("LD_PRELOAD") {
                found.push(CmdIssue { severity: Severity::Critical, reason: format!("LD_PRELOAD in {path}") });
            }
            if !found.is_empty() {
                lines.push(line.to_string());
            }
            for i in found {
                if told.insert((i.severity, i.reason.clone())) {
                    issues.push(i);
                }
            }
        }
        if let Some(f) = issue_finding(
            "PERS-SHELLRC",
            format!("Suspicious content in {path}"),
            &issues,
            format!("{path}\n{}", clip(&lines.join("\n"), 800)),
            "The file runs every time a shell or a login starts.",
        ) {
            col.push(
                f.about(lines.iter().map(|l| format!("{path}: {l}")))
                    .verify(Verify::cmd("cat").arg(&path))
                    .verify(Verify::cmd("dpkg -S").arg(&path).fixed("2>/dev/null || echo 'not from any package'")),
            );
        }
    }
}

// ---------------------------------------------------------------- accounts and sudo

/// Two accounts or groups with the same id or name share their files and rights.
pub fn check_duplicate_ids(ctx: &ScanCtx, col: &mut Collector, accounts: &[Account]) {
    let group = ctx.sys.read_string("/etc/group").unwrap_or_default();
    let groups: Vec<(String, u32)> =
        crate::account_lines::groups(&group).0.into_iter().map(|g| (g.name.to_string(), g.gid)).collect();
    let users: Vec<(String, u32)> = accounts.iter().map(|a| (a.name.clone(), a.uid)).collect();
    for (list, file, thing, number, severity) in [
        (users, "/etc/passwd", "account", "UID", Severity::High),
        (groups, "/etc/group", "group", "GID", Severity::Medium),
    ] {
        let mut by_id: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
        let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
        for (name, id) in &list {
            by_id.entry(*id).or_default().push(name);
            *by_name.entry(name).or_default() += 1;
        }
        // extra accounts with UID 0 have their own, more serious finding
        for (id, names) in by_id.iter().filter(|(id, n)| n.len() > 1 && !(thing == "account" && **id == 0)) {
            col.push(
                Finding::new(severity, MODULE, "PERS-DUP-ID", format!("Several {thing}s share {number} {id}: {}", names.join(", ")))
                    .path(file)
.evidence(format!("{file}: {number} {id} is used by {}", names.join(", ")))
                    .description(format!("To the system, {thing}s with the same {number} are the same: they can read and change each other's files. A hidden second name for an existing {thing} is a way to keep access."))
                    .verify(Verify::cmd("awk -F:").arg(format!("$3 == {id}")).arg(file)),
            );
        }
        for (name, count) in by_name.iter().filter(|(_, c)| **c > 1) {
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-DUP-ID", format!("The {thing} name {name} appears {count} times in {file}"))
                    .path(file)
.evidence(format!("{file}: {count} lines for {name}"))
                    .description("A name should appear once. A second line can give the same name other rights, and is usually added by hand.")
                    .verify(Verify::cmd("grep -n").arg(format!("^{name}:")).arg(file)),
            );
        }
    }
}

pub fn check_accounts(ctx: &ScanCtx, col: &mut Collector, accounts: &[Account]) {
    for p in ["/etc/passwd", "/etc/group", "/etc/sudoers"] {
        record(ctx, col, p);
    }
    let login_shells = [
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
        "/usr/bin/sh",
        "/bin/zsh",
        "/usr/bin/zsh",
        "/bin/dash",
        "/usr/bin/dash",
        "/bin/ksh",
        "/usr/bin/fish",
    ];
    for a in accounts {
        if a.uid == 0 && a.name != "root" {
            col.push(
                Finding::new(Severity::Critical, MODULE, "PERS-UID0", format!("Extra account with UID 0: {}", a.name))
                    .evidence(format!("/etc/passwd: {}:x:{}:{}:…:{}:{}", a.name, a.uid, a.gid, a.home, a.shell))
                    .description("Every account with UID 0 is root. An extra root account is a common backdoor.")
                    .verify("getent passwd | awk -F: '$3 == 0'"),
            );
        } else if a.uid > 0 && a.uid < 1000 && login_shells.contains(&a.shell.as_str()) && a.name != "postgres" {
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-SYSACCT-SHELL", format!("System account with a login shell: {}", a.name))
                    .evidence(format!("{}: UID {} shell {}", a.name, a.uid, a.shell))
                    .description("System accounts normally have /usr/sbin/nologin. A real shell makes it possible to log in as the account if it gets a password or a key.")
                    .verify(Verify::cmd("getent passwd").arg(&a.name))
                    .verify(Verify::cmd("passwd -S").arg(&a.name)),
            );
        }
    }
    unreadable_account_lines(ctx, col);
    let is_root = |name: &str| accounts.iter().any(|a| a.name == name && a.uid == 0);
    let empty = |col: &mut Collector, name: &str, file: &str, root: bool| {
        let (severity, whose) =
            if root { (Severity::Critical, "a root account (UID 0)") } else { (Severity::High, "an account") };
        col.push(
            Finding::new(severity, MODULE, "PERS-EMPTY-PASSWORD", format!("Account without a password: {name}"))
                .path(file)
                .evidence(format!("{file}: {name}::…"))
                .description(format!("{whose} has an empty password field: with Debian's PAM settings (nullok) anyone can log in to it or `su` to it without a password."))
                .verify(Verify::cmd("passwd -S").arg(name)),
        );
    };
    // the password field of /etc/passwd itself: libc and pam_unix look in /etc/shadow only when it
    // is `x`; an empty field lets in without a password (`su anna2` did), and anything else but a
    // locked `*` or `!…` is a password hash kept where every user can read it
    if let Ok(passwd) = ctx.sys.read_string("/etc/passwd") {
        for entry in crate::account_lines::passwd(&passwd).0 {
            match entry.password {
                Some("") => empty(col, entry.name, "/etc/passwd", entry.uid == 0),
                Some(p) if p != "x" && !p.starts_with(['*', '!']) => col.push(
                    Finding::new(Severity::Medium, MODULE, "PERS-PASSWD-HASH", format!("A password kept in /etc/passwd: {}", entry.name))
                        .path("/etc/passwd")
                        .evidence(format!("/etc/passwd: {}:<password, not shown>:{}:…", entry.name, entry.uid))
                        .description("The password (or its hash) stands in /etc/passwd, which every user can read, instead of in /etc/shadow. The tools that manage accounts never write it there; it was put there by hand, and can be guessed offline.")
                        .verify(Verify::cmd("pwck -r")),
                ),
                _ => {}
            }
        }
    }
    if let Ok(shadow) = ctx.sys.read_string("/etc/shadow") {
        for line in shadow.lines() {
            let f: Vec<&str> = line.trim_start().split(':').collect();
            if f.len() > 1 && f[1].is_empty() {
                empty(col, f[0], "/etc/shadow", is_root(f[0]));
            }
        }
    }
    check_sudo(ctx, col);
}

/// Lines of `/etc/passwd` and `/etc/group` that the system leaves out: they give no account, but
/// they were written by hand, maybe as a root account that the writer took to work (`evil:x:0x0:…`).
/// Low, one finding per file, with the line numbers (the lines themselves may hold a password).
fn unreadable_account_lines(ctx: &ScanCtx, col: &mut Collector) {
    for path in ["/etc/passwd", "/etc/group"] {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        let unreadable = if path == "/etc/passwd" {
            crate::account_lines::passwd(&text).1
        } else {
            crate::account_lines::groups(&text).1
        };
        if unreadable.is_empty() {
            continue;
        }
        let numbers: Vec<String> = unreadable.iter().take(20).map(usize::to_string).collect();
        let more = if unreadable.len() > 20 { format!(" and {} more", unreadable.len() - 20) } else { String::new() };
        col.push(
            Finding::new(Severity::Low, MODULE, "PERS-ACCOUNT-LINE", format!("Lines the system cannot read in {path}"))
                .path(path)
                .evidence(format!("{path}: line {}{more}", numbers.join(", ")))
                .description("The system leaves these lines out: they give no account or group. Such a line does not come from the tools that manage accounts; someone wrote it by hand, maybe as an account that did not turn out as meant.")
                .verify(Verify::cmd("pwck -r").fixed("; grpck -r")),
        );
    }
}

/// Is this line of a sudoers file a comment, as sudo's lexer reads it? A line that begins with `#`,
/// except an `#include`/`#includedir` line and a rule for a user id (`#1000 ALL=...`: a `#` followed
/// by a digit is a uid, not a comment). `# 1000 ...` and `#anna ...` are comments.
fn sudo_comment(line: &str) -> bool {
    let t = line.trim_start();
    match t.strip_prefix('#') {
        Some(rest) => !rest.starts_with(|c: char| c.is_ascii_digit()) && sudo_include(t).is_none(),
        None => false,
    }
}

/// The lines of a sudoers file with `\` continuations joined: (line number, text). A comment (see
/// `sudo_comment`) ends at the end of the line, as sudo's lexer reads it: a `\` at its end continues
/// nothing, and the next line is a rule of its own. `/etc/sudo.conf` has no rules for user ids:
/// with `ids` false, every line that begins with `#` is a comment.
fn sudo_lines(text: &str, ids: bool) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        let part = raw.trim_end();
        let comment = joined.is_empty() && if ids { sudo_comment(part) } else { part.trim_start().starts_with('#') };
        if comment {
            out.push((start, part.to_string()));
        } else if let Some(before) = part.strip_suffix('\\') {
            // sudo reads a continued line's break as a blank (`CWD=/tmp\` then `NOPASSWD: ALL`)
            joined.push_str(before);
            joined.push(' ');
            pending = Some((start, joined));
        } else {
            joined.push_str(part);
            out.push((start, joined));
        }
    }
    out.extend(pending);
    out
}

/// `#include file`, `#includedir dir`, `@include file`, `@includedir dir`: (is a folder, name).
/// A plain `#` line is a comment (and `#1000` a user id in a rule), so only these four count.
fn sudo_include(line: &str) -> Option<(bool, String)> {
    let t = line.trim();
    let rest = t.strip_prefix('#').or_else(|| t.strip_prefix('@'))?;
    let (word, name) = rest.split_once(char::is_whitespace)?;
    let name = name.trim().trim_matches('"').to_string();
    match word {
        "include" if !name.is_empty() => Some((false, name)),
        "includedir" if !name.is_empty() => Some((true, name)),
        _ => None,
    }
}

/// Programs that run whatever they are given: as good as `ALL` in a sudo rule.
pub(super) const SUDO_AS_GOOD_AS_ALL: [&str; 22] = [
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "csh", "tcsh", "fish", "busybox", "env", "su", "sudo", "python",
    "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh",
];

fn check_sudo(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = vec!["/etc/sudoers".to_string()];
    files.extend(super::listed(ctx, col, "/etc/sudoers.d").into_iter().map(|n| format!("/etc/sudoers.d/{n}")));
    let mut known: HashSet<String> = files.iter().cloned().collect();
    let listed = files.len();
    let mut seen = BTreeSet::new();
    let mut lines: Vec<(String, usize, String)> = Vec::new();
    let mut at = 0;
    let mut cut = false;
    while at < files.len() {
        let path = files[at].clone();
        at += 1;
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if at > listed {
            record_as(ctx, col, &path, "include");
        } else {
            record(ctx, col, &path);
        }
        for (lineno, line) in sudo_lines(&text, true) {
            if let Some((folder, name)) = sudo_include(&line) {
                let base = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/etc");
                let target = if name.starts_with('/') { name.clone() } else { format!("{base}/{name}") };
                // where the kernel takes it: links followed first
                let real = walked(ctx, &target);
                let targets: Vec<String> = if folder {
                    ctx.sys.dir_names(&real).into_iter().map(|n| format!("{real}/{n}")).collect()
                } else {
                    vec![real.clone()]
                };
                let inside =
                    |p: &str| walked(ctx, p) == walked(ctx, "/etc/sudoers.d") || walks_inside(ctx, "/etc/sudoers.d", p);
                let outside: Vec<&String> = if folder {
                    if inside(&real) {
                        Vec::new()
                    } else {
                        vec![&real]
                    }
                } else {
                    targets.iter().filter(|t| !inside(t)).collect()
                };
                for out in outside {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-SUDO-INCLUDE", format!("sudoers includes {out}, outside /etc/sudoers.d"))
                            .path(&path)
.evidence(format!("{path}:{lineno}: {}", line.trim()))
                            .about([format!("{path}: {}", line.trim())])
                            .description("sudo reads the file as part of its rules, as root, and the rules in it count like those in /etc/sudoers. Debian only includes /etc/sudoers.d. The included file is read below like any sudoers file.")
                            .verify(Verify::cmd("cat").arg(&path))
                            .verify(Verify::cmd("ls -l").arg(out)),
                    );
                }
                for t in targets {
                    if known.insert(t.clone()) {
                        super::add_included(col, &mut files, listed, "sudoers", &mut cut, t);
                    }
                }
                continue;
            }
            if sudo_comment(&line) || line.trim().is_empty() {
                continue;
            }
            lines.push((path.clone(), lineno, line));
        }
    }
    // the files no package installed (all of them, where there is no package list to ask)
    let read: Vec<String> =
        lines.iter().map(|(path, _, _)| path.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let unowned: BTreeSet<String> = if ctx.sys.exists("/var/lib/dpkg/status") {
        let owned = crate::pkgverify::owned_paths(ctx.sys, &read);
        read.into_iter().filter(|p| !owned.contains(p)).collect()
    } else {
        read.into_iter().collect()
    };
    for (index, (rule, severity, what)) in super::sudo_rules::judge(ctx, super::sudo_rules::Lines(&lines), &unowned) {
        let (path, lineno, line) = &lines[index];
        // once per file: the same line in another file is a finding of its own, so that a copy in a
        // new file does not hide behind one already known
        if !seen.insert((path.clone(), rule, line.trim().to_string(), what.clone())) {
            continue;
        }
        if rule == "PERS-SUDO-PLUGIN" {
            plugin_finding(ctx, col, path, *lineno, line.trim(), &walked(ctx, &what));
            continue;
        }
        col.push(sudo_finding(rule, severity, path, *lineno, line.trim(), &what));
    }
    check_sudo_conf(ctx, col);
    check_doas(ctx, col);
}

/// A `group_plugin` of sudoers, which sudo loads as root as it does the plugins of sudo.conf: High
/// when the file is outside the system's folders, or no installed package lists it.
fn plugin_finding(ctx: &ScanCtx, col: &mut Collector, path: &str, lineno: usize, line: &str, file: &str) {
    let system = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];
    let outside = !system.iter().any(|d| file.starts_with(d));
    let unowned = !outside
        && ctx.sys.exists(file)
        && ctx.sys.exists("/var/lib/dpkg/status")
        && !crate::pkgverify::owned_paths(ctx.sys, &[file.to_string()]).contains(file);
    if outside || unowned {
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-SUDO-PLUGIN", format!("sudo loads {file}, which no package provides"))
                .path(path)
                .evidence(format!("{path}:{lineno}: {line}"))
                .about([format!("{path}: {line}")])
                .description("The group_plugin of sudoers is loaded by sudo as root at every sudo run, and this one is a file outside the system's own folders, or one that no installed package lists.")
                .verify(Verify::cmd("cat").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(file)),
        );
    }
}

/// A finding of a line of sudo's or doas's rules.
fn sudo_finding(rule: &'static str, severity: Severity, path: &str, lineno: usize, line: &str, what: &str) -> Finding {
    let program = if path.ends_with("doas.conf") { "doas" } else { "sudo" };
    let title = match rule {
        "PERS-SUDO-NOPASSWD" => format!("{program} without a password in {path}"),
        "PERS-SUDO-ADMIN" => format!("{program} makes users administrators in {path}"),
        _ => format!("{program} lets the caller shape commands run as root in {path}"),
    };
    let description = if rule == "PERS-SUDO-ADMIN" {
        format!("The line {what}. That is how a person is usually given sudo, so check only that you know who it names: Debian makes administrators members of the group sudo instead.")
    } else {
        format!("The line {what}. Attackers add such lines to keep root.")
    };
    Finding::new(severity, MODULE, rule, title)
        .path(path)
        .evidence(format!("{path}:{lineno}: {line}"))
        .about([format!("{path}: {line}")])
        .description(description)
        .verify(if program == "doas" { "doas -C /etc/doas.conf" } else { "sudo -l -U <user>" })
        .verify(Verify::cmd("cat").arg(path))
}

/// `/etc/doas.conf`, OpenDoas's rules (Debian's opendoas installs none): `permit nopass`,
/// `keepenv` and `setenv` judged as sudo's.
fn check_doas(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/doas.conf";
    let Ok(text) = ctx.sys.read_string_max(path, 1024 * 1024) else { return };
    record(ctx, col, path);
    for (lineno, line) in sudo_lines(&text, false) {
        for (rule, severity, what) in super::sudo_rules::judge_doas(ctx, &line) {
            col.push(sudo_finding(rule, severity, path, lineno, line.trim(), &what));
        }
    }
}

/// `/etc/sudo.conf` names the programs sudo loads as root at every run: `Plugin name file` and
/// `Path name file`. A relative plugin file is looked for in sudo's own plugin folder.
fn check_sudo_conf(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/sudo.conf";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    let system = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];
    let mut named: Vec<(usize, String, String)> = Vec::new();
    for (lineno, line) in sudo_lines(&text, false) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(kind), Some(file)) = (words.first(), words.get(2)) else { continue };
        // sudo reads the words in any case: `plugin`, `PATH plugin_dir`
        let kind = kind.to_ascii_lowercase();
        let devsearch = words.get(1).is_some_and(|w| w.eq_ignore_ascii_case("devsearch"));
        if kind.starts_with('#') || !(kind == "plugin" || (kind == "path" && !devsearch)) {
            continue;
        }
        let file = if file.starts_with('/') || kind == "path" {
            file.to_string()
        } else {
            format!("/usr/libexec/sudo/{file}")
        };
        named.push((lineno, line.trim().to_string(), walked(ctx, &file)));
    }
    let files: Vec<String> = named.iter().map(|n| n.2.clone()).collect();
    let owned = if ctx.sys.exists("/var/lib/dpkg/status") {
        Some(crate::pkgverify::owned_paths(ctx.sys, &files))
    } else {
        None
    };
    for (lineno, line, file) in named {
        let outside = !system.iter().any(|d| file.starts_with(d));
        let unowned = !outside && ctx.sys.exists(&file) && owned.as_ref().is_some_and(|o| !o.contains(&file));
        if outside || unowned {
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-SUDO-PLUGIN", format!("sudo loads {file}, which no package provides"))
                    .path(path)
.evidence(format!("{path}:{lineno}: {line}"))
                    .about([format!("{path}: {line}")])
                    .description(if outside {
                        "sudo.conf names a file outside the system's own folders; sudo loads a plugin from it as root at every sudo run."
                    } else {
                        "sudo.conf names a file that no installed package lists with its checksum; sudo loads a plugin from it as root at every sudo run."
                    })
                    .verify(Verify::cmd("cat").arg(path))
                    .verify(Verify::cmd("dpkg -S").arg(&file)),
            );
        }
    }
}
