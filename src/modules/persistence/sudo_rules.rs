//! sudo's rules read as sudo reads them, so that what they give is judged and not their spelling:
//! the settings of a `Defaults` line one by one (`! authenticate` with a space is `!authenticate`),
//! the aliases (in any order, through each other, and ending where they name each other), and a
//! rule's lists after `:` each with its own tags. Also `/etc/doas.conf`.

use super::python::{accounts, copy_owner, writable_by, Accounts};
use super::system::SUDO_AS_GOOD_AS_ALL;
use crate::finding::Severity;
use crate::modules::ScanCtx;
use std::collections::{BTreeSet, HashMap};

/// What one line gives away: (rule id, severity, what it does).
pub(super) type Said = (&'static str, Severity, String);

/// Variables that make a program run as root load code of the caller's choice.
pub(super) const SUDO_CODE_VARIABLES: [&str; 8] =
    ["LD_", "BASH_ENV", "PYTHON", "PERL", "RUBY", "NODE_OPTIONS", "IFS", "ENV"];

/// The tags of a command (`NOPASSWD:` …), which hold for the commands after them in the same list.
const TAGS: [&str; 16] = [
    "NOPASSWD",
    "PASSWD",
    "NOEXEC",
    "EXEC",
    "SETENV",
    "NOSETENV",
    "LOG_INPUT",
    "NOLOG_INPUT",
    "LOG_OUTPUT",
    "NOLOG_OUTPUT",
    "MAIL",
    "NOMAIL",
    "FOLLOW",
    "NOFOLLOW",
    "INTERCEPT",
    "NOINTERCEPT",
];

/// The options before a command (`CHROOT=*`, `CWD=/x` …).
const OPTIONS: [&str; 10] =
    ["CHROOT", "CWD", "ROLE", "TYPE", "TIMEOUT", "NOTBEFORE", "NOTAFTER", "APPARMOR_PROFILE", "PRIVS", "LIMITPRIVS"];

/// The digests a command may start with (`sha256:… /bin/ls`), whose `:` is no list's end.
const DIGESTS: [&str; 4] = ["sha224", "sha256", "sha384", "sha512"];

/// Programs that give root to whoever may run them as root with any arguments: an editor, a pager
/// or a file tool can start a shell or write any file (GTFOBins lists the ways).
const EASILY_ROOT: [&str; 92] = [
    "vi",
    "vim",
    "vim.basic",
    "vim.tiny",
    "nvim",
    "view",
    "rvim",
    "ex",
    "nano",
    "pico",
    "ed",
    "emacs",
    "less",
    "more",
    "most",
    "pg",
    "man",
    "find",
    "xargs",
    "tar",
    "zip",
    "tee",
    "cp",
    "mv",
    "dd",
    "install",
    "rsync",
    "ln",
    "chmod",
    "chown",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "git",
    "systemctl",
    "journalctl",
    "apt",
    "apt-get",
    "dpkg",
    "docker",
    "podman",
    "mount",
    "crontab",
    "nice",
    "timeout",
    "strace",
    "gdb",
    "nmap",
    "openssl",
    "script",
    "systemd-run",
    "runuser",
    "setpriv",
    "chroot",
    "nsenter",
    "unshare",
    "usermod",
    "useradd",
    "visudo",
    "passwd",
    "chpasswd",
    "modprobe",
    "insmod",
    "make",
    "watch",
    "flock",
    "run-parts",
    "tmux",
    "screen",
    "ssh",
    "tcpdump",
    "pip",
    "pip3",
    "curl",
    "wget",
    // setcap gives a program root's powers, gpasswd and adduser put an account in a group,
    // aptitude and snap install code, ip and busctl run programs or change the system, socat, scp
    // and sftp read and write any file, sysctl sets core_pattern, logrotate runs scripts, sqlite3
    // runs `.shell`, patch writes any file, update-alternatives points commands anywhere
    "setcap",
    "gpasswd",
    "adduser",
    "aptitude",
    "ip",
    "socat",
    "scp",
    "sftp",
    "sysctl",
    "logrotate",
    "snap",
    "sqlite3",
    "patch",
    "busctl",
    "update-alternatives",
];

/// Editors and pagers start a shell from within whatever file they are given (`:!sh`, `!sh`).
const SHELL_FROM_WITHIN: [&str; 18] = [
    "vi",
    "vim",
    "vim.basic",
    "vim.tiny",
    "nvim",
    "view",
    "rvim",
    "ex",
    "nano",
    "pico",
    "ed",
    "emacs",
    "less",
    "more",
    "most",
    "pg",
    "man",
    "mg",
];

/// How deep aliases are followed, and how many are looked up for one command in all.
const ALIAS_DEPTH: usize = 64;
const ALIAS_LOOKUPS: usize = 4096;

/// Split `text` at each `sep` that is not escaped with `\`, not in double quotes and not in
/// parentheses (`(root : wheel)`).
fn split_top(text: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut depth) = (false, 0usize);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            '(' if !quoted => {
                depth += 1;
                cur.push(c);
            }
            ')' if !quoted => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            c if c == sep && !quoted && depth == 0 => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Split a rule's lists at each `sep` the way sudo's lexer does: a `\` escapes the next character,
/// and double quotes and parentheses count only where an item begins (`"x=y"`, `(root : wheel)`).
/// In a command's arguments they are ordinary characters (`/bin/echo ", ALL` is two commands).
fn split_list(text: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut depth, mut fresh) = (false, 0usize, true);
    // a `/` since the last separator: a command has begun, and a `=` in its arguments begins nothing
    let mut in_command = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                cur.extend(chars.next());
                fresh = false;
            }
            '"' if quoted => {
                quoted = false;
                cur.push(c);
            }
            '"' if fresh && depth == 0 => {
                quoted = true;
                fresh = false;
                cur.push(c);
            }
            '(' if fresh && !quoted && depth == 0 => {
                depth = 1;
                cur.push(c);
            }
            ')' if depth > 0 && !quoted => {
                depth = 0;
                fresh = true;
                cur.push(c);
            }
            c if c == sep && !quoted && depth == 0 => {
                out.push(std::mem::take(&mut cur));
                fresh = true;
                in_command = false;
            }
            c => {
                if !quoted && depth == 0 {
                    in_command |= c == '/';
                    fresh = matches!(c, ',' | ':')
                        || (c == '=' && !in_command)
                        || (fresh && (c == '!' || c.is_whitespace()));
                    if c == ',' {
                        in_command = false;
                    }
                }
                cur.push(c);
            }
        }
    }
    out.push(cur);
    out
}

/// The line without its comment: a `#` begins one wherever it stands (`ALL# note`), unless it is
/// escaped (`\#`), in double quotes, or followed by a digit (`#1000` is a user id). In a command's
/// arguments a double quote is an ordinary character (`/bin/echo ", ALL# x` is the command
/// `/bin/echo "` and `ALL`, as cvtsudoers shows); they run from a word that begins with `/` or is
/// `sudoedit` to the next `,` or `:`. A `Defaults` line has no arguments: its quotes always count.
fn without_comment(text: &str) -> &str {
    let defaults = text.trim_start().starts_with("Defaults");
    let (mut quoted, mut in_command, mut word_start) = (false, false, true);
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let starts = word_start;
        word_start = c.is_whitespace() || matches!(c, '=' | ',' | ':' | ')' | '!');
        match c {
            '\\' => {
                chars.next();
            }
            '"' if quoted || !in_command => quoted = !quoted,
            '#' if !quoted && !chars.peek().is_some_and(|(_, n)| n.is_ascii_digit()) => return &text[..at],
            ',' | ':' if !quoted => in_command = false,
            '/' if !quoted && starts && !defaults => in_command = true,
            's' if !quoted && starts && !defaults && text[at..].starts_with("sudoedit") => in_command = true,
            _ => {}
        }
    }
    text
}

/// Where the first `=` is that is not escaped with `\` and not in double quotes (`"x=y",anna ALL=…`).
fn top_equals(text: &str) -> Option<usize> {
    let mut quoted = false;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '=' if !quoted => return Some(at),
            _ => {}
        }
    }
    None
}

/// The settings after the scope of `Defaults:anna`, `Defaults!/bin/ls` …: the scope is a list,
/// blanks may stand around its commas and after the sign (`Defaults:bo , anna`), and an item may be
/// quoted or hold escaped characters.
fn after_scope(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let mut at = 1;
    let blanks = |mut at: usize| {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    };
    loop {
        at = blanks(at);
        let start = at;
        // a command path of `Defaults!` holds every `!` after its first `/` (`/usr/bin/id!` is
        // one path to sudo), so they are no negation of the settings
        let mut bang = start;
        while bytes.get(bang) == Some(&b'!') {
            bang += 1;
        }
        let path = bytes[0] == b'!' && bytes.get(bang) == Some(&b'/');
        let mut quoted = false;
        while let Some(&b) = bytes.get(at) {
            match b {
                b'\\' => at += 1,
                b'"' => quoted = !quoted,
                b',' if !quoted => break,
                // a `!` after a name ends it (`Defaults@ALL! authenticate`); before one it negates it
                b'!' if !quoted && !path && at > start && bytes[at - 1] != b'!' => break,
                b if b.is_ascii_whitespace() && !quoted => break,
                _ => {}
            }
            at += 1;
        }
        at = blanks(at.min(bytes.len()));
        if bytes.get(at) == Some(&b',') {
            at += 1;
        } else {
            return rest.get(at..).unwrap_or("");
        }
    }
}

/// Is an item negated? An odd number of `!`, with or without blanks between, negates; an even
/// number does not (`!!ALL` is `ALL`). The item without them.
fn negation(item: &str) -> (bool, &str) {
    let mut rest = item.trim_start();
    let mut bangs = 0;
    while let Some(after) = rest.strip_prefix('!') {
        bangs += 1;
        rest = after.trim_start();
    }
    (bangs % 2 == 1, rest)
}

/// Does `word` stand in `text` as a word of its own (not in `NOPASSWD_CMDS`)?
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !text[..at].ends_with(part) && !text[at + word.len()..].starts_with(part)
    })
}

/// A setting of a `Defaults` line: its name, whether it is turned off (an odd number of `!`, with
/// or without spaces), the operator and the value without quotes.
struct Setting {
    name: String,
    off: bool,
    op: &'static str,
    value: String,
}

fn settings(text: &str) -> Vec<Setting> {
    split_top(text, ',')
        .into_iter()
        .filter_map(|part| {
            let mut rest = part.trim();
            let mut bangs = 0;
            while let Some(after) = rest.strip_prefix('!') {
                bangs += 1;
                rest = after.trim_start();
            }
            let end = rest.find(['=', '+', '-']).unwrap_or(rest.len());
            // an even run of `!` after the name is nothing to sudo (`exempt_group!!=sudo`)
            let name = rest[..end].trim().trim_end_matches("!!").to_string();
            let after = &rest[end..];
            let (op, value) = if let Some(v) = after.strip_prefix("+=") {
                ("+=", v)
            } else if let Some(v) = after.strip_prefix("-=") {
                ("-=", v)
            } else if let Some(v) = after.strip_prefix('=') {
                ("=", v)
            } else {
                ("", "")
            };
            let value = value.trim();
            let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value).to_string();
            (!name.is_empty()).then_some(Setting { name, off: bangs % 2 == 1, op, value })
        })
        .collect()
}

/// The kinds of line of a sudoers file.
enum Kind<'a> {
    Defaults(&'a str),
    Alias(&'a str, &'a str),
    Rule(&'a str, &'a str),
}

fn kind(line: &str) -> Option<Kind<'_>> {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("Defaults") {
        // a scope right after the word (`Defaults:anna`, `Defaults!/bin/ls`), then the settings
        // `Defaults!!! authenticate`: a run of `!` is a negation, not the scope of a command
        // (`Defaults!!/bin/ls` is the scope of a negated command)
        let rest = if rest.starts_with("!!") && !rest.trim_start_matches('!').starts_with('/') {
            rest
        } else if rest.starts_with([':', '@', '>', '!']) {
            after_scope(rest)
        } else if rest.starts_with(char::is_whitespace) {
            rest
        } else {
            let at = top_equals(t)?;
            return Some(Kind::Rule(t[..at].trim(), &t[at + 1..]));
        };
        return Some(Kind::Defaults(rest.trim()));
    }
    for word in ["User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias"] {
        // an even run of `!` may follow the word (`Cmnd_Alias!!C = ALL`)
        if let Some(rest) = t.strip_prefix(word).filter(|r| r.starts_with(|c: char| c.is_whitespace() || c == '!')) {
            return Some(Kind::Alias(word, rest.trim()));
        }
    }
    let at = top_equals(t)?;
    Some(Kind::Rule(t[..at].trim(), &t[at + 1..]))
}

/// The definitions of an alias line: `A = x, y : B = z` is two. A `:` ends a definition only where
/// a new name and `=` follow, so that `sha256:…` stays a command.
fn alias_definitions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for piece in split_list(text, ':') {
        match piece.split_once('=') {
            // an even run of `!` before or after the name, blanks or not, is nothing to sudo
            // (`!! C!! = ALL` is `C`; an odd run is an error that visudo refuses)
            Some((name, list)) if alias_name(alias_name_of(name)) => {
                out.push((alias_name_of(name).to_string(), list.to_string()))
            }
            _ => {
                if let Some((_, list)) = out.last_mut() {
                    list.push(':');
                    list.push_str(&piece);
                }
            }
        }
    }
    out
}

/// The name in an alias definition, without the blanks and runs of `!` around it.
fn alias_name_of(name: &str) -> &str {
    name.trim_matches(|c: char| c == '!' || c.is_whitespace())
}

/// A name an alias may have: capitals, digits and `_`, beginning with a capital (not `ALL`).
fn alias_name(word: &str) -> bool {
    word != "ALL"
        && word.starts_with(|c: char| c.is_ascii_uppercase())
        && word.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// One command of a rule, with what holds for it.
struct Command {
    text: String,
    /// a negated alias (`!A`): it gives what A denies
    negated: bool,
    nopasswd: bool,
    setenv: bool,
    any_root_folder: bool,
}

/// The commands of a rule (what follows the first `=`): each list after `:` starts over with no
/// tags and no options; within a list a tag holds until another changes it (`PASSWD:` asks again).
/// Negated commands (`!/bin/su`) give nothing and are left out. Also whether a `NOPASSWD:` tag was read.
fn commands(rest: &str) -> (Vec<Command>, bool) {
    // the lists: a `:` that follows a tag or a digest belongs to it, any other ends the list, and
    // the hosts up to the next `=` begin the next one
    // (the hosts may hold `:` themselves, `fe80::1`)
    let mut lists: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut hosts: Option<String> = None;
    for piece in split_list(rest, ':') {
        if let Some(mut h) = hosts.take() {
            h.push(':');
            h.push_str(&piece);
            match top_equals(&h) {
                Some(at) => cur = h[at + 1..].to_string(),
                None => hosts = Some(h),
            }
            continue;
        }
        let last =
            cur.trim_end().split(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ':')).next_back().unwrap_or("");
        let last = last.trim_start_matches('!');
        if cur.is_empty() || TAGS.contains(&last) || DIGESTS.contains(&last) {
            if !cur.is_empty() {
                cur.push(':');
            }
            cur.push_str(&piece);
        } else {
            lists.push(std::mem::take(&mut cur));
            match top_equals(&piece) {
                Some(at) => cur = piece[at + 1..].to_string(),
                None => hosts = Some(piece),
            }
        }
    }
    lists.push(cur);
    let mut out = Vec::new();
    let mut tagged = false;
    for list in lists {
        let (mut nopasswd, mut setenv, mut any_root_folder) = (false, false, false);
        for item in split_list(&list, ',') {
            let mut item = item.trim();
            loop {
                // an even run of `!` is nothing (`!!SETENV: ALL`)
                let bangs = item.len() - item.trim_start_matches('!').len();
                if bangs > 0 && bangs % 2 == 0 {
                    item = item[bangs..].trim_start();
                    continue;
                }
                if let Some(after) = item.strip_prefix('(').and_then(|r| r.split_once(')')).map(|(_, a)| a.trim()) {
                    item = after;
                    continue;
                }
                let word_end = item.find(|c: char| !(c.is_ascii_uppercase() || c == '_')).unwrap_or(item.len());
                let (word, after) = item.split_at(word_end);
                let after_tag = after.trim_start().strip_prefix(':');
                if let (true, Some(after)) = (TAGS.contains(&word), after_tag) {
                    match word {
                        "NOPASSWD" => {
                            nopasswd = true;
                            tagged = true;
                        }
                        "PASSWD" => nopasswd = false,
                        "SETENV" => setenv = true,
                        "NOSETENV" => setenv = false,
                        _ => {}
                    }
                    item = after.trim_start();
                    continue;
                }
                if let (true, Some(value)) = (OPTIONS.contains(&word), after.strip_prefix('=')) {
                    let end = value.find(char::is_whitespace).unwrap_or(value.len());
                    if word == "CHROOT" && value[..end].trim_matches('"') == "*" {
                        any_root_folder = true;
                    }
                    item = value[end..].trim_start();
                    continue;
                }
                break;
            }
            let (negated, item) = negation(item);
            let item = without_bangs_after_program(item);
            // a negated command gives nothing; a negated alias may itself deny (`A=!B`)
            if item.is_empty() || negated && !alias_name(item.trim()) {
                continue;
            }
            out.push(Command { text: item, negated, nopasswd, setenv, any_root_folder });
        }
    }
    (out, tagged)
}

/// A command with the run of `!` right after its program's name left out: `ALL!!` is `ALL`.
fn without_bangs_after_program(item: &str) -> String {
    match item.split_once(char::is_whitespace) {
        Some((program, args)) if program.ends_with('!') => format!("{} {args}", program.trim_end_matches('!')),
        _ => item.trim_end_matches('!').to_string(),
    }
}

/// What an alias stands for: the items it reaches that are not negated, and whether the scanner
/// stopped before the end (deeper than `ALIAS_DEPTH`, or more than `ALIAS_LOOKUPS` lookups).
#[derive(Default)]
struct Expansion {
    out: Vec<String>,
    lookups: usize,
    cut: bool,
}

/// The items an alias stands for, through other aliases. A negated item inside a negated alias
/// counts (`A=!B`, `B=!ALL` is `ALL`); an alias that leads back to itself ends there.
fn expand_into(
    name: &str,
    aliases: &HashMap<String, String>,
    negated: bool,
    path: &mut Vec<String>,
    ex: &mut Expansion,
) {
    let name = name.trim();
    let Some(list) = aliases.get(name).filter(|_| alias_name(name)) else {
        if !negated && !name.is_empty() {
            ex.out.push(name.to_string());
        }
        return;
    };
    if path.iter().any(|p| p == name) {
        return;
    }
    if path.len() >= ALIAS_DEPTH || ex.lookups >= ALIAS_LOOKUPS {
        ex.cut = true;
        return;
    }
    ex.lookups += 1;
    path.push(name.to_string());
    for item in split_list(list, ',') {
        let (inner, item) = negation(&item);
        expand_into(&without_bangs_after_program(item), aliases, negated != inner, path, ex);
    }
    path.pop();
}

fn expand(name: &str, aliases: &HashMap<String, String>) -> Expansion {
    expand_as(name, aliases, false)
}

/// [`expand`] of an alias written negated (`!A`) or not.
fn expand_as(name: &str, aliases: &HashMap<String, String>, negated: bool) -> Expansion {
    let mut ex = Expansion::default();
    expand_into(name, aliases, negated, &mut Vec::new(), &mut ex);
    ex
}

/// Does this command give root: `ALL`, a shell or an interpreter (any version of it, `python3.13`)?
pub(super) fn gives_root(command: &str) -> bool {
    let program = command.split_whitespace().next().unwrap_or("");
    if program == "ALL" {
        return true;
    }
    let name = program.rsplit('/').next().unwrap_or(program);
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    SUDO_AS_GOOD_AS_ALL.contains(&bare)
}

/// Why a command run as root without a password is as good as root, if it is: it gives root, it is
/// a program that easily does with any arguments, its name has a wildcard, or someone other than
/// root can change it.
fn why_root(ctx: &ScanCtx, people: &Accounts, command: &str, any_root_folder: bool) -> Option<String> {
    let mut words = command.split_whitespace();
    let program = words.next().unwrap_or("");
    let args: Vec<&str> = words.collect();
    let name = program.rsplit('/').next().unwrap_or(program);
    if gives_root(command) {
        return Some(format!("runs {program}, which runs whatever it is given"));
    }
    if any_root_folder {
        return Some("lets the user choose the root folder of the command (CHROOT=*)".into());
    }
    if program.contains(['*', '?', '[']) {
        return Some(format!("runs any program that {program} matches"));
    }
    if program.ends_with('/') {
        return Some(format!("runs any program in {program}"));
    }
    if program.starts_with('^') {
        return Some(format!("runs any program that the regular expression {program} matches"));
    }
    // `""` is no arguments at all: a pager without a file has nothing to show
    if SHELL_FROM_WITHIN.contains(&name) && args != [r#""""#] {
        return Some(format!("runs {name}, which starts a shell from within whatever file it is given"));
    }
    if name == "sudoedit" && args.iter().any(|a| a.contains(['*', '?', '['])) {
        return Some(format!("edits as root any file that {} matches", args.join(" ")));
    }
    // no arguments written means any arguments; `""` means none
    let any_arguments = args.is_empty() || args.iter().any(|a| a.contains(['*', '?', '[']));
    if any_arguments && args != [r#""""#] && EASILY_ROOT.contains(&name) {
        return Some(format!("runs {name} with any arguments, which starts a shell or writes any file"));
    }
    if program.starts_with('/') {
        let trusted: BTreeSet<u32> = copy_owner(ctx).into_iter().collect();
        if let Some(why) = writable_by(ctx, people, &trusted, program) {
            return Some(format!("runs {program}, which others can change: {why}"));
        }
    }
    None
}

/// Does a variable of `env_keep` or `env_check` (`*` and `LD*` match more) load code?
fn keeps_code_variable(value: &str) -> bool {
    value.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '*')).any(|w| match w.split_once('*') {
        Some((before, _)) => SUDO_CODE_VARIABLES.iter().any(|v| v.starts_with(before) || before.starts_with(v)),
        None => !w.is_empty() && SUDO_CODE_VARIABLES.iter().any(|v| w.starts_with(v)),
    })
}

/// A line that names `NOPASSWD` or `authenticate` in a way this reader cannot follow: sudo may
/// read it as a rule without a password.
fn unread() -> Said {
    (
        "PERS-SUDO-NOPASSWD",
        Severity::Medium,
        "names NOPASSWD or authenticate in a line that could not be read; sudo may run commands without a password"
            .into(),
    )
}

/// The lines of the sudoers files, in the order sudo reads them: (file, line number, text).
pub(super) struct Lines<'a>(pub &'a [(String, usize, String)]);

/// What each line gives away, by its index in `lines`. `unowned` are the files no package installed:
/// in them, a rule that makes a named user an administrator (with the password) is Low.
/// A `group_plugin` is given as `PERS-SUDO-PLUGIN` with the file as the text, for the caller to judge.
pub(super) fn judge(ctx: &ScanCtx, lines: Lines, unowned: &BTreeSet<String>) -> Vec<(usize, Said)> {
    let people = accounts(ctx);
    // aliases first: sudo resolves them when it looks a rule up, wherever they stand
    let mut commands_of: HashMap<String, String> = HashMap::new();
    let mut users_of: HashMap<String, String> = HashMap::new();
    for (_, _, text) in lines.0 {
        if let Some(Kind::Alias(word, rest)) = kind(without_comment(text)) {
            for (name, list) in alias_definitions(rest) {
                let table = if word == "User_Alias" { &mut users_of } else { &mut commands_of };
                if word == "User_Alias" || word.starts_with("Cm") {
                    table.entry(name).or_insert(list);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (index, (path, _, text)) in lines.0.iter().enumerate() {
        let text = without_comment(text);
        let mut said: Vec<Said> = Vec::new();
        match kind(text) {
            Some(Kind::Defaults(rest)) => {
                said.extend(judge_settings(ctx, &people, rest));
                // `authenticate` named, but not read as a plain setting of that name
                let read = settings(rest).iter().any(|s| s.name == "authenticate" && s.op.is_empty());
                if has_word(text, "authenticate") && !read {
                    said.push(unread());
                }
            }
            Some(Kind::Rule(users, rest)) => {
                let mut free: Option<(Severity, String)> = None;
                let mut admin = false;
                let (all_commands, tagged) = commands(rest);
                if has_word(text, "NOPASSWD") && !tagged {
                    said.push(unread());
                }
                let mut setenv = false;
                for command in all_commands {
                    let Expansion { out: mut all, cut, .. } = expand_as(&command.text, &commands_of, command.negated);
                    if command.negated && all.is_empty() {
                        continue;
                    }
                    // an alias that leads nowhere (it names itself) is still a rule, of nothing known
                    if all.is_empty() {
                        all.push(command.text.clone());
                    }
                    setenv |= command.setenv;
                    if cut && command.nopasswd {
                        free = Some((
                            Severity::Medium,
                            format!(
                                "runs commands as root without a password, through aliases deeper than {ALIAS_DEPTH} levels or more than {ALIAS_LOOKUPS} lookups, which the scanner did not follow to the end"
                            ),
                        ));
                    }
                    for one in all {
                        if command.nopasswd {
                            let (severity, what) = match why_root(ctx, &people, &one, command.any_root_folder) {
                                Some(why) => {
                                    (Severity::Medium, format!("runs commands as root without a password: {why}"))
                                }
                                None => (Severity::Low, "runs commands as root without a password".to_string()),
                            };
                            if free.as_ref().is_none_or(|(s, _)| severity > *s) {
                                free = Some((severity, what));
                            }
                        } else if gives_root(&one) {
                            admin = true;
                        }
                        if command.any_root_folder && !command.nopasswd {
                            said.push((
                                "PERS-SUDO-ENV",
                                Severity::Medium,
                                "lets the user choose the root folder of commands run as root (CHROOT=*)".into(),
                            ));
                        }
                    }
                }
                said.extend(free.map(|(severity, what)| ("PERS-SUDO-NOPASSWD", severity, what)));
                let who = rule_user_items(users, &users_of);
                if admin && who.iter().any(|u| u == "ALL") {
                    said.push((
                        "PERS-SUDO-ADMIN",
                        Severity::Medium,
                        "makes every user an administrator (ALL), with their own password".into(),
                    ));
                } else if admin && unowned.contains(path) {
                    if names_a_user(&who) {
                        said.push((
                            "PERS-SUDO-ADMIN",
                            Severity::Low,
                            "makes a named user an administrator, in a file no package installed".into(),
                        ));
                    }
                    if let Some(group) = who.iter().find_map(|u| unusual_group(u)) {
                        said.push((
                            "PERS-SUDO-ADMIN",
                            Severity::Low,
                            format!(
                                "makes the members of the group {group} administrators, in a file no package installed"
                            ),
                        ));
                    }
                }
                if setenv
                    || text.split(|c: char| c.is_whitespace() || c == ',').any(|w| w == "SETENV:" || w == "SETENV")
                {
                    said.push((
                        "PERS-SUDO-ENV",
                        Severity::High,
                        "lets the user set the environment of commands run as root (SETENV)".into(),
                    ));
                }
            }
            Some(Kind::Alias(..)) => {}
            None => {
                if has_word(text, "NOPASSWD") || has_word(text, "authenticate") {
                    said.push(unread());
                }
            }
        }
        let mut kept: Vec<Said> = Vec::new();
        for one in said {
            if !kept.contains(&one) {
                kept.push(one);
            }
        }
        out.extend(kept.into_iter().map(|one| (index, one)));
    }
    out
}

/// The user list of a rule's head (`anna, bo  ALL` is `anna, bo`): the words up to the first blank
/// that is not next to a comma.
fn rule_users(head: &str) -> String {
    let mut out = String::new();
    let mut words = head.split_whitespace().peekable();
    while let Some(word) = words.next() {
        out.push_str(word);
        let joined = word.ends_with(',') || words.peek().is_some_and(|next| next.starts_with(','));
        if !joined {
            break;
        }
    }
    out
}

/// The users a rule's head names, through user aliases, without the negated ones.
fn rule_user_items(head: &str, aliases: &HashMap<String, String>) -> Vec<String> {
    let mut all = Vec::new();
    for user in split_list(&rule_users(head), ',') {
        let (negated, user) = negation(&user);
        if !negated {
            all.extend(expand(user, aliases).out);
        }
    }
    all
}

/// Does a rule's user list name a person, not only groups (`%sudo`) and root?
fn names_a_user(who: &[String]) -> bool {
    who.iter().any(|u| !(u.is_empty() || u.starts_with(['%', '+', '!']) || u == "ALL" || u == "root" || u == "#0"))
}

/// A group of the user list other than Debian's groups of administrators (`%users`, not `%sudo`).
fn unusual_group(user: &str) -> Option<&str> {
    let group = user.strip_prefix('%')?;
    let group = group.strip_prefix(':').unwrap_or(group);
    (!["sudo", "admin", "wheel"].contains(&group)).then_some(group)
}

/// What the settings of a `Defaults` line give away.
fn judge_settings(ctx: &ScanCtx, people: &Accounts, text: &str) -> Vec<Said> {
    let mut out: Vec<Said> = Vec::new();
    for s in settings(text) {
        let on = !s.off;
        match s.name.as_str() {
            "authenticate" if s.off => out.push((
                "PERS-SUDO-NOPASSWD",
                Severity::Medium,
                "turns the password off (!authenticate), for everyone it names".into(),
            )),
            "exempt_group" if on && !s.value.is_empty() => out.push((
                "PERS-SUDO-NOPASSWD",
                Severity::Medium,
                format!(
                    "lets the members of the group {} run their commands without a password (exempt_group)",
                    s.value
                ),
            )),
            "pam_service" | "pam_login_service" | "pam_askpass_service" if on && !s.value.is_empty() => {
                let own = if s.name == "pam_login_service" { "sudo-i" } else { "sudo" };
                if s.value != own {
                    out.push((
                        "PERS-SUDO-NOPASSWD",
                        Severity::Medium,
                        format!("has sudo ask the PAM rules of {} instead of its own ({})", s.value, s.name),
                    ));
                }
            }
            "env_reset" if s.off => out.push((
                "PERS-SUDO-ENV",
                Severity::High,
                "keeps the caller's whole environment (!env_reset) in commands run as root".into(),
            )),
            "env_keep" | "env_check" if on && s.op != "-=" && keeps_code_variable(&s.value) => out.push((
                "PERS-SUDO-ENV",
                Severity::High,
                "keeps a variable that loads code into commands run as root".into(),
            )),
            "setenv" if on => out.push((
                "PERS-SUDO-ENV",
                Severity::High,
                "lets the user set the environment of commands run as root (Defaults setenv)".into(),
            )),
            "runchroot" if on && s.value == "*" => out.push((
                "PERS-SUDO-ENV",
                Severity::Medium,
                "lets the user choose the root folder of commands run as root (runchroot=*)".into(),
            )),
            "secure_path" if on => {
                let trusted: BTreeSet<u32> = copy_owner(ctx).into_iter().collect();
                for folder in s.value.split(':') {
                    let why = if folder.starts_with('/') {
                        writable_by(ctx, people, &trusted, folder)
                    } else {
                        Some(format!("{folder:?} is the folder the command is started in"))
                    };
                    if let Some(why) = why {
                        out.push((
                            "PERS-SUDO-ENV",
                            Severity::High,
                            format!("puts {folder}, which others can change, in the search path of commands run as root: {why}"),
                        ));
                    }
                }
            }
            "group_plugin" if on && !s.value.is_empty() => {
                let file = s.value.split_whitespace().next().unwrap_or("");
                let file = if file.starts_with('/') { file.to_string() } else { format!("/usr/libexec/sudo/{file}") };
                out.push(("PERS-SUDO-PLUGIN", Severity::High, file));
            }
            _ => {}
        }
    }
    out
}

/// The words of a line of `/etc/doas.conf`: blanks between them, a word in double quotes may hold
/// them, `#` begins a comment, `{` and `}` are words of their own.
fn doas_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => cur.extend(chars.next()),
            '"' => quoted = !quoted,
            '#' if !quoted => break,
            '{' | '}' if !quoted => {
                out.extend((!cur.is_empty()).then(|| std::mem::take(&mut cur)));
                out.push(c.to_string());
            }
            c if c.is_whitespace() && !quoted => out.extend((!cur.is_empty()).then(|| std::mem::take(&mut cur))),
            c => cur.push(c),
        }
    }
    out.extend((!cur.is_empty()).then_some(cur));
    out
}

/// What a line of `/etc/doas.conf` gives away: `permit nopass` (judged as a sudo rule without a
/// password, by its `cmd`), `keepenv` and a `setenv` of a variable that loads code.
pub(super) fn judge_doas(ctx: &ScanCtx, line: &str) -> Vec<Said> {
    let words = doas_words(line);
    if words.first().map(String::as_str) != Some("permit") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut at = 1;
    let (mut nopass, mut keepenv, mut code_variable) = (false, false, false);
    while let Some(word) = words.get(at) {
        match word.as_str() {
            "nopass" => nopass = true,
            "keepenv" => keepenv = true,
            "nolog" | "persist" => {}
            "setenv" => {
                at += 1;
                while let Some(var) = words.get(at).filter(|w| *w != "}") {
                    let name = var.trim_start_matches('-').split('=').next().unwrap_or("");
                    code_variable |= var != "{" && SUDO_CODE_VARIABLES.iter().any(|v| name.starts_with(v));
                    at += 1;
                }
            }
            _ => break,
        }
        at += 1;
    }
    let command = words.iter().position(|w| w == "cmd").map(|i| {
        let program = words.get(i + 1).cloned().unwrap_or_default();
        // without `args`, any arguments; `args` alone, none
        match words.iter().position(|w| w == "args") {
            Some(a) if a + 1 == words.len() => format!("{program} \"\""),
            Some(a) => format!("{program} {}", words[a + 1..].join(" ")),
            None => program,
        }
    });
    if nopass {
        let people = accounts(ctx);
        let why = match &command {
            Some(command) => why_root(ctx, &people, command, false),
            None => Some("runs any command".into()),
        };
        out.push(match why {
            Some(why) => {
                ("PERS-SUDO-NOPASSWD", Severity::Medium, format!("runs commands as root without a password: {why}"))
            }
            None => ("PERS-SUDO-NOPASSWD", Severity::Low, "runs commands as root without a password".into()),
        });
    }
    if keepenv {
        out.push((
            "PERS-SUDO-ENV",
            Severity::High,
            "keeps the caller's whole environment (keepenv) in commands run as root".into(),
        ));
    }
    if code_variable {
        out.push((
            "PERS-SUDO-ENV",
            Severity::High,
            "keeps a variable that loads code into commands run as root".into(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(rest: &str) -> Vec<(String, bool)> {
        commands(rest).0.into_iter().map(|c| (c.text, c.nopasswd)).collect()
    }

    #[test]
    fn the_lists_of_a_rule_each_start_without_tags() {
        assert_eq!(texts(" NOPASSWD: /bin/ls : ALL= ALL"), [("/bin/ls".into(), true), ("ALL".into(), false)]);
        assert_eq!(
            texts(" NOPASSWD: /bin/ls : h1,h2 = NOPASSWD: ALL"),
            [("/bin/ls".into(), true), ("ALL".into(), true)]
        );
        assert_eq!(texts("(ALL : ALL) NOPASSWD : ALL"), [("ALL".into(), true)]);
        assert_eq!(texts("(root) NOPASSWD: /bin/ls, PASSWD: ALL"), [("/bin/ls".into(), true), ("ALL".into(), false)]);
        assert_eq!(texts("(ALL) NOPASSWD: sha256:abc /bin/ls, !/bin/su"), [("sha256:abc /bin/ls".into(), true)]);
        assert_eq!(
            texts("(ALL) NOPASSWD: /bin/echo a\\:b, ALL"),
            [("/bin/echo a\\:b".into(), true), ("ALL".into(), true)]
        );
        assert!(commands("(ALL) CHROOT=* NOPASSWD: /bin/ls").0[0].any_root_folder);
    }

    #[test]
    fn the_users_of_a_rule_end_before_its_hosts() {
        assert_eq!(rule_users("root\tALL"), "root");
        assert_eq!(rule_users("anna, bo ALL"), "anna,bo");
        assert_eq!(rule_users("anna ,bo host1, host2"), "anna,bo");
        let none = HashMap::new();
        let who = |head| rule_user_items(head, &none);
        assert!(!names_a_user(&who("root ALL")) && !names_a_user(&who("%sudo ALL")));
        assert!(names_a_user(&who("anna ALL")));
        assert_eq!(texts("(root) NOPASSWD:SETENV: /usr/bin/zsh"), [("/usr/bin/zsh".into(), true)]);
    }

    #[test]
    fn a_bang_in_a_command_path_of_defaults_is_part_of_the_path() {
        // as cvtsudoers reads them: the command is `/usr/bin/whoami!`, the setting `!authenticate`
        for (line, rest) in [
            ("Defaults!/usr/bin/whoami! !authenticate", "!authenticate"),
            ("Defaults!/bin/l!s !authenticate", "!authenticate"),
            ("Defaults!!/bin/ls! !authenticate", "!authenticate"),
            ("Defaults!/bin/ls, /usr/bin/id! !authenticate", "!authenticate"),
            ("Defaults!/bin/ls! authenticate", "authenticate"),
            ("Defaults@ALL! authenticate", "! authenticate"),
        ] {
            assert!(matches!(kind(line), Some(Kind::Defaults(r)) if r == rest), "{line}");
        }
    }

    #[test]
    fn settings_are_read_one_by_one_with_their_negations() {
        let s = settings("! authenticate, env_keep -= \"HOME\", env_keep += \"LD_PRELOAD\", !!x");
        let read: Vec<(&str, bool, &str, &str)> =
            s.iter().map(|s| (s.name.as_str(), s.off, s.op, s.value.as_str())).collect();
        assert_eq!(
            read,
            [
                ("authenticate", true, "", ""),
                ("env_keep", false, "-=", "HOME"),
                ("env_keep", false, "+=", "LD_PRELOAD"),
                ("x", false, "", "")
            ]
        );
    }

    #[test]
    fn aliases_are_expanded_through_each_other_and_end_in_a_cycle() {
        let mut aliases = HashMap::new();
        for (name, list) in alias_definitions("X = Y, /bin/ls : Y = ALL") {
            aliases.insert(name, list);
        }
        assert_eq!(expand("X", &aliases).out, ["ALL", "/bin/ls"]);
        aliases.insert("Y".into(), "X".into());
        assert_eq!(expand("X", &aliases).out, ["/bin/ls"]);
    }
}
