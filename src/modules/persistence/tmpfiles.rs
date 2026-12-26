//! systemd's tmpfiles.d, PAM's pam_env.conf, the name service switch and bash's completion scripts:
//! places that start or shape what runs at boot or in every shell. They are recorded for the
//! baseline, and a tmpfiles line that writes where root keeps its rules and keys is judged.

use super::{listed, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// The folders systemd-tmpfiles reads at boot, in its order. The ones in /etc, /run and /usr/local
/// are recorded; /usr/lib belongs to the packages, whose files the package checks compare.
const TMPFILES_DIRS: [&str; 4] =
    ["/etc/tmpfiles.d", "/run/tmpfiles.d", "/usr/local/lib/tmpfiles.d", "/usr/lib/tmpfiles.d"];

/// Where a line of tmpfiles may not write, each a file or a folder and what is in it: root's rules
/// (sudo, PAM), its timed jobs (`/etc/cron*`), systemd's units, the accounts, groups and their
/// passwords (also systemd's userdb), the libraries loaded into every program and the loader's
/// folders, the programs found before the system's (`/usr/local/bin`), systemd's credentials and
/// system extensions, udev's rules, the login scripts, and root's keys and shell files; also sshd's
/// settings, the crontabs, apt's settings, the files every shell and program reads at start
/// (`/etc/profile`, `/etc/environment`, `/etc/bash.bashrc`, `/etc/ld.so.conf`), Perl's first folder
/// and `/usr`. Whatever writes there runs as root, or logs in as root.
const GUARDED: [&str; 40] = [
    "/etc/ssh",
    "/var/spool/cron",
    "/etc/apt",
    "/etc/profile",
    "/etc/environment",
    "/etc/bash.bashrc",
    "/etc/ld.so.conf",
    "/etc/perl",
    "/usr",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/cron",
    "/etc/systemd",
    "/run/systemd/system",
    "/etc/pam.d",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf.d",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/etc/credstore",
    "/etc/credstore.encrypted",
    "/etc/userdb",
    "/etc/extensions",
    "/etc/profile.d",
    "/etc/udev",
    "/root/.ssh",
    "/root/.bashrc",
    "/root/.bash_profile",
    "/root/.bash_login",
    "/root/.bash_logout",
    "/root/.profile",
    "/root/.zshrc",
    "/root/.zshenv",
    "/root/.zprofile",
    "/root/.zlogin",
    "/root/.zlogout",
];

/// More places whose files run as root or decide what does: start scripts, module and kernel
/// settings, polkit and PAM settings, scripts of NetworkManager, the login message, logrotate,
/// the boot image and the kernel's hooks, the boot menu and its settings, sudo's, doas's and
/// dpkg's settings, D-Bus policies, autostart entries, udev's rules at run time, lingering users,
/// and the kernel's programs for core dumps and new devices. Making one of these folders as root
/// is common (`d /etc/polkit-1/rules.d 0755 root root`): a folder line is judged as one above a
/// guarded place is ([`opens`]).
const GUARDED_FILES: [&str; 27] = [
    "/etc/rc.local",
    "/etc/init.d",
    "/etc/modules",
    "/etc/modules-load.d",
    "/etc/modprobe.d",
    "/etc/sysctl.d",
    "/etc/binfmt.d",
    "/etc/polkit-1",
    "/etc/security",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/update-motd.d",
    "/etc/logrotate.d",
    "/etc/initramfs-tools",
    "/etc/kernel",
    "/etc/default/grub",
    "/etc/default/grub.d",
    "/etc/environment.d",
    "/etc/sudo.conf",
    "/etc/doas.conf",
    "/etc/dpkg",
    "/etc/dbus-1",
    "/etc/xdg/autostart",
    "/run/udev/rules.d",
    "/var/lib/systemd/linger",
    "/boot/grub",
    "/proc/sys/kernel/core_pattern",
    "/sys/kernel/uevent_helper",
];

/// The folders that are links to their place in `/usr` on Debian 13.
const MERGED: [&str; 4] = ["/lib", "/bin", "/sbin", "/lib64"];

/// The place a path is in for the rules: `/lib/x` is `/usr/lib/x`, and a file of a home folder is
/// the file of root's (`/home/anna/.ssh/authorized_keys` as `/root/.ssh/authorized_keys`).
fn as_guarded(path: &str) -> String {
    for top in MERGED {
        if path == top || path.starts_with(&format!("{top}/")) {
            return format!("/usr{path}");
        }
    }
    if let Some(rest) = path.strip_prefix("/home/") {
        if let Some((user, below)) = rest.split_once('/') {
            if !user.is_empty() && !below.is_empty() {
                return format!("/root/{below}");
            }
        }
    }
    path.to_string()
}

fn is_in(path: &str, places: &[&str]) -> bool {
    places
        .iter()
        .any(|g| path == *g || path.starts_with(&format!("{g}/")) || (*g == "/etc/cron" && path.starts_with(g)))
}

/// Single files of these places, recorded for the baseline.
const FILES: [&str; 2] = ["/etc/security/pam_env.conf", "/etc/nsswitch.conf"];

/// What a tmpfiles line does to its path, from its type (the letter, without `+`, `!`, `-`, `=`,
/// `~` or `^`): `None` for the types that only remove, exclude or age files.
fn changes(kind: &str) -> Option<&'static str> {
    let letter = kind.trim_end_matches(['+', '!', '-', '=', '~', '^']);
    Some(match letter {
        "f" | "F" | "w" => "writes a file",
        "C" => "copies files",
        "L" => "makes a link",
        "d" | "D" | "v" | "q" | "Q" => "makes a folder",
        "p" | "c" | "b" => "makes a special file",
        "z" | "Z" | "m" => "sets owner and mode",
        "e" => "sets owner and mode and cleans the folder",
        "t" | "T" | "h" | "H" | "a" | "A" => "sets attributes or access rules",
        _ => return None,
    })
}

/// The character a C escape stands for, the `\\` taken (systemd's `cunescape_one`): `None` for
/// one systemd does not know, and for a NUL. An octal or `\\x` value is a byte, kept as the
/// character of that number.
fn unescape(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<char> {
    fn number(chars: &mut std::iter::Peekable<std::str::Chars>, digits: usize, radix: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..digits {
            value = value * radix + chars.next()?.to_digit(radix)?;
        }
        Some(value)
    }
    let c = match chars.next()? {
        'a' => '\u{7}',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        's' => ' ',
        c @ ('\\' | '"' | '\'') => c,
        'x' => char::from_u32(number(chars, 2, 16)?)?,
        'u' => char::from_u32(number(chars, 4, 16)?)?,
        'U' => char::from_u32(number(chars, 8, 16)?)?,
        first @ '0'..='7' => {
            let rest = number(chars, 2, 8)?;
            char::from_u32(first.to_digit(8)? * 64 + rest)?
        }
        _ => return None,
    };
    (c != '\0').then_some(c)
}

/// The first `n` words of a tmpfiles line as systemd reads them (`extract_many_words` with
/// `EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE`): quotes group, anywhere in a word, and C escapes are
/// read inside and outside them. `None` when systemd rejects the line: an escape it does not know,
/// a NUL, a quote that is not closed.
fn tmpfiles_words(line: &str, n: usize) -> Option<Vec<String>> {
    let separator = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r');
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while words.len() < n {
        while chars.next_if(|c| separator(*c)).is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut word = String::new();
        let mut quote: Option<char> = None;
        loop {
            match chars.next() {
                None if quote.is_some() => return None,
                None => break,
                Some('\\') => word.push(unescape(&mut chars)?),
                Some(c) if Some(c) == quote => quote = None,
                Some(c @ ('\'' | '"')) if quote.is_none() => quote = Some(c),
                Some(c) if quote.is_none() && separator(c) => break,
                Some(c) => word.push(c),
            }
        }
        words.push(word);
    }
    Some(words)
}

/// A path as systemd-tmpfiles carries it out, as root: the specifiers of folders filled in (`%h`
/// is root's home), `//` and `/./` taken out, and `..` taken back, as the kernel does on the way
/// (lexically: a link on the way is not followed). `None` for a path that is not absolute.
fn carried_out(path: &str) -> Option<String> {
    let mut filled = String::new();
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            filled.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => filled.push_str("/root"),
            Some('t') => filled.push_str("/run"),
            Some('S') => filled.push_str("/var/lib"),
            Some('C') => filled.push_str("/var/cache"),
            Some('L') => filled.push_str("/var/log"),
            Some('T') => filled.push_str("/tmp"),
            Some('V') => filled.push_str("/var/tmp"),
            Some('%') => filled.push('%'),
            Some(other) => {
                filled.push('%');
                filled.push(other);
            }
            None => filled.push('%'),
        }
    }
    if !filled.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in filled.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// What a line of these types does to a folder and everything in it: copies into it (`C`), puts a
/// link in its place (`L`), removes it (`R`) or sets owner and mode (`Z`, and `z` on the folder
/// itself, which opens it to others). On a folder above a guarded place (`/etc`, `/`) that reaches
/// the guarded place too.
fn whole_folder(kind: &str) -> Option<&'static str> {
    Some(match kind.trim_end_matches(['+', '!', '-', '=', '~', '^']) {
        "C" => "copies files",
        "L" => "makes a link",
        "R" => "removes everything",
        "Z" | "z" => "sets owner and mode",
        _ => return None,
    })
}

/// A tmpfiles line that writes in [`GUARDED`], or changes a whole folder above one, read as
/// systemd reads it: (what it does, the path it is carried out on).
pub fn guarded_change(line: &str) -> Option<(&'static str, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // the type, the path, the mode, the user, the group and the age; the rest is the argument
    let words = tmpfiles_words(line, 6)?;
    let kind = words.first()?;
    let path = carried_out(words.get(1)?)?;
    let place = as_guarded(&path);
    if is_in(&place, &GUARDED) {
        return Some((changes(kind)?, path));
    }
    let folder_line =
        matches!(kind.trim_end_matches(['+', '!', '-', '=', '~', '^']), "d" | "D" | "e" | "v" | "q" | "Q" | "m");
    if is_in(&place, &GUARDED_FILES) {
        if !folder_line {
            return Some((changes(kind)?, path));
        }
        return opens(&words).then_some(("opens the folder to others", path));
    }
    let above = GUARDED.iter().chain(&GUARDED_FILES).any(|g| place == "/" || g.starts_with(&format!("{place}/")));
    if !above {
        return None;
    }
    if let Some(what) = whole_folder(kind) {
        return Some((what, path));
    }
    match kind.trim_end_matches(['+', '!', '-', '=', '~', '^']) {
        // attributes and access rules on the folder (`a+ /etc - - - - u:1000:rwx`)
        "a" | "A" | "t" | "T" | "h" | "H" => Some(("sets attributes or access rules", path)),
        // making or adjusting the folder is common (`d /run 0755 root root`); only one that opens it
        // to others or gives it to another owner reaches the guarded place
        "d" | "D" | "e" | "v" | "q" | "Q" | "m" if opens(&words) => Some(("opens the folder to others", path)),
        _ => None,
    }
}

/// Does a tmpfiles line give a folder write access to its group or others (`0777`, `0775`), or an
/// owner or group other than root? A mode with `~` only masks the bits there are.
fn opens(words: &[String]) -> bool {
    let mode = words.get(2).map(String::as_str).unwrap_or("-");
    let masked = mode.starts_with('~') || mode.trim_start_matches(':').starts_with('~');
    let bits = u32::from_str_radix(mode.trim_start_matches([':', '~']), 8).ok();
    let writable = !masked && bits.is_some_and(crate::perms::group_or_others_write);
    let not_root =
        |word: Option<&String>| word.is_some_and(|w| !matches!(w.as_str(), "-" | "root" | "0" | ":root" | ":0"));
    writable || not_root(words.get(3)) || not_root(words.get(4))
}

pub fn check_tmpfiles(ctx: &ScanCtx, col: &mut Collector) {
    for path in FILES {
        record(ctx, col, path);
    }
    for name in listed(ctx, col, "/etc/bash_completion.d") {
        record(ctx, col, &format!("/etc/bash_completion.d/{name}"));
    }
    let mut files: Vec<String> = Vec::new();
    for dir in TMPFILES_DIRS {
        for name in listed(ctx, col, dir).into_iter().filter(|n| n.ends_with(".conf")) {
            let path = format!("{dir}/{name}");
            if !dir.starts_with("/usr/lib/") {
                record(ctx, col, &path);
            }
            files.push(path);
        }
    }
    // a file a package owns as it is: its lines are the package's (systemd's provision.conf writes
    // root's keys from a credential); a change of it is the package checks' to report
    let owned = crate::pkgverify::packages_of(ctx.sys, &files);
    for path in files.iter().filter(|p| !owned.contains_key(*p)) {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        let found: Vec<(usize, &str, &'static str, String)> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| guarded_change(line).map(|(what, target)| (i + 1, line.trim(), what, target)))
            .collect();
        if found.is_empty() {
            continue;
        }
        let lines: Vec<String> = found.iter().map(|(n, line, _, _)| format!("{path}:{n}: {line}")).collect();
        let targets: Vec<String> = found.iter().map(|(_, _, what, target)| format!("{what} in {target}")).collect();
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-TMPFILES", format!("A tmpfiles rule writes where root keeps its rules or keys: {path}"))
                .path(path)
                .evidence(clip(&lines.join("\n"), 800))
                .about(found.iter().map(|(_, line, _, _)| format!("{path}: {line}")))
                .description(format!(
                    "systemd-tmpfiles carries out these lines as root at every boot ({}). A file written this way in the rules of sudo or PAM, /etc/cron* or the crontabs, /etc/systemd or /run/systemd/system, the accounts or their passwords, sshd's or apt's settings, /etc/ld.so.preload, /etc/environment, /etc/profile, /etc/profile.d, /etc/udev, /usr (also by /lib, /bin, /sbin and /lib64), root's or a user's keys or shell files, start scripts, module, kernel, polkit, logrotate, boot and package-tool settings, or the kernel's core-dump and device programs (or a folder above them copied, linked, removed or opened) gives root, or a login as root, and comes back after it is removed. No package owns this file as it is.",
                    targets.join("; ")
                ))
                .verify(Verify::cmd("cat").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path).fixed("2>/dev/null || echo 'not from any package'")),
        );
    }
}

/// systemd's credential stores, in the order its services search them (systemd.exec(5),
/// `ImportCredential=`), and `/usr/local/lib/credstore`, which later versions search too.
const CREDSTORES: [&str; 7] = [
    "/etc/credstore",
    "/run/credstore",
    "/usr/local/lib/credstore",
    "/usr/lib/credstore",
    "/run/credstore.encrypted",
    "/etc/credstore.encrypted",
    "/usr/lib/credstore.encrypted",
];

/// Credentials that Debian's own services take in at start and that change who logs in as root or
/// what runs as root: root's SSH keys (systemd-tmpfiles-setup), passwords and accounts
/// (systemd-sysusers), udev's rules and settings, and the kernel's settings (procps).
/// Also getty's: `agetty.autologin` logs a user in with no password, `login.noauth` lets login skip
/// it (Debian 13's getty units import `agetty.*` and `login.*`, also as `tty.<kind>.<name>.agetty.*`).
const ROOT_CREDENTIALS: [&str; 7] =
    ["ssh.authorized_keys.root", "passwd.", "sysusers.", "udev.", "sysctl.", "agetty.", "login."];

/// What getty only shows on the screen.
const SHOWN_CREDENTIALS: [&str; 2] = ["login.issue", "login.motd"];

/// Credentials that change the network (systemd-networkd and systemd-network-generator import them).
const NETWORK_CREDENTIALS: &str = "network.";

/// The name a credential has for the service that takes it: `tty.virtual.tty1.agetty.autologin` is
/// `agetty.autologin` for getty on tty1.
fn credential_name(name: &str) -> &str {
    let Some(rest) = name.strip_prefix("tty.") else { return name };
    for kind in ["agetty.", "login."] {
        if let Some(at) = rest.find(&format!(".{kind}")) {
            return &rest[at + 1..];
        }
    }
    name
}

/// At most this many credentials of one store are told one by one, and each is read up to this size.
const CREDENTIALS_SHOWN: usize = 50;
const CREDENTIAL_BYTES: u64 = 1024 * 1024;

/// The credential stores: a `tmpfiles.*` credential is judged as a tmpfiles.d file is (systemd-tmpfiles
/// carries out its lines as root at boot); the ones that change root's logins or rules are High,
/// any other Low. Only names, line numbers and the places written are shown, never what a
/// credential holds: it may be a password or a key.
pub fn check_credstore(ctx: &ScanCtx, col: &mut Collector) {
    for store in CREDSTORES {
        let names = ctx.sys.dir_names(store);
        let left = names.len().saturating_sub(CREDENTIALS_SHOWN);
        let encrypted = store.ends_with(".encrypted");
        for name in names.into_iter().take(CREDENTIALS_SHOWN) {
            let path = format!("{store}/{name}");
            if !ctx.sys.metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            if name.starts_with("tmpfiles.") && !encrypted {
                let text = ctx.sys.read_string_max(&path, CREDENTIAL_BYTES).unwrap_or_default();
                let found: Vec<String> = text
                    .lines()
                    .enumerate()
                    .filter_map(|(i, line)| {
                        guarded_change(line).map(|(what, target)| format!("line {}: {what} in {target}", i + 1))
                    })
                    .collect();
                if !found.is_empty() {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-TMPFILES", format!("A tmpfiles credential writes where root keeps its rules or keys: {path}"))
                            .path(&path)
                            .evidence(format!("{path}\n{}", clip(&found.join("\n"), 800)))
                            .about([format!("{path} {}", found.join("; "))])
                            .description("systemd-tmpfiles-setup.service takes the credentials named tmpfiles.* from systemd's credential store and carries out their lines as root at every boot, like the files of tmpfiles.d. A file written this way in the rules of sudo or PAM, the accounts, root's keys or the like gives root, and comes back after it is removed. Debian puts no credentials there. What the file holds is not shown here, since a credential may be a secret.")
                            .verify(Verify::cmd("ls -l").arg(&path))
                            .verify(Verify::cmd("sudo cat").arg(&path)),
                    );
                    continue;
                }
            }
            let (severity, why) = if name.starts_with("tmpfiles.") {
                (Severity::Medium, "systemd-tmpfiles carries out its lines as root at every boot")
            } else if !SHOWN_CREDENTIALS.contains(&credential_name(&name))
                && ROOT_CREDENTIALS.iter().any(|known| {
                    let name = credential_name(&name);
                    name == *known || (known.ends_with('.') && name.starts_with(known))
                })
            {
                (Severity::High, "a service of Debian's takes it in at start, and it changes who logs in as root or what runs as root")
            } else if name.starts_with(NETWORK_CREDENTIALS) {
                (Severity::Medium, "systemd-networkd takes it in at start, and it changes the network settings")
            } else {
                (Severity::Low, "a service takes it in when its unit asks for it by name")
            };
            col.push(
                Finding::new(severity, MODULE, "PERS-CREDSTORE", format!("A systemd credential is stored: {path}"))
                    .path(&path)
                    .evidence(format!("{path}{}\n{why}", if encrypted { " (encrypted)" } else { "" }))
                    .about([path.clone()])
                    .description(format!("systemd hands the files of its credential stores to services that ask for them by name: {why}. Debian puts none there. What the file holds is not shown, since a credential may be a password or a key; remove it unless you put it there yourself."))
                    .verify(Verify::cmd("ls -l").arg(store))
                    .verify(Verify::cmd("grep -rl").arg(&name).fixed("/etc/systemd /usr/lib/systemd/system")),
            );
        }
        if left > 0 {
            col.push(
                Finding::new(
                    Severity::Medium,
                    MODULE,
                    "PERS-CREDSTORE",
                    format!("{left} more systemd credentials in {store}"),
                )
                .path(store)
                .evidence(format!("{store}: {left} more than the {CREDENTIALS_SHOWN} shown"))
                .about([format!("{store} {left} more")])
                .description(format!("Only the first {CREDENTIALS_SHOWN} of a store are told one by one."))
                .verify(Verify::cmd("ls -l").arg(store)),
            );
        }
    }
}
