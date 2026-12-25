//! PAM's auth stacks worked through as libpam works them (`_pam_dispatch_aux`), with every module
//! that proves who someone is failing, as it does for a wrong password. A stack that can still end
//! in success lets whoever logs in through that service in without the password.
//!
//! Each module gets an explicit class: what it can answer in auth (success, failure, ignore, or "no
//! auth part"), and whether the answer depends on the user or the surroundings. The classes of
//! Debian's libpam-modules were tried against the real libpam. A module of no class is taken to
//! prove who logs in, and the service gets a note that it could not be judged fully.
//!
//! The work is per line, not per path: at each line of a stack only the few states libpam can be in
//! are kept (with one example path each), so a long stack takes time in proportion to its length.

use super::system::{pam_control_pairs, pam_lines, parse_pam_line, PAM_DIRS};
use super::MODULE;
use crate::exceptions::{PAM_PASSWORDLESS_BY_DESIGN, PAM_ROOTOK_HIGH, PAM_ROOTOK_QUIET};
use crate::finding::{Finding, Severity};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

/// Where PAM looks for a service's file: the administrator's folder first, then the vendors'.
const SERVICE_DIRS: [&str; 2] = ["/etc/pam.d", "/usr/lib/pam.d"];
/// How deep includes and substacks may go before a service is given up on (libpam stops at 16).
const DEPTH: usize = 16;
/// How many auth lines one service may have before it is given up on.
const LINES: usize = 50_000;
/// How many services a finding lists by name.
const NAMED: usize = 12;
/// How many services its evidence lists by name, with their conditions.
const LISTED: usize = 100;

/// What a module answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Success,
    /// An error, as `pam_unix` gives for a wrong password (`auth_err`), or any other error that the
    /// line's control names (`failures`).
    Fail,
    /// `PAM_IGNORE`.
    Ignore,
    /// `module_unknown`: the module has no auth part, or could not be loaded.
    Unknown,
}

impl Answer {
    /// The name of the return value in a `[value=action]` control.
    fn key(self) -> &'static str {
        match self {
            Answer::Success => "success",
            Answer::Fail => "auth_err",
            Answer::Ignore => "ignore",
            Answer::Unknown => "module_unknown",
        }
    }

    /// In words, a failure with the error it stands for when that is not `auth_err`.
    fn told_as(self, error: &str) -> String {
        match self {
            Answer::Fail if error != "auth_err" => format!("fails with {error}"),
            _ => self.told().to_string(),
        }
    }

    fn told(self) -> &'static str {
        match self {
            Answer::Success => "succeeds",
            Answer::Fail => "fails",
            Answer::Ignore => "is ignored",
            Answer::Unknown => "has no auth part",
        }
    }
}

use Answer::{Fail, Ignore, Success, Unknown};

/// What a module can answer, and why.
#[derive(Debug, Clone)]
struct Class {
    answers: Vec<Answer>,
    /// The answer depends on the user or the surroundings: what it depends on.
    condition: Option<String>,
    /// A success of this module is a cause worth naming (not a keyring that unlocks after the password).
    lets_in: bool,
    /// The one error a failure of this module is (pam_debug's `auth=perm_denied`); else every error
    /// the control names is tried.
    error: Option<&'static str>,
}

fn class(answers: &[Answer], lets_in: bool) -> Class {
    Class { answers: answers.to_vec(), condition: None, lets_in, error: None }
}

fn conditional(answers: &[Answer], condition: String) -> Class {
    Class { answers: answers.to_vec(), condition: Some(condition), lets_in: true, error: None }
}

/// The types of a PAM line that libpam knows (compared without regard to case).
const PAM_TYPES: [&str; 4] = ["auth", "account", "session", "password"];

/// The values a PAM module may return, by the names libpam and pam_debug give them.
const PAM_RETURNS: [&str; 32] = [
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
];

/// What pam_debug answers in auth: the value of its first `auth=` argument when that names a
/// return value (pam_debug(8)), else success.
fn pam_debug(args: &[String]) -> Class {
    let named = args
        .iter()
        .find_map(|a| a.strip_prefix("auth="))
        .and_then(|value| PAM_RETURNS.iter().find(|name| **name == value).copied())
        .unwrap_or("success");
    match named {
        "success" => class(&[Success], true),
        "ignore" => class(&[Ignore], false),
        "module_unknown" => class(&[Unknown], false),
        // libpam hands this back to the program at once: the stack goes no further
        "incomplete" => class(&[], false),
        error => Class { error: Some(error), ..class(&[Fail], false) },
    }
}

/// Modules that prove who someone is (a password, a fingerprint, a key, a code): they fail for
/// someone who does not have it.
const IDENTITY: [&str; 24] = [
    "pam_unix",
    "pam_sss",
    "pam_fprintd",
    "pam_u2f",
    "pam_ldap",
    "pam_krb5",
    "pam_winbind",
    "pam_google_authenticator",
    "pam_oath",
    "pam_yubico",
    "pam_p11",
    "pam_pkcs11",
    "pam_systemd_home",
    "pam_howdy",
    "pam_ssh_agent_auth",
    "pam_radius_auth",
    "pam_tacplus",
    "pam_otpw",
    "pam_mysql",
    "pam_pgsql",
    "pam_smbpass",
    "pam_usb",
    "pam_lastlog2",
    "pam_pwquality",
];

/// Modules without an auth part: libpam gets `module_unknown` from them.
const NO_AUTH: [&str; 16] = [
    "pam_limits",
    "pam_loginuid",
    "pam_motd",
    "pam_namespace",
    "pam_pwhistory",
    "pam_setquota",
    "pam_time",
    "pam_tty_audit",
    "pam_umask",
    "pam_xauth",
    "pam_systemd",
    "pam_mkhomedir",
    "pam_apparmor",
    "pam_elogind",
    "pam_cracklib",
    "pam_passwdqc",
];

/// Modules that only ignore (or refuse) in auth: they set something up and let the stack decide.
const NEUTRAL: [&str; 9] = [
    "pam_canonicalize_user",
    "pam_env",
    "pam_faildelay",
    "pam_group",
    "pam_issue",
    "pam_keyinit",
    "pam_mail",
    "pam_sepermit",
    "pam_warn",
];

/// Modules that take the password after it was checked (keyrings, encrypted folders) and say yes.
const AFTER_THE_PASSWORD: [&str; 7] =
    ["pam_gnome_keyring", "pam_kwallet", "pam_kwallet5", "pam_kwallet6", "pam_cap", "pam_ecryptfs", "pam_mount"];

/// What a module can answer in auth, by its name and arguments, in a service. `None`: of no class.
fn classify(module: &str, args: &[String], service: &str) -> Option<Class> {
    let has = |word: &str| args.iter().any(|a| a == word);
    let written = || format!("{module} {}", args.join(" ")).trim_end().to_string();
    let class = match module {
        m if IDENTITY.contains(&m) => class(&[Fail], false),
        m if NO_AUTH.contains(&m) => class(&[Unknown], false),
        m if NEUTRAL.contains(&m) => class(&[Ignore], false),
        m if AFTER_THE_PASSWORD.contains(&m) => class(&[Success, Ignore], false),
        "pam_debug" => pam_debug(args),
        "pam_permit" | "pam_stress" | "pam_localuser" | "pam_shells" | "pam_securetty" => class(&[Success], true),
        "pam_echo" => class(&[Success, Ignore], true),
        // pam_deny answers auth_err and nothing else
        "pam_deny" => Class { error: Some("auth_err"), ..class(&[Fail], false) },
        "pam_filter" | "pam_selinux" => class(&[Fail], false),
        "pam_nologin" => class(&[Ignore, Fail], false),
        "pam_faillock" if has("authfail") => class(&[Fail, Ignore], false),
        "pam_faillock" => class(&[Success], true),
        "pam_succeed_if" if super::system::always_true(args) => class(&[Success], true),
        "pam_succeed_if" | "pam_usertype" => conditional(&[Success, Fail], format!("the condition of {}", written())),
        "pam_exec" if args.iter().any(|a| a.starts_with('/')) => {
            conditional(&[Success, Fail], format!("what the program of {} answers", written()))
        }
        "pam_exec" => class(&[Fail], false),
        "pam_access" => {
            conditional(&[Success, Fail], format!("the rules of /etc/security/access.conf ({})", written()))
        }
        "pam_listfile" => conditional(&[Success, Fail], format!("the list of {}", written())),
        "pam_wheel" if has("trust") => {
            conditional(&[Success, Fail], format!("membership of the group of {} (wheel by default)", written()))
        }
        "pam_wheel" => conditional(&[Ignore, Fail], format!("membership of the group of {}", written())),
        "pam_rhosts" => conditional(
            &[Success, Fail],
            "the remote host and user being trusted in .rhosts or /etc/hosts.equiv".into(),
        ),
        "pam_timestamp" => conditional(&[Success, Fail], "a recent login on record (pam_timestamp)".into()),
        "pam_userdb" => conditional(&[Success, Fail], format!("the database of {}", written())),
        "pam_ftp" => {
            conditional(&[Success, Ignore, Fail], "the user name being one of the anonymous FTP names (pam_ftp)".into())
        }
        "pam_systemd_loadkey" => {
            conditional(&[Success, Fail], "a passphrase in the kernel keyring (pam_systemd_loadkey)".into())
        }
        "pam_rootok" if PAM_ROOTOK_QUIET.contains(&service) => class(&[Fail], false),
        "pam_rootok" if PAM_ROOTOK_HIGH.contains(&service) => {
            conditional(&[Success, Fail], "the caller already being root (pam_rootok)".into())
        }
        "pam_rootok" => class(&[Success], true),
        _ => return None,
    };
    Some(class)
}

/// The action a control takes for an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Ignore,
    Ok,
    Done,
    Bad,
    Die,
    Reset,
    Jump(usize),
}

fn action_named(word: &str) -> Action {
    match word {
        "ignore" => Action::Ignore,
        "ok" => Action::Ok,
        "done" => Action::Done,
        "die" => Action::Die,
        "reset" => Action::Reset,
        n => n.parse::<usize>().map(Action::Jump).unwrap_or(Action::Bad),
    }
}

/// The errors a failing module is tried with: `auth_err` (for every error the control does not
/// name), then each other error it names. Not `new_authtok_reqd` (a module asks for a new password
/// only after the right one), and not the values that are no error: `success`, `ignore`,
/// `module_unknown` and `incomplete` (libpam hands that back to the program, which asks again).
fn failures(control: &str) -> Vec<&'static str> {
    const NO_ERROR: [&str; 7] =
        ["success", "ignore", "module_unknown", "incomplete", "new_authtok_reqd", "default", "auth_err"];
    let mut names = vec!["auth_err"];
    if let Some(pairs) = control.strip_prefix('[').and_then(|c| c.strip_suffix(']')).and_then(pam_control_pairs) {
        for (name, _) in pairs {
            if !NO_ERROR.contains(&name) && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// What a control does for each answer (libpam's `_pam_parse_control` and the four keywords); a
/// failure as the error `error` (`auth_err` unless told).
fn action(control: &str, answer: Answer, error: &str) -> Action {
    let (ok, fail) = match control {
        "required" => (Action::Ok, Action::Bad),
        "requisite" => (Action::Ok, Action::Die),
        "sufficient" => (Action::Done, Action::Ignore),
        "optional" => (Action::Ok, Action::Ignore),
        c if c.starts_with('[') => {
            // one that libpam cannot parse makes every answer `bad`
            let inner = c.strip_prefix('[').and_then(|c| c.strip_suffix(']')).unwrap_or("");
            let Some(pairs) = pam_control_pairs(inner) else { return Action::Bad };
            // libpam's table: a value takes its own pair (the last one), else the first `default`
            // (a later one finds everything set), else `bad`
            return pairs
                .iter()
                .rev()
                .find(|(name, _)| *name == if answer == Answer::Fail { error } else { answer.key() })
                .or_else(|| pairs.iter().find(|(name, _)| *name == "default"))
                .map(|(_, word)| action_named(word))
                .unwrap_or(Action::Bad);
        }
        // a control libpam does not know makes every answer `bad`
        _ => return Action::Bad,
    };
    match answer {
        Answer::Success => ok,
        // pam(5): each keyword takes new_authtok_reqd as success (`ok`, `done` for sufficient),
        // though libpam keeps it as the status, so it is no success in the end
        Answer::Fail if error == "new_authtok_reqd" => ok,
        Answer::Ignore if matches!(control, "required" | "requisite") => Action::Ignore,
        _ => fail,
    }
}

/// libpam's impression of the stack so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Impression {
    Undecided,
    /// Positive, with success as the status: the stack succeeds if nothing else happens.
    Passed,
    /// Positive, with another status (an ignore taken as `ok`).
    PositiveOther,
    Negative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct State {
    impression: Impression,
    /// The path here went one way at a module whose answer depends on the user.
    conditional: bool,
}

/// One step of an example path: what the line answered and what came of it.
struct Step {
    text: String,
    /// The line, as `file:number`, when its step is a cause (a jump, an end, a module saying yes).
    cause: Option<String>,
    /// The condition a conditional module's answer stood for.
    condition: Option<String>,
    /// The step jumped or ended the stack.
    ends: bool,
}

/// An example path, shared between the paths that go on from it.
#[derive(Clone, Default)]
struct Path(Option<Rc<(Step, Path)>>);

impl Path {
    fn then(&self, step: Step) -> Path {
        Path(Some(Rc::new((step, self.clone()))))
    }

    fn steps(&self) -> Vec<&Step> {
        let mut out = Vec::new();
        let mut at = &self.0;
        while let Some(node) = at {
            out.push(&node.0);
            at = &node.1 .0;
        }
        out.reverse();
        out
    }
}

/// A line of a service's auth stack, with includes worked in.
enum Item {
    Module { place: String, text: String, control: String, class: Class },
    Substack(Vec<Item>),
}

/// What reading a service's stack found that keeps it from being judged fully.
#[derive(Default)]
struct Reading {
    /// (module, place) of modules of no class.
    unclassified: Vec<(String, String)>,
    /// Why the service could not be read to its end.
    stopped: Option<String>,
    lines: usize,
}

struct Context<'a> {
    ctx: &'a ScanCtx<'a>,
    service: String,
    /// Some module folder exists: a module file that is not there can be told from one that is.
    modules_known: bool,
}

impl Context<'_> {
    /// The file PAM reads for an include or a service: `/etc/pam.d` first, then `/usr/lib/pam.d`.
    fn file_of(&self, name: &str) -> Option<String> {
        if name.starts_with('/') {
            return self.ctx.sys.exists(name).then(|| name.to_string());
        }
        SERVICE_DIRS.iter().map(|d| format!("{d}/{name}")).find(|p| self.ctx.sys.exists(p))
    }

    fn module_present(&self, module: &str) -> bool {
        if !self.modules_known {
            return true;
        }
        if module.starts_with('/') {
            return self.ctx.sys.exists(module);
        }
        PAM_DIRS.iter().any(|d| self.ctx.sys.exists(format!("{d}/{}", module.trim_start_matches("./"))))
    }

    /// The auth lines of a file, includes worked in, substacks as their own block.
    fn read(&self, file: &str, depth: usize, reading: &mut Reading) -> Vec<Item> {
        let mut items = Vec::new();
        if depth > DEPTH {
            reading.stopped.get_or_insert_with(|| format!("includes go deeper than {DEPTH} files at {file}"));
            return items;
        }
        let Ok(text) = self.ctx.sys.read_string(file) else {
            reading.stopped.get_or_insert_with(|| format!("{file} could not be read"));
            return items;
        };
        for (lineno, line) in pam_lines(&text) {
            if reading.stopped.is_some() {
                break;
            }
            let trimmed = line.trim();
            let place = format!("{file}:{lineno}");
            if let Some(rest) = trimmed.strip_prefix("@include") {
                let Some(name) = rest.split_whitespace().next() else { continue };
                match self.file_of(name) {
                    Some(inner) => items.extend(self.read(&inner, depth + 1, reading)),
                    // libpam cannot build the stack, and lets no one in
                    None => items.push(failing(place, trimmed)),
                }
                continue;
            }
            let Some((ty, control, module, args)) = parse_pam_line(trimmed) else { continue };
            // libpam puts a line of a type it does not know (`-[auth]`, `--auth`, `auht`) in the
            // auth stack, the most sensitive, where it answers perm_denied without loading its
            // module; an include or a substack on such a line reads no file and counts as failed
            let known = PAM_TYPES.contains(&ty.as_str());
            if known && ty != "auth" {
                continue;
            }
            let must_fail = Class { error: Some("perm_denied"), ..class(&[Fail], false) };
            if !known && (control == "include" || control == "substack") {
                items.push(Item::Module {
                    place,
                    text: trimmed.to_string(),
                    control: "[default=bad]".into(),
                    class: must_fail,
                });
                continue;
            }
            // libpam reads the keywords as they are written: `Required` is no control it knows
            if control == "include" || control == "substack" {
                let Some(inner) = self.file_of(&module) else {
                    // libpam cannot build the stack, and lets no one in
                    items.push(failing(place, trimmed));
                    continue;
                };
                let block = self.read(&inner, depth + 1, reading);
                if control == "include" {
                    items.extend(block);
                } else {
                    items.push(Item::Substack(block));
                }
                continue;
            }
            reading.lines += 1;
            if reading.lines > LINES {
                reading.stopped.get_or_insert_with(|| format!("it has more than {LINES} auth lines"));
                break;
            }
            // a `-` line whose module is not installed only keeps libpam from logging it: the line
            // stays in the stack and answers module_unknown, as any line of a missing module does
            let present = self.module_present(&module);
            let name = crate::procinfo::basename(&module).trim_end_matches(".so").to_string();
            let class = if !known {
                must_fail
            } else if !present {
                class(&[Unknown], false)
            } else {
                classify(&name, &args, &self.service).unwrap_or_else(|| {
                    reading.unclassified.push((name.clone(), place.clone()));
                    // taken to prove who logs in: it fails for a wrong password
                    class(&[Fail], false)
                })
            };
            items.push(Item::Module { place, text: trimmed.to_string(), control, class });
        }
        items
    }
}

/// A line that ends the stack as failed: an include of a file that is not there.
fn failing(place: String, text: &str) -> Item {
    Item::Module { place, text: text.to_string(), control: "requisite".into(), class: class(&[Fail], false) }
}

/// What the action did, in words.
fn told(action: Action) -> String {
    match action {
        Action::Ignore => "no effect".into(),
        Action::Ok => "counted as passed".into(),
        Action::Done => "the check ends here".into(),
        Action::Bad => "counted as failed".into(),
        Action::Die => "the check ends here, failed".into(),
        Action::Reset => "the stack starts over".into(),
        Action::Jump(n) => format!("skips the next {n} line{}", if n == 1 { "" } else { "s" }),
    }
}

type States = BTreeMap<State, Path>;

fn keep(into: &mut States, state: State, path: Path) {
    into.entry(state).or_insert(path);
}

/// The states a block can be left in, from the states it is entered in. `base` is the impression
/// at the block's start (what `reset` goes back to).
fn run(items: &[Item], entry: States, base: Impression) -> States {
    let mut at: Vec<States> = (0..=items.len()).map(|_| States::new()).collect();
    at[0] = entry;
    let mut out = States::new();
    for i in 0..items.len() {
        let here = std::mem::take(&mut at[i]);
        if here.is_empty() {
            continue;
        }
        match &items[i] {
            Item::Substack(block) => {
                // a substack starts from the impression it is entered with, for `reset`
                let mut by_base: BTreeMap<Impression, States> = BTreeMap::new();
                for (state, path) in here {
                    by_base.entry(state.impression).or_default().insert(state, path);
                }
                for (inner_base, states) in by_base {
                    for (state, path) in run(block, states, inner_base) {
                        keep(&mut at[i + 1], state, path);
                    }
                }
            }
            Item::Module { place, text, control, class } => {
                for (state, path) in here {
                    // a failure as every error the control names; those that do the same are one
                    let mut moves: Vec<(Answer, &str, Action, Impression, Option<usize>)> = Vec::new();
                    for &answer in &class.answers {
                        let errors = match (answer, class.error) {
                            (Fail, Some(error)) => vec![error],
                            (Fail, None) => failures(control),
                            _ => vec![answer.key()],
                        };
                        for error in errors {
                            let action = action(control, answer, error);
                            if moves.iter().any(|m| m.0 == answer && m.2 == action) {
                                continue;
                            }
                            let (impression, next) = step(state.impression, answer, action, base, i, items.len());
                            moves.push((answer, error, action, impression, next));
                        }
                    }
                    // the answer matters only where the ways it can go part
                    let parts = moves.iter().any(|m| (m.3, m.4) != (moves[0].3, moves[0].4));
                    for (answer, error, action, impression, next) in moves {
                        let condition = class.condition.clone().filter(|_| parts);
                        let cause = (matches!(action, Action::Done | Action::Jump(_))
                            || (answer == Success && class.lets_in))
                            .then(|| place.clone());
                        let condition_told = match (&condition, answer) {
                            (Some(c), Success) => format!(" (when {c} lets it)"),
                            (Some(c), _) => format!(" (when {c} does not let it)"),
                            _ => String::new(),
                        };
                        let path = path.then(Step {
                            text: format!(
                                "{place}: {text} → {}{condition_told} → {}",
                                answer.told_as(error),
                                told(action)
                            ),
                            cause,
                            condition,
                            ends: matches!(action, Action::Done | Action::Jump(_)),
                        });
                        let state = State {
                            impression,
                            conditional: state.conditional || (class.condition.is_some() && parts),
                        };
                        match next {
                            Some(n) if n < items.len() => keep(&mut at[n], state, path),
                            _ => keep(&mut out, state, path),
                        }
                    }
                }
            }
        }
    }
    for (state, path) in std::mem::take(&mut at[items.len()]) {
        keep(&mut out, state, path);
    }
    out
}

/// libpam's step for one answer: the new impression, and the next line (`None`: the block ends).
fn step(
    impression: Impression,
    answer: Answer,
    action: Action,
    base: Impression,
    at: usize,
    len: usize,
) -> (Impression, Option<usize>) {
    use Impression::*;
    let positive = |imp: Impression| {
        if matches!(imp, Undecided | Passed) {
            if answer == Success {
                Passed
            } else {
                PositiveOther
            }
        } else {
            imp
        }
    };
    match action {
        Action::Ignore => (impression, Some(at + 1)),
        Action::Ok => (positive(impression), Some(at + 1)),
        Action::Done => {
            let imp = positive(impression);
            (imp, if imp == Negative { Some(at + 1) } else { None })
        }
        Action::Bad => (Negative, Some(at + 1)),
        Action::Die => (Negative, None),
        Action::Reset => (base, Some(at + 1)),
        // a jump over more lines than the block has left is a bad jump to libpam: the block (a
        // stack, or a substack, which the stack then takes as failed) fails, whatever came before.
        // An include is part of its block, so a jump past its end goes on after it
        Action::Jump(n) if at + 1 + n > len => (Negative, None),
        // in a stack that is not cached (auth), a jump leaves the impression as it was
        Action::Jump(n) => (impression, Some(at + 1 + n)),
    }
}

/// How a service lets someone in: the example path, and whether it holds only on a condition.
struct Way {
    service: String,
    path: Path,
    conditional: bool,
}

/// Works through every service's auth stack. Gives the lines (as `file:number`) that a finding was
/// made for, so the line-by-line checks do not report the same cause again.
pub fn check(ctx: &ScanCtx, col: &mut Collector) -> HashSet<String> {
    let mut services: BTreeMap<String, String> = BTreeMap::new();
    for dir in SERVICE_DIRS.iter().rev() {
        for name in ctx.sys.dir_names(dir) {
            // Debian's common-* files are parts that services include (pam-auth-update writes them);
            // no program logs in through them, and a fault in them shows in every service that does
            if name.starts_with('.') || name.starts_with("common-") || name.contains(".dpkg-") {
                continue;
            }
            // `/etc/pam.d` is read last, so its file of a name wins
            services.insert(name.clone(), format!("{dir}/{name}"));
        }
    }
    let modules_known = PAM_DIRS.iter().any(|d| ctx.sys.exists(d));
    let mut ways: Vec<Way> = Vec::new();
    let mut unclassified: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    let mut stopped: Vec<String> = Vec::new();
    let mut by_design: Vec<(String, BTreeSet<String>)> = Vec::new();
    for (service, file) in &services {
        if crate::deadline::passed() {
            col.gap("PAM: the time for this check ran out before every service's login stack was worked through");
            break;
        }
        let context = Context { ctx, service: service.clone(), modules_known };
        let mut reading = Reading::default();
        let items = context.read(file, 0, &mut reading);
        for (module, place) in reading.unclassified {
            unclassified.entry(module).or_insert_with(|| (place, BTreeSet::new())).1.insert(service.clone());
        }
        if let Some(why) = reading.stopped {
            stopped.push(format!("{service} ({why})"));
            continue;
        }
        let start = State { impression: Impression::Undecided, conditional: false };
        let ends = run(&items, States::from([(start, Path::default())]), Impression::Undecided);
        // an unconditional way in is told before one that holds only on a condition
        let Some((state, path)) = ends.into_iter().find(|(s, _)| s.impression == Impression::Passed) else { continue };
        if PAM_PASSWORDLESS_BY_DESIGN.contains(&service.as_str()) {
            // the files whose lines make the way through
            let files =
                path.steps().iter().filter_map(|s| s.text.split_once(':').map(|(f, _)| f.to_string())).collect();
            by_design.push((service.clone(), files));
        }
        ways.push(Way { service: service.clone(), path, conditional: state.conditional });
    }
    // the services that are passwordless by design, while the files of their way through are as
    // their package installed them (checked against dpkg's checksum, the conffiles' too)
    if !by_design.is_empty() {
        let files: Vec<String> = by_design.iter().flat_map(|(_, f)| f.iter().cloned()).collect();
        let verdicts = crate::pkgverify::verify_paths(ctx.sys, &files, std::time::UNIX_EPOCH);
        let shipped = |f: &String| {
            matches!(
                verdicts.get(f),
                Some(
                    crate::pkgverify::Verdict::MatchesButNoUpgrade { .. } | crate::pkgverify::Verdict::Upgraded { .. }
                )
            )
        };
        let as_shipped: HashSet<String> =
            by_design.into_iter().filter(|(_, files)| files.iter().all(shipped)).map(|(s, _)| s).collect();
        ways.retain(|w| !as_shipped.contains(&w.service));
    }
    for (module, (place, services)) in unclassified {
        col.note(format!(
            "PAM: the login stack of {} could not be judged fully: the module {module} ({place}) is of no known kind, so it was taken to prove who logs in, as a password does",
            listed(&services.into_iter().collect::<Vec<_>>()),
        ));
    }
    if !stopped.is_empty() {
        col.note(format!("PAM: these login stacks could not be judged: {}", listed(&stopped)));
    }
    report(col, ways)
}

fn listed(names: &[String]) -> String {
    listed_up_to(names, NAMED)
}

fn listed_up_to(names: &[String], most: usize) -> String {
    let mut text = names.iter().take(most).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > most {
        text.push_str(&format!(" and {} more", names.len() - most));
    }
    text
}

/// One finding per cause: the lines that let the stack through.
fn report(col: &mut Collector, ways: Vec<Way>) -> HashSet<String> {
    let mut groups: BTreeMap<Vec<String>, Vec<Way>> = BTreeMap::new();
    for way in ways {
        // the jumps and ends on the way; without them, the last module that said yes
        let steps = way.path.steps();
        let ends: Vec<String> = steps.iter().filter(|s| s.ends).filter_map(|s| s.cause.clone()).collect();
        let causes =
            if ends.is_empty() { steps.iter().rev().find_map(|s| s.cause.clone()).into_iter().collect() } else { ends };
        groups.entry(causes).or_default().push(way);
    }
    let mut lines = HashSet::new();
    for (causes, ways) in groups {
        lines.extend(causes.iter().cloned());
        let unconditional = ways.iter().any(|w| !w.conditional);
        let severity = if unconditional { Severity::Critical } else { Severity::High };
        let names: Vec<String> = ways
            .iter()
            .map(|w| {
                if w.conditional {
                    let conditions: BTreeSet<&str> =
                        w.path.steps().iter().filter_map(|s| s.condition.as_deref()).collect();
                    format!("{} (only on {})", w.service, conditions.into_iter().collect::<Vec<_>>().join(" and "))
                } else {
                    w.service.clone()
                }
            })
            .collect();
        let services: Vec<String> = ways.iter().map(|w| w.service.clone()).collect();
        let example = &ways[0];
        let path: Vec<String> = example.path.steps().iter().map(|s| format!("  {}", s.text)).collect();
        let files: BTreeSet<&str> = causes.iter().filter_map(|c| c.rsplit_once(':').map(|(f, _)| f)).collect();
        let mut finding = Finding::new(
            severity,
            MODULE,
            "PERS-PAM-BYPASS",
            format!("PAM lets logins through without the password: {}", listed(&services)),
        )
        .evidence(format!(
            "Services: {}\nThe way through {}, with every module that proves who logs in failing:\n{}\nThe check ends in success.",
            listed_up_to(&names, LISTED),
            example.service,
            path.join("\n"),
        ))
        .about(causes.iter().map(|c| format!("PAM line {c}")).collect::<Vec<_>>())
        .description(if unconditional {
            "The login rules were worked through as PAM works them, with the password (and every other module that proves who someone is) wrong: the stack still ends in success. Whoever logs in through these services gets in without the password, the classic PAM backdoor. Debian's own files never let a wrong password through."
        } else {
            "The login rules were worked through as PAM works them, with the password (and every other module that proves who someone is) wrong: the stack still ends in success for the users or situations named after each service. Those get in without the password. Debian's own files never let a wrong password through."
        })
        .verify(Verify::cmd("dpkg -V libpam-modules libpam-runtime"));
        for file in files {
            finding = finding.verify(Verify::cmd("cat").arg(file));
        }
        col.push(finding);
    }
    lines
}
