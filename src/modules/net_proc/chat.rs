//! Chat programs on the ports of IRC: an installed client is no backdoor port (see
//! [`crate::exceptions::is_chat_port`]).
//!
//! The program is known by its file, never by the name it shows: the file must be one that a
//! Debian package ships, with the content the package gave it, or a system Flatpak's. Shells,
//! interpreters and general network tools (the lists of the configuration, [`FETCHERS`] and
//! [`SSH_CLIENTS`]) send whatever they are told to, so they never count, even from a package. A
//! client written in Python or Perl runs under its interpreter: it counts only when the script it
//! runs is a package's and unchanged too, and nothing in its environment or on its command line
//! gives the interpreter other code. Foreign code in memory takes the exception away.

use super::ScanCtx;
use crate::exceptions::{comes_from, Origin};
use crate::modules::persistence::SUDO_CODE_VARIABLES;
use crate::modules::procwatch::FETCHERS;
use crate::modules::tunnels::SSH_CLIENTS;
use crate::pkgverify::{verify_paths, Verdict};
use crate::procinfo::{basename, runs_any_code, ProcInfo};
use std::time::SystemTime;

/// Interpreter options that take no code, file or module of their own: Python's `-u -B -s -S -I
/// -O` and Perl's `-w -T`. Any other option may bring code, so the client does not count.
const PLAIN_OPTION_LETTERS: &str = "uBsSIOwT";

/// Is this a chat client that a package installed, connected to a port of IRC?
pub(super) fn installed_chat_client(ctx: &ScanCtx, p: &ProcInfo, port: u16) -> bool {
    if !crate::exceptions::is_chat_port(port) || p.claimed().is_some() || p.forged() {
        return false;
    }
    // a deleted program file is not the one that the package's file now is
    let Some(exe) = p.exe.as_deref().filter(|e| !e.ends_with(" (deleted)")) else { return false };
    // the command, also when Debian's file has another name (`inetutils-telnet` is `telnet`)
    let name = crate::procinfo::command_of(basename(exe));
    let cfg = ctx.cfg;
    if cfg.is_shell(name) || FETCHERS.contains(&name) || SSH_CLIENTS.contains(&name) {
        return false;
    }
    let installed =
        if comes_from(exe, &[Origin::Flatpak]) { p.in_flatpak(ctx.sys) } else { unchanged_package_file(ctx, exe) };
    if !installed {
        return false;
    }
    if (cfg.is_interpreter(name) || runs_any_code(name))
        && !script(p).is_some_and(|s| unchanged_package_file(ctx, &s) && plain_environment(ctx, p))
    {
        return false;
    }
    p.foreign_code(ctx).is_some_and(|code| code.is_empty())
}

/// A file that a Debian package ships, with the content the package gave it.
fn unchanged_package_file(ctx: &ScanCtx, path: &str) -> bool {
    comes_from(path, &[Origin::Package])
        && matches!(
            verify_paths(ctx.sys, &[path.to_string()], SystemTime::UNIX_EPOCH).remove(path),
            Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })
        )
}

/// The script an interpreter runs: the first argument that is no option, as a full path (a
/// relative one from the process's working folder). `None` when an option may give it other code
/// (`-c`, `-e`, `-m` …) or there is no script.
fn script(p: &ProcInfo) -> Option<String> {
    let mut args = p.cmdline.iter().skip(1);
    let first = loop {
        let arg = args.next()?;
        if arg == "--" {
            break args.next()?;
        }
        match arg.strip_prefix('-') {
            Some(letters) if !letters.is_empty() && letters.chars().all(|c| PLAIN_OPTION_LETTERS.contains(c)) => {}
            Some(_) => return None,
            None => break arg,
        }
    };
    if first.starts_with('/') {
        return Some(first.clone());
    }
    let cwd = p.cwd.as_deref().filter(|c| c.starts_with('/') && !c.ends_with(" (deleted)"))?;
    Some(format!("{}/{first}", cwd.trim_end_matches('/')))
}

/// Does the environment give the interpreter no code of its own choosing (`PYTHONPATH`,
/// `PERL5OPT`, `LD_PRELOAD` …)? An environment that cannot be read does not count as plain.
fn plain_environment(ctx: &ScanCtx, p: &ProcInfo) -> bool {
    let Some(env) = p.read_file_bytes(ctx.sys, "environ") else { return false };
    env.split(|b| *b == 0).all(|var| {
        let var = String::from_utf8_lossy(var);
        let name = var.split('=').next().unwrap_or("");
        !SUDO_CODE_VARIABLES.iter().any(|v| name.starts_with(v))
    })
}
