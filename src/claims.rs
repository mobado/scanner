//! What a finding says about a process, judged with the scan's settings and the other processes: its
//! subject, what it was told to run, and the code it runs that is not its own.

use crate::exceptions;
use crate::finding::UNKNOWN;
use crate::procinfo::{browser_module_of, descriptor, runs_any_code, ProcInfo, CLAIM};
use crate::scanctx::ScanCtx;

/// The maximum part of a script file that is hashed. Scripts are rarely more than a few MiB, and a
/// hundred processes with a hundred large files must not slow the scan down.
const SCRIPT_BYTES: u64 = 16 * 1024 * 1024;
/// How much later than a process's start a file change may appear only because of the precision
/// of the two times.
const START_SLACK_NS: i128 = 20_000_000;

impl ProcInfo {
    /// The subject of a finding about this process: the user who runs it and its program file, not
    /// its process id. For a shell, an interpreter or a network tool, also what it was told to run,
    /// with the fingerprint of a script file, or where it reads its program from when it names
    /// none. The same script run by root is a different subject, and so are a script with different
    /// content and one changed after the process started.
    ///
    /// The user and the program file come from the kernel (`/proc/<pid>/status` and `exe`). **The
    /// command line is only what the process says**: it can be rewritten after the start
    /// (`setproctitle` does that), so a process can name a script it does not run, and the script
    /// may load other files that are not checked here. A subject that depends on the command line
    /// contains [`CLAIM`], and approving it never hides a High or Critical finding
    /// ([`crate::config::Config::judge`]).
    pub fn subject(&self, ctx: &ScanCtx) -> String {
        let program = self
            .exe_path()
            .map(str::to_string)
            .unwrap_or_else(|| format!("{} (program file unknown) {UNKNOWN}", self.display_name()));
        let acting = self
            .euid
            .filter(|euid| *euid != self.uid)
            .map(|euid| format!(" (acting as uid {euid})"))
            .unwrap_or_default();
        let who = format!("uid {}{acting}: {program}", self.uid);
        match self.task(ctx) {
            Some(task) => format!("{who} {task}"),
            None => who,
        }
    }

    /// For a shell, an interpreter or a network tool: "[command line: ...]" with what it claims to
    /// run, or "[command line names no script: ...]" with where it reads its program from.
    fn task(&self, ctx: &ScanCtx) -> Option<String> {
        use crate::display::clip_id;
        let names = self.candidate_names();
        let listed = names.iter().any(|n| ctx.cfg.is_shell(n) || ctx.cfg.is_interpreter(n));
        if !listed && !self.exe_basename().is_some_and(runs_any_code) {
            return None;
        }
        let said = |what: String| Some(format!("{CLAIM}: {what}]"));
        let unsaid = |parts: &[String]| {
            let loads = if parts.is_empty() { String::new() } else { format!("; {}", parts.join(" ")) };
            Some(format!("{CLAIM} names no script: {}{loads}]", self.input(ctx, 0)))
        };
        let named = |list: &[&str]| {
            names.iter().any(|n| {
                list.iter().any(|w| {
                    n == w || n.strip_prefix(w).is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
                })
            })
        };
        // for these tools every argument matters: where to connect, what to pass on
        if named(&["nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl"]) {
            let all = self.cmdline.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
            return if all.is_empty() { unsaid(&[]) } else { said(clip_id(&all, 200)) };
        }
        let shell = named(&["sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox", "rbash"]);
        let awk = named(&["awk", "gawk", "mawk"]);
        // options whose value is a file the program loads as code
        const LOADS: [&str; 6] = ["-r", "--require", "--import", "--loader", "--rcfile", "--init-file"];
        // options whose value is not a script
        const TAKES_VALUE: [&str; 6] = ["-W", "-X", "-o", "-I", "-cp", "-classpath"];
        // what is loaded besides the script, and subcommands before it
        let mut parts: Vec<String> = Vec::new();
        let mut words = self.cmdline.iter().skip(1).map(String::as_str);
        let mut subcommand = false;
        while let Some(word) = words.next() {
            // "-" and "sh -s": the program comes from stdin; what follows are its arguments
            if word == "-"
                || shell
                    && word.starts_with('-')
                    && !word.starts_with("--")
                    && word.contains('s')
                    && !word.contains('c')
            {
                break;
            }
            // "sh -c", "bash -lc"; "-e" is code for perl, node, ruby and lua, but not for a shell
            let code = if shell {
                word.starts_with('-') && !word.starts_with("--") && word.ends_with('c')
            } else {
                ["-c", "-e", "--eval"].contains(&word)
            };
            if code {
                parts.push(format!("{word} {}", clip_id(words.next().unwrap_or(""), 200)));
                return said(parts.join(" "));
            }
            if word == "-m" && !shell {
                let module = words.next().unwrap_or("");
                parts.push(format!("-m {}", clip_id(module, 100)));
                // Python looks in the working directory first
                let inside = module.replace('.', "/");
                parts.extend(
                    [format!("{inside}.py"), format!("{inside}/__main__.py")]
                        .iter()
                        .filter_map(|file| self.script(ctx, file, false))
                        .filter(|found| !found.contains("(file not found)")),
                );
                return said(parts.join(" "));
            }
            if word == "-jar" || awk && word == "-f" {
                let file = words.next().unwrap_or("");
                parts.push(format!("{word} {}", self.script(ctx, file, true).unwrap_or_default()));
                return said(parts.join(" "));
            }
            let loads = if LOADS.contains(&word) {
                words.next().map(|value| (word, value))
            } else {
                word.split_once('=').filter(|(option, _)| LOADS.contains(option))
            };
            if let Some((option, value)) = loads {
                parts.push(format!(
                    "{option} {}",
                    self.script(ctx, value, false).unwrap_or_else(|| clip_id(value, 100))
                ));
                continue;
            }
            if TAKES_VALUE.contains(&word) {
                words.next();
                continue;
            }
            // "/dev/stdin", or "/dev/fd/63" for another program's output
            if let Some(fd) = descriptor(word) {
                parts.push(self.input(ctx, fd));
                return said(parts.join(" "));
            }
            if word.starts_with('-') || word.starts_with('+') {
                continue;
            }
            // the script, or a word such as a subcommand
            let file = self.script(ctx, word, false);
            // "deno run x.ts", "busybox sh x": the script comes after the first word
            if file.is_none() && !subcommand && parts.is_empty() && named(&["deno", "bun", "busybox", "toybox"]) {
                subcommand = true;
                parts.push(clip_id(word, 200));
                continue;
            }
            parts.push(file.unwrap_or_else(|| clip_id(word, 200)));
            return said(parts.join(" "));
        }
        unsaid(&parts)
    }

    /// What an open descriptor of the process (0 is stdin) gives it to run.
    fn input(&self, ctx: &ScanCtx, fd: u32) -> String {
        // data that came through a pipe or socket is gone, whoever wrote it
        let Some(link) = self.fd_link(ctx.sys, fd) else {
            return format!("its input could not be seen {UNKNOWN}");
        };
        let piped = || {
            let writers = self.writers(ctx, &link);
            let by = if writers.is_empty() { "a program that was not found".to_string() } else { writers.join(", ") };
            format!("reads its program from a pipe, written by {by} {UNKNOWN}")
        };
        if link.starts_with("pipe:[") {
            return piped();
        }
        if link.starts_with("socket:[") {
            return format!("reads its program from a socket {UNKNOWN}");
        }
        if ["/dev/pts/", "/dev/tty", "/dev/console"].iter().any(|t| link.starts_with(t)) {
            return "interactive".into();
        }
        if link == "/dev/null" {
            return format!("its input is empty (/dev/null) {UNKNOWN}");
        }
        let path = link.strip_suffix(" (deleted)").unwrap_or(&link);
        if !path.starts_with('/')
            || ["/dev/null", "/proc/", "/sys/"].iter().any(|d| path.starts_with(d))
            || path.starts_with("/dev/") && !path.starts_with("/dev/shm/")
        {
            return format!("reads from {} {UNKNOWN}", crate::display::clip_id(&link, 200));
        }
        let shown = format!("reads its program from {}", crate::display::clip_id(&link, 200));
        // a file in a user's FUSE file system might never answer
        if ctx.sys.in_user_fuse(path) || self.mounts.as_ref().is_some_and(|m| m.in_fuse(path)) {
            return format!("{shown} (content not checked)");
        }
        // on the running system: exactly the file the process holds open, even if deleted since
        let opened =
            if ctx.sys.is_live() { ctx.sys.open_descriptor(self.pid, fd) } else { self.open_script(ctx.sys, path) };
        // found through the process's id: only if it is still the process that was read
        let opened = opened.and_then(|file| {
            self.is_still_there(ctx.sys)
                .then_some(file)
                .ok_or_else(|| std::io::Error::other("the process is not the one that was read"))
        });
        match opened {
            Ok(file) => match file.metadata() {
                Ok(m) if m.is_file() => format!("{shown} {}", self.fingerprint(ctx, file, &[])),
                _ => format!("{shown} (content not checked)"),
            },
            // a named pipe is not a regular file
            Err(_) if ctx.sys.metadata(path).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_fifo(&m.file_type())) => {
                piped()
            }
            Err(e) if self.mounts.is_some() => {
                format!("{shown} (the content of {path} could not be reviewed: own mount namespace, {e})")
            }
            Err(_) => format!("{shown} (content not checked)"),
        }
    }

    /// The programs that hold the other end of a pipe open for writing ("uid N: /usr/bin/curl").
    /// Their arguments are left out, since they may contain passwords.
    fn writers(&self, ctx: &ScanCtx, pipe: &str) -> Vec<String> {
        let writes = |other: &ProcInfo, fd: &str| {
            let info = other.read_file(ctx.sys, &format!("fdinfo/{fd}")).unwrap_or_default();
            // the open flags, in octal: 1 and 2 allow writing
            info.lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
                .is_some_and(|flags| flags & 3 != 0)
        };
        let mut found: Vec<String> = ctx
            .processes
            .iter()
            .filter(|p| p.pid != self.pid)
            .filter(|p| p.fd_links(ctx.sys).iter().any(|(fd, link)| link == pipe && writes(p, fd)))
            .map(|p| format!("uid {}: {}", p.uid, p.exe_path().unwrap_or("a program file that is unknown")))
            .collect();
        found.sort();
        found.dedup();
        found.truncate(5);
        found
    }

    /// "path (sha256 ...)" for a command line word that names a file, as the process sees it. A word
    /// that looks like a file (or `must` be one) and cannot be read says so; `None` for any other
    /// word.
    fn script(&self, ctx: &ScanCtx, word: &str, must: bool) -> Option<String> {
        const ENDINGS: [&str; 13] =
            [".py", ".pl", ".rb", ".sh", ".js", ".mjs", ".cjs", ".ts", ".php", ".lua", ".jar", ".tcl", ".awk"];
        let looks = must || word.contains('/') || ENDINGS.iter().any(|e| word.ends_with(e));
        let path = if word.starts_with('/') {
            word.to_string()
        } else {
            match &self.cwd {
                Some(cwd) if cwd.starts_with('/') => {
                    format!("{}/{}", cwd.trim_end_matches('/'), word.trim_start_matches("./"))
                }
                _ => return looks.then(|| format!("{} (content not checked)", crate::display::clip_id(word, 200))),
            }
        };
        let shown = crate::display::clip_id(&path, 200);
        match self.open_script(ctx.sys, &path) {
            Ok(file) => {
                // the links on the path: one that was pointed elsewhere and back is also a change
                let links: Vec<String> = match self.mounts {
                    Some(_) => Vec::new(),
                    None => path
                        .match_indices('/')
                        .map(|(at, _)| path[..at].to_string())
                        .chain([path.clone()])
                        .filter(|p| !p.is_empty())
                        .collect(),
                };
                Some(format!("{shown} {}", self.fingerprint(ctx, file, &links)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => looks.then(|| format!("{shown} (file not found)")),
            // in a mount namespace of its own: the content was not looked at, and it says why
            Err(e) if self.mounts.is_some() => looks
                .then(|| format!("{shown} (the content of {shown} could not be reviewed: own mount namespace, {e})")),
            // a folder, or something this user may not read
            Err(_) => looks.then(|| format!("{shown} (content not checked)")),
        }
    }

    /// "(sha256 ...)" of an open file, and whether it, or a link in `way`, changed after the process
    /// started; then the hash does not show what the process read. (A change updates a file's ctime,
    /// which can only be forged by setting the clock back.)
    fn fingerprint(&self, ctx: &ScanCtx, file: std::fs::File, way: &[String]) -> String {
        use std::os::unix::fs::MetadataExt;
        let nanos = |m: &std::fs::Metadata| i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
        let Ok(m) = file.metadata() else { return "(content not checked)".into() };
        let changed = self.started_ns(ctx.sys).is_some_and(|start| {
            let later = |m: &std::fs::Metadata| nanos(m) > start + START_SLACK_NS;
            later(&m)
                || way
                    .iter()
                    .any(|p| ctx.sys.symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink() && later(&m)))
        });
        let changed = if changed { " (changed after the process started)" } else { "" };
        match ctx.sys.sha256_once(file, SCRIPT_BYTES) {
            Some((hash, true)) => format!("(sha256 {hash}){changed}"),
            Some((hash, false)) => {
                format!("(sha256 {hash} of its first {} MiB, {} bytes in all){changed}", SCRIPT_BYTES >> 20, m.len())
            }
            None => format!("(content not checked){changed}"),
        }
    }

    /// Code this process runs from places the user's programs can write to, or from memory (see
    /// [`crate::mapped::odd_libraries`]): an injected library, a plugin,
    /// `LD_PRELOAD`; in a namespace made without root, also any file that is not the one its path
    /// names. Not the program file itself, an AppImage's own mounted files, a browser's video module
    /// where that browser keeps it, Qt's compiled QML in the programs that use it, or the graphics
    /// driver's code in installed programs that use it (see [`crate::exceptions`]). `None` when the
    /// memory maps cannot be read: then nothing is known.
    pub fn foreign_code(&self, ctx: &ScanCtx) -> Option<Vec<String>> {
        let (mut code, maps) = self.code_from_writable_places(ctx.sys)?;
        // anyone who creates a memory file chooses its name, so only a few installed programs that
        // compile QML may run memory files with Qt's name
        let installed = self.claimed().is_none() && self.exe_path().is_some_and(crate::exceptions::is_package_program);
        let compiles_qml = installed && self.is_program(&exceptions::QML_PROGRAMS) && crate::mapped::loads_qml(&maps);
        let draws_gl = installed && crate::mapped::loads_gl_driver(&maps);
        let module = browser_module_of(self, &ctx.accounts);
        code.retain(|path| {
            let file = path.strip_suffix(" (deleted)").unwrap_or(path);
            !(compiles_qml && path.starts_with("/memfd:JITCode:"))
                && !(draws_gl && path == exceptions::GL_DRIVER_MEMFD)
                && !module.as_ref().is_some_and(|m| m.accepts(file))
        });
        Some(code)
    }

    /// [`Self::is_program`], the program file is the one its path names, and the process is seen to
    /// run no foreign code: an installed program with such code in it does that code's bidding,
    /// whatever its file is. A process whose code cannot be seen does not count as clean either.
    /// Use this for every exception in the sensitive checks (saved passwords, the wallet, the
    /// keyboard).
    pub fn is_clean_program<S: AsRef<str>>(&self, ctx: &ScanCtx, names: &[S]) -> bool {
        self.claimed().is_none() && self.is_program(names) && self.foreign_code(ctx).is_some_and(|code| code.is_empty())
    }
}
