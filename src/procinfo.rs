//! Reads processes from /proc. Processes can disappear at any time, so every
//! read is tolerant: missing files give empty fields, never a panic.

use crate::finding::UNKNOWN;
use crate::modules::persistence::keys::in_writable_place;
use crate::modules::ScanCtx;
use crate::mounts::{self, executable_mappings, Mounts};
use crate::sys::SysRoot;
use serde::{Deserialize, Serialize};

/// The most of a script file that is hashed. Scripts are rarely more than a few MiB, and a
/// hundred processes with a hundred large files must not hold up the scan.
const SCRIPT_BYTES: u64 = 16 * 1024 * 1024;

/// What a subject holds when it rests on what the process says about itself (see
/// [`ProcInfo::subject`]).
pub const CLAIM: &str = "[command line";

/// Linux reports a process's start in ticks of a hundredth of a second.
const TICKS: u64 = 100;

/// How much later than a process's start a file's change may seem only because of how exactly
/// the two times are known.
const START_SLACK_NS: i128 = 20_000_000;

/// Flag in /proc/<pid>/stat that marks kernel threads.
pub const PF_KTHREAD: u64 = 0x0020_0000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    pub uid: u32,
    /// The user it acts as (it differs from `uid` in a SUID program, or one that has switched).
    #[serde(default)]
    pub euid: Option<u32>,
    /// When it started, in the kernel's ticks since the computer did (field 22 of
    /// /proc/<pid>/stat).
    #[serde(default)]
    pub start_ticks: Option<u64>,
    pub state: char,
    pub comm: String,
    pub cmdline: Vec<String>,
    /// Target of /proc/<pid>/exe, e.g. "/usr/bin/bash" or "/tmp/x (deleted)".
    pub exe: Option<String>,
    pub cwd: Option<String>,
    pub flags: u64,
    /// (fd number, socket inode) for every open socket.
    pub socket_fds: Vec<(u32, u64)>,
    /// Value of LD_PRELOAD in the process environment, if it can be read.
    pub ld_preload: Option<String>,
    /// Value of LD_LIBRARY_PATH in the process environment, if it can be read.
    #[serde(default)]
    pub ld_library_path: Option<String>,
    /// Could the fd directory be read? (Needs root for other users' processes.)
    pub fds_readable: bool,
    /// Set when the process has a mount namespace of its own, in which paths may be of anyone's
    /// making (see [`crate::mounts`]).
    #[serde(default)]
    pub mounts: Option<Mounts>,
}

impl ProcInfo {
    pub fn is_kernel_thread(&self) -> bool {
        if self.flags & PF_KTHREAD != 0 {
            return true;
        }
        (self.pid == 2 || self.ppid == 2) && self.exe.is_none() && self.cmdline.is_empty()
    }

    pub fn cmdline_str(&self) -> String {
        if self.cmdline.is_empty() {
            format!("[{}]", self.comm)
        } else {
            self.cmdline.join(" ")
        }
    }

    /// Has a running program wiped both its name and its command line, so that a process list
    /// cannot say what it is? (A process that is ending has no program file any more.)
    pub fn name_erased(&self) -> bool {
        let blank = |text: &str| text.chars().all(|c| c.is_whitespace() || c.is_control());
        self.state != 'Z'
            && !self.is_kernel_thread()
            && self.exe.is_some()
            && blank(&self.comm)
            && self.cmdline.iter().all(|a| blank(a))
    }

    pub fn exe_deleted(&self) -> bool {
        self.exe.as_deref().map(|e| e.ends_with(" (deleted)")).unwrap_or(false)
    }

    /// The path without " (deleted)".
    pub fn exe_path(&self) -> Option<&str> {
        self.exe.as_deref().map(|e| e.strip_suffix(" (deleted)").unwrap_or(e))
    }

    pub fn exe_basename(&self) -> Option<&str> {
        self.exe_path().map(basename)
    }

    /// The path the program file shows when it is not shown to be the file installed there.
    pub fn claimed(&self) -> Option<&str> {
        self.mounts.as_ref()?.claimed.as_deref()
    }

    /// Is that so in a namespace made without root, where anyone chooses what lies at a path?
    /// No path or name then earns anything, and a path that looks installed is shown in `exe` as
    /// leading through `/proc/<pid>/root`.
    pub fn forged(&self) -> bool {
        self.claimed().is_some() && self.mounts.as_ref().is_some_and(|m| m.user_made)
    }

    /// What a finding about this process is about: who runs it and the program file it runs,
    /// not its number. For a shell, an interpreter or a network tool also what it was told to
    /// run, with the fingerprint of a script file, or where it reads its program from when it
    /// names none. The same script run by root is another thing, and so are a script whose
    /// content differs and one that was changed after the process started.
    ///
    /// The user and the program file are the kernel's word (`/proc/<pid>/status` and `exe`).
    /// **The command line is only what the process says**: it can be rewritten after the start
    /// (`setproctitle` does), so a process can name a script it does not run, and the script
    /// may load other files that are not looked at here. A subject that rests on it holds
    /// [`CLAIM`], and approving it never hides a High or Critical finding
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

    /// For a shell, an interpreter or a network tool: "[command line: …]" with what it says it
    /// is to run, or "[command line names no script: …]" with where it reads that from.
    fn task(&self, ctx: &ScanCtx) -> Option<String> {
        use crate::modules::common::clip_id;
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
        // for these every argument says what is done: where to connect, what to hand over
        if named(&["nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl"]) {
            let all = self.cmdline.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
            return if all.is_empty() { unsaid(&[]) } else { said(clip_id(&all, 200)) };
        }
        let shell = named(&["sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox", "rbash"]);
        let awk = named(&["awk", "gawk", "mawk"]);
        // options whose value is a file the program loads as code
        const LOADS: [&str; 6] = ["-r", "--require", "--import", "--loader", "--rcfile", "--init-file"];
        // options whose value is no script
        const TAKES_VALUE: [&str; 6] = ["-W", "-X", "-o", "-I", "-cp", "-classpath"];
        // what is loaded besides the script, and subcommands before it
        let mut parts: Vec<String> = Vec::new();
        let mut words = self.cmdline.iter().skip(1).map(String::as_str);
        let mut subcommand = false;
        while let Some(word) = words.next() {
            // "-" and "sh -s": the program comes from the input; what follows is for it
            if word == "-"
                || shell
                    && word.starts_with('-')
                    && !word.starts_with("--")
                    && word.contains('s')
                    && !word.contains('c')
            {
                break;
            }
            // "sh -c", "bash -lc"; "-e" is code for perl, node, ruby and lua, not for a shell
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
                // Python looks in the working folder first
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
            // "/dev/stdin", or "/dev/fd/63" for the output of another program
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

    /// What an open descriptor of the process (0 is its input) gives it to run.
    fn input(&self, ctx: &ScanCtx, fd: u32) -> String {
        // what came through a pipe or a socket is gone, whoever wrote it
        let Some(link) = ctx.sys.read_link(format!("/proc/{}/fd/{fd}", self.pid)) else {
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
            return format!("reads from {} {UNKNOWN}", crate::modules::common::clip_id(&link, 200));
        }
        let shown = format!("reads its program from {}", crate::modules::common::clip_id(&link, 200));
        // a file in a person's FUSE file system might never answer
        if ctx.sys.in_user_fuse(path) || self.mounts.as_ref().is_some_and(|m| m.in_fuse(path)) {
            return format!("{shown} (content not checked)");
        }
        // on the running system the very file the process holds open, also one since removed
        let opened =
            if ctx.sys.is_live() { ctx.sys.open_descriptor(self.pid, fd) } else { self.open_script(ctx.sys, path) };
        match opened {
            Ok(file) => match file.metadata() {
                Ok(m) if m.is_file() => format!("{shown} {}", self.fingerprint(ctx, file, &[])),
                _ => format!("{shown} (content not checked)"),
            },
            // a named pipe is no plain file
            Err(_) if ctx.sys.metadata(path).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_fifo(&m.file_type())) => {
                piped()
            }
            Err(_) => format!("{shown} (content not checked)"),
        }
    }

    /// The programs that hold the other end of a pipe open for writing: "uid N: /usr/bin/curl".
    /// Their arguments are left out, as they may hold passwords.
    fn writers(&self, ctx: &ScanCtx, pipe: &str) -> Vec<String> {
        let writes = |pid: u32, fd: &str| {
            let info = ctx.sys.read_string(format!("/proc/{pid}/fdinfo/{fd}")).unwrap_or_default();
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
            .filter(|p| {
                ctx.sys.dir_names(format!("/proc/{}/fd", p.pid)).iter().any(|fd| {
                    ctx.sys.read_link(format!("/proc/{}/fd/{fd}", p.pid)).as_deref() == Some(pipe) && writes(p.pid, fd)
                })
            })
            .map(|p| format!("uid {}: {}", p.uid, p.exe_path().unwrap_or("a program file that is unknown")))
            .collect();
        found.sort();
        found.dedup();
        found.truncate(5);
        found
    }

    /// "path (sha256 …)" for a word of the command line that names a file, as the process sees
    /// it. A word that looks like a file's (or `must` be one) and cannot be read says so;
    /// `None` for any other word.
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
                _ => {
                    return looks
                        .then(|| format!("{} (content not checked)", crate::modules::common::clip_id(word, 200)))
                }
            }
        };
        let shown = crate::modules::common::clip_id(&path, 200);
        match self.open_script(ctx.sys, &path) {
            Ok(file) => {
                // the links on the way: one that was turned elsewhere and back is new as well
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
            // a folder, or something this user may not read
            Err(_) => looks.then(|| format!("{shown} (content not checked)")),
        }
    }

    /// "(sha256 …)" of an opened file, and whether it, or one of the links in `way`, was
    /// changed after the process started: then the hash does not show what the process read.
    /// (A change sets a file's change time, which only setting the clock back could forge.)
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

    /// When the process started, in nanoseconds since 1970: the time now, less how long the
    /// computer has been up, plus the process's start after that.
    ///
    /// The kernel counts a start from the boot, and the clock may have been set since: NTP
    /// usually steps it some seconds after boot. For a process that started before such a step
    /// this is off by the step, while a file's change time is in the clock of its own moment.
    /// A clock that was ahead and set back makes files changed shortly before such a start seem
    /// changed after it (a false "changed after the process started"); a clock that was behind
    /// and set forward hides a change made within that long after it. (`btime` in /proc/stat is
    /// worked out from the present clock too, so it would be no better.)
    fn started_ns(&self, sys: &SysRoot) -> Option<i128> {
        let ticks = self.start_ticks?;
        let uptime: f64 = sys.read_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos() as i128;
        Some(now - (uptime * 1e9) as i128 + i128::from(ticks) * i128::from(1_000_000_000 / TICKS))
    }

    /// Open the file at `path` as this process sees it, if its user may read it.
    fn open_script(&self, sys: &SysRoot, path: &str) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::MetadataExt;
        let reader = self.euid.unwrap_or(self.uid);
        let Some(mounts) = &self.mounts else { return sys.open_named_by(path, reader) };
        // in a mount namespace of its own the path can hold another file than here. It is
        // looked up there, without following any link, and only a file that its owner is
        // running, or that everyone may read, is read.
        let unread = || std::io::Error::other("not read in this mount namespace");
        if mounts.in_fuse(path) || sys.in_user_fuse(path) {
            return Err(unread());
        }
        let found = mounts::find_in_process_root(sys, self.pid, path)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let m = found.metadata()?;
        if !m.is_file() || !(m.mode() & 0o004 != 0 || m.uid() == reader && m.mode() & 0o400 != 0) {
            return Err(unread());
        }
        crate::sys::read_found(&found)
    }

    pub fn mount_note(&self) -> String {
        let Some(m) = &self.mounts else { return String::new() };
        match &m.claimed {
            None => String::new(),
            Some(path) if m.own_flatpak => format!("\n{path} is from a Flatpak installed for one person, whose files that person's programs can change, so it earns nothing"),
            Some(path) => format!("\nin its own mount namespace it shows {path} as its program, but the file that runs is not the one installed there, so it earns nothing"),
        }
    }

    /// The name of the program's own file, unless it runs whatever it is handed (an
    /// interpreter, a shell or the loader). Only `/proc/<pid>/exe` counts, which the kernel
    /// sets: a process chooses its `comm` (prctl) and `argv[0]` (`exec -a`) itself.
    pub fn program_name(&self) -> Option<&str> {
        self.exe_basename().filter(|name| !self.forged() && !runs_any_code(name))
    }

    /// Is the program's own file one of these? Use this wherever a name earns an exception; never
    /// `candidate_names` or `display_name`. Where the file lies is for the caller to judge.
    pub fn is_program<S: AsRef<str>>(&self, names: &[S]) -> bool {
        !self.forged() && self.exe_path().is_some_and(|exe| is_program_path(exe, names))
    }

    /// Code this process runs from places the user's programs can write to, or from memory (see
    /// [`crate::modules::persistence::keys::odd_libraries`]): a library slipped into it, a plugin,
    /// `LD_PRELOAD`; in a namespace made without root also any file that is not the one its path
    /// names. Not the program file itself, nor an AppImage's own mounted files, a browser's video
    /// module where that browser puts it, Qt's compiled QML in the programs that use it, or the
    /// graphics driver's code in installed programs that draw with it.
    /// `None` when the memory maps cannot be read: nothing is known then.
    pub fn foreign_code(&self, ctx: &ScanCtx) -> Option<Vec<String>> {
        let (mut code, maps) = self.code_from_writable_places(ctx.sys)?;
        // the name of a memory file is chosen by whoever makes it, so only a few installed
        // programs that compile QML may run memory files with Qt's name
        let installed = self.claimed().is_none()
            && self.exe_path().is_some_and(|e| e.starts_with("/usr/") && !e.starts_with("/usr/local/"));
        let compiles_qml =
            installed && self.is_program(&QML_PROGRAMS) && crate::modules::persistence::keys::loads_qml(&maps);
        let draws_gl = installed && crate::modules::persistence::keys::loads_gl_driver(&maps);
        let module = browser_module_of(self, &ctx.accounts);
        code.retain(|path| {
            let file = path.strip_suffix(" (deleted)").unwrap_or(path);
            !(compiles_qml && path.starts_with("/memfd:JITCode:"))
                && !(draws_gl && path == GL_DRIVER_MEMFD)
                && !module.as_ref().is_some_and(|m| m.accepts(file))
        });
        Some(code)
    }

    /// [`Self::foreign_code`] without the exceptions: for programs that handle keys and for
    /// whoever answers as the password wallet.
    pub fn foreign_code_strict(&self, sys: &SysRoot) -> Option<Vec<String>> {
        self.code_from_writable_places(sys).map(|(code, _)| code)
    }

    fn code_from_writable_places(&self, sys: &SysRoot) -> Option<(Vec<String>, String)> {
        // every running program has memory mappings: nothing to read means nothing was seen
        // a list too long to read whole could hide a mapping in the part left out
        let maps = sys.read_whole(format!("/proc/{}/maps", self.pid), 64 * 1024 * 1024).ok()?;
        let maps = Some(String::from_utf8_lossy(&maps).into_owned()).filter(|m| !m.trim().is_empty())?;
        let exe = self.exe_path();
        let own_mount = exe
            .and_then(|e| e.strip_prefix("/tmp/.mount_")?.split_once('/'))
            .map(|(name, _)| format!("/tmp/.mount_{name}/"));
        let mut code = crate::modules::persistence::keys::odd_libraries(&maps);
        code.retain(|path| {
            Some(path.strip_suffix(" (deleted)").unwrap_or(path)) != exe
                && !own_mount.as_deref().is_some_and(|m| path.starts_with(m))
        });
        // an installed program in a namespace somebody made: each file it runs has to be the one
        // its path names. (A program that is not the installed one gets no exceptions anyway.)
        if let Some(mounts) = self.mounts.as_ref().filter(|m| m.user_made && m.claimed.is_none()) {
            for mapping in executable_mappings(&maps) {
                if !code.iter().any(|c| c == mapping.path) && !mounts.maps_true(sys, self.pid, &mapping) {
                    code.push(mapping.path.to_string());
                }
            }
            code.sort();
            code.dedup();
        }
        Some((code, maps))
    }

    /// [`Self::is_program`], the program file is the one its path names, and the process is seen
    /// to run no foreign code: an installed program with such code in it does that code's bidding,
    /// whatever its file is. One whose code cannot be seen does not count as clean either. Use
    /// this for every exception in the sensitive checks (saved passwords, the wallet, the
    /// keyboard).
    pub fn is_clean_program<S: AsRef<str>>(&self, ctx: &ScanCtx, names: &[S]) -> bool {
        self.claimed().is_none() && self.is_program(names) && self.foreign_code(ctx).is_some_and(|code| code.is_empty())
    }

    /// Every name the process goes by: exe name, comm and argv[0]. The process chooses the last
    /// two itself, so they may only add suspicion (known malware, shells), never take it away.
    pub fn candidate_names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(b) = self.exe_basename() {
            v.push(b.to_string());
        }
        v.push(self.comm.clone());
        if let Some(a0) = self.cmdline.first() {
            v.push(basename(a0.trim_start_matches('-')).to_string());
        }
        v.sort();
        v.dedup();
        v
    }

    pub fn display_name(&self) -> String {
        self.exe_basename().map(|s| s.to_string()).unwrap_or_else(|| self.comm.clone())
    }
}

pub fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The memory file in which the graphics driver (OpenGL/EGL) of an installed program writes the
/// code it makes while it runs: the name is the driver's file name template, left unfilled.
const GL_DRIVER_MEMFD: &str = "/memfd:/.glXXXXXX (deleted)";

/// Installed programs whose QML is compiled to machine code in memory files while they run.
const QML_PROGRAMS: [&str; 17] = [
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "systemsettings",
    "krunner",
    "kscreenlocker_greet",
    "ksmserver-logout-greeter",
    "ksplashqml",
    "plasma-discover",
    "plasma-systemmonitor",
    "kinfocenter",
    "plasmawindowed",
    "spectacle",
    "sddm-greeter",
    "sddm-greeter-qt6",
    "xdg-desktop-portal-kde",
    "polkit-kde-authentication-agent-1",
];

/// Browsers that fetch the Widevine module (protected video) into their profile and load it:
/// (program file, profile folder in the user's home).
const BROWSER_PROFILES: [(&str, &str); 9] = [
    ("/opt/google/chrome/chrome", ".config/google-chrome"),
    ("/opt/google/chrome-beta/chrome", ".config/google-chrome-beta"),
    ("/opt/google/chrome-unstable/chrome", ".config/google-chrome-unstable"),
    // the Flatpak of Google Chrome
    ("/app/extra/chrome", ".var/app/com.google.Chrome/config/google-chrome"),
    ("/usr/lib/chromium/chromium", ".config/chromium"),
    ("/opt/brave.com/brave/brave", ".config/BraveSoftware/Brave-Browser"),
    ("/opt/microsoft/msedge/msedge", ".config/microsoft-edge"),
    ("/opt/vivaldi/vivaldi-bin", ".config/vivaldi"),
    ("/opt/vivaldi-snapshot/vivaldi-bin", ".config/vivaldi-snapshot"),
];

/// Where one browser, run by one user, keeps its video module.
pub struct BrowserModule {
    /// The folder holding one sub-folder per version.
    pub folder: String,
}

impl BrowserModule {
    /// Is `path` exactly `<folder>/<version>/_platform_specific/linux_<arch>/libwidevinecdm.so`?
    pub fn accepts(&self, path: &str) -> bool {
        let Some(rest) = path.strip_prefix(&self.folder).and_then(|r| r.strip_prefix('/')) else { return false };
        let parts: Vec<&str> = rest.split('/').collect();
        matches!(parts.as_slice(), [version, "_platform_specific", platform, "libwidevinecdm.so"]
            if !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.') && version.starts_with(|c: char| c.is_ascii_digit())
            && ["linux_x64", "linux_arm64", "linux_arm"].contains(platform))
    }
}

/// The video module folder of this process, if it is one of those browsers: its own profile in
/// the home of the user it runs as.
pub fn browser_module_of(p: &ProcInfo, accounts: &[Account]) -> Option<BrowserModule> {
    let exe = p.exe_path().filter(|_| p.claimed().is_none())?;
    let profile = BROWSER_PROFILES.iter().find(|(program, _)| *program == exe)?.1;
    let home = &accounts.iter().find(|a| a.uid == p.uid)?.home;
    (home.len() > 1).then(|| BrowserModule { folder: format!("{}/{profile}/WidevineCdm", home.trim_end_matches('/')) })
}

/// Interpreters and shells: what they do is decided by the script or command they are given.
const ANY_CODE: [&str; 33] = [
    "python", "pypy", "perl", "ruby", "node", "nodejs", "deno", "bun", "bash", "rbash", "sh", "dash", "zsh", "ksh",
    "mksh", "csh", "tcsh", "fish", "busybox", "toybox", "php", "lua", "luajit", "tclsh", "wish", "expect", "awk",
    "gawk", "mawk", "nawk", "java", "guile", "gjs",
];

/// Does this program file run whatever code it is handed? "python3.13" is python; the dynamic
/// loader (`ld-linux …`) runs any program.
pub fn runs_any_code(name: &str) -> bool {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    ANY_CODE.contains(&name)
        || ANY_CODE.contains(&stem)
        || ["ld-linux", "ld.so", "ld-musl"].iter().any(|loader| name.starts_with(loader))
}

/// Is the program file at `exe` one of these? Never for interpreters, whatever the list says.
pub fn is_program_path<S: AsRef<str>>(exe: &str, names: &[S]) -> bool {
    let name = basename(exe.strip_suffix(" (deleted)").unwrap_or(exe));
    !runs_any_code(name) && names.iter().any(|n| n.as_ref() == name)
}

/// All numeric directories in /proc (visible PIDs).
pub fn list_pids(sys: &SysRoot) -> Vec<u32> {
    let mut pids: Vec<u32> = sys.dir_names("/proc").into_iter().filter_map(|n| n.parse::<u32>().ok()).collect();
    pids.sort_unstable();
    pids
}

/// The descriptor a path stands for in the process that names it.
fn descriptor(path: &str) -> Option<u32> {
    if path == "/dev/stdin" {
        return Some(0);
    }
    ["/dev/fd/", "/proc/self/fd/"].iter().find_map(|start| path.strip_prefix(start)?.parse().ok())
}

/// Parse /proc/<pid>/stat. The command name can contain spaces and
/// parentheses, so we look for the last ')'.
pub fn parse_stat(content: &str) -> Option<(String, char, u32, u64)> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = content[open + 1..close].to_string();
    let rest: Vec<&str> = content[close + 1..].split_whitespace().collect();
    let state = rest.first()?.chars().next()?;
    let ppid = rest.get(1)?.parse().ok()?;
    let flags = rest.get(6).and_then(|f| f.parse().ok()).unwrap_or(0);
    Some((comm, state, ppid, flags))
}

/// A field from /proc/<pid>/status, e.g. "Uid" or "Tgid".
pub fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k == key).then_some(v.trim())
    })
}

/// Read a process. `None` if it has gone or cannot be read.
pub fn read_proc(sys: &SysRoot, pid: u32) -> Option<ProcInfo> {
    let base = format!("/proc/{pid}");
    let stat = sys.read_string(format!("{base}/stat")).ok();
    let status = sys.read_string(format!("{base}/status")).ok();
    if stat.is_none() && status.is_none() {
        return None;
    }

    let mut info = ProcInfo { pid, tgid: pid, state: '?', ..Default::default() };

    // field 22; the name in parentheses may contain spaces
    info.start_ticks = stat.as_deref().and_then(|s| s.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok());
    if let Some((comm, state, ppid, flags)) = stat.as_deref().and_then(parse_stat) {
        info.comm = comm;
        info.state = state;
        info.ppid = ppid;
        info.flags = flags;
    }
    if let Some(st) = status.as_deref() {
        if info.comm.is_empty() {
            info.comm = status_field(st, "Name").unwrap_or("").to_string();
        }
        if let Some(ids) = status_field(st, "Uid") {
            let mut ids = ids.split_whitespace().map(|id| id.parse::<u32>().ok());
            info.uid = ids.next().flatten().unwrap_or(0);
            info.euid = ids.next().flatten();
        }
        if let Some(t) = status_field(st, "Tgid") {
            info.tgid = t.parse().unwrap_or(pid);
        }
        if info.ppid == 0 {
            if let Some(p) = status_field(st, "PPid") {
                info.ppid = p.parse().unwrap_or(0);
            }
        }
    }
    if info.comm.is_empty() {
        info.comm = sys.read_string(format!("{base}/comm")).map(|s| s.trim().to_string()).unwrap_or_default();
    }

    if let Ok(raw) = sys.read_bytes(format!("{base}/cmdline")) {
        info.cmdline =
            raw.split(|b| *b == 0).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
    }
    info.exe = sys.read_link(format!("{base}/exe"));
    info.mounts = info.exe.as_deref().and_then(|exe| mounts::examine(sys, pid, exe));
    // a forged path that looks installed is shown as it can be reached from here, so that no
    // check mistakes it for the installed file; one in a place your programs write to stays as it
    // is, where it is looked at more closely
    if info.forged() && info.exe.as_deref().is_some_and(|exe| !in_writable_place(exe)) {
        info.exe = info.exe.map(|exe| format!("/proc/{pid}/root{exe}"));
    }
    info.cwd = sys.read_link(format!("{base}/cwd"));

    let fd_dir = sys.path(format!("{base}/fd"));
    if let Ok(rd) = std::fs::read_dir(&fd_dir) {
        info.fds_readable = true;
        for entry in rd.filter_map(|e| e.ok()) {
            let fd: u32 = match entry.file_name().to_string_lossy().parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if let Ok(target) = std::fs::read_link(entry.path()) {
                if let Some(inode) = parse_socket_link(&target.to_string_lossy()) {
                    info.socket_fds.push((fd, inode));
                }
            }
        }
        info.socket_fds.sort_unstable();
    }

    if let Ok(env) = sys.read_bytes(format!("{base}/environ")) {
        for var in env.split(|b| *b == 0) {
            let var = String::from_utf8_lossy(var);
            if let Some(v) = var.strip_prefix("LD_PRELOAD=") {
                if !v.trim().is_empty() {
                    info.ld_preload = Some(v.to_string());
                }
            }
            if let Some(v) = var.strip_prefix("LD_LIBRARY_PATH=") {
                if !v.trim().is_empty() {
                    info.ld_library_path = Some(v.to_string());
                }
            }
        }
    }
    Some(info)
}

/// "socket:[12345]" → 12345
pub fn parse_socket_link(target: &str) -> Option<u64> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// The scanner's own executable on the live system – its own processes
/// (including the root copy started through sudo) are not reported.
pub fn own_exe(sys: &SysRoot) -> Option<String> {
    if !sys.is_live() {
        return None;
    }
    std::env::current_exe().ok().map(|p| p.display().to_string())
}

/// All visible processes (not threads).
pub fn snapshot(sys: &SysRoot) -> Vec<ProcInfo> {
    list_pids(sys).into_iter().filter_map(|pid| read_proc(sys, pid)).collect()
}

/// Account from /etc/passwd: (name, uid, gid, home, shell).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn read_accounts(sys: &SysRoot) -> Vec<Account> {
    let text = match sys.read_string("/etc/passwd") {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(Account {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_string(),
                shell: f[6].to_string(),
            })
        })
        .collect()
}

pub fn user_name(accounts: &[Account], uid: u32) -> String {
    accounts.iter().find(|a| a.uid == uid).map(|a| a.name.clone()).unwrap_or_else(|| uid.to_string())
}
