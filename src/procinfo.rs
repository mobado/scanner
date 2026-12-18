//! Reading processes from /proc. Processes can exit at any moment, so every read is tolerant:
//! missing files give empty fields, never a panic.

use crate::exceptions;
use crate::finding::UNKNOWN;
use crate::mapped::in_writable_place;
use crate::modules::ScanCtx;
use crate::mounts::{self, executable_mappings, Mounts};
use crate::sys::SysRoot;
use serde::{Deserialize, Serialize};

/// The maximum part of a script file that is hashed. Scripts are rarely more than a few MiB, and a
/// hundred processes with a hundred large files must not slow the scan down.
const SCRIPT_BYTES: u64 = 16 * 1024 * 1024;

/// Marks a subject that depends on what the process says about itself (see [`ProcInfo::subject`]).
pub const CLAIM: &str = "[command line";

/// The kernel reports a process's start time in ticks of 1/100 second.
const TICKS: u64 = 100;

/// How much later than a process's start a file change may appear only because of the precision
/// of the two times.
const START_SLACK_NS: i128 = 20_000_000;

/// Flag in /proc/<pid>/stat that marks kernel threads.
pub const PF_KTHREAD: u64 = 0x0020_0000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    pub uid: u32,
    /// The effective user id (differs from `uid` for a SUID program, or one that switched user).
    #[serde(default)]
    pub euid: Option<u32>,
    /// Start time, in kernel ticks since boot (field 22 of /proc/<pid>/stat).
    #[serde(default)]
    pub start_ticks: Option<u64>,
    /// The device and inode of the program file (`/proc/<pid>/exe`) when the process was read: a
    /// process that runs another program has the same start time.
    #[serde(default)]
    pub exe_id: Option<(u64, u64)>,
    pub state: char,
    pub comm: String,
    pub cmdline: Vec<String>,
    /// Target of /proc/<pid>/exe, such as "/usr/bin/bash" or "/tmp/x (deleted)".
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
    /// Could the fd directory be read? (Other users' processes need root.)
    pub fds_readable: bool,
    /// Set when the process has its own mount namespace, where paths may lead to files of anyone's
    /// choosing (see [`crate::mounts`]).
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

    /// Has a running program cleared both its name and its command line, so that a process list
    /// cannot tell what it is? (An exiting process has no program file any more.)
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

    /// Is this still the process that was read when the scan began? Its start time is read again
    /// and compared with the one kept. The files of a process are read seconds or minutes after the
    /// process list (by the modules), and a pid can be given to a new process in between: a
    /// reading that is not followed by this check may belong to another process. When no start time
    /// was kept the answer is `false` on the running system (a process that cannot be told from a new
    /// one is not trusted to be the same; `read_proc` accepts no such process there) and `true` in a
    /// folder that is not the running system, where no process is running to be replaced.
    pub fn is_still_there(&self, sys: &SysRoot) -> bool {
        let Some(started) = self.start_ticks else { return !sys.is_live() };
        let same_start = sys.read_string(format!("/proc/{}/stat", self.pid)).ok().as_deref().and_then(start_ticks_of)
            == Some(started);
        // ... and the same program file: execve() keeps the start time
        same_start && self.exe_id.is_none_or(|id| program_file(sys, self.pid) == Some(id))
    }

    /// The text of `/proc/<pid>/<name>` (`status`, `cgroup`...), only if the process is still this
    /// one after it was read (see [`Self::is_still_there`]).
    pub fn read_file(&self, sys: &SysRoot, name: &str) -> Option<String> {
        let text = sys.read_string(format!("/proc/{}/{name}", self.pid)).ok()?;
        self.is_still_there(sys).then_some(text)
    }

    /// The bytes of `/proc/<pid>/<name>` (`environ`), checked as [`Self::read_file`] is.
    pub fn read_file_bytes(&self, sys: &SysRoot, name: &str) -> Option<Vec<u8>> {
        let bytes = sys.read_bytes(format!("/proc/{}/{name}", self.pid)).ok()?;
        self.is_still_there(sys).then_some(bytes)
    }

    /// The whole of `/proc/<pid>/<name>` (`maps`) up to `limit` bytes, or nothing if it is longer or
    /// the process is not the same any more.
    pub fn read_file_whole(&self, sys: &SysRoot, name: &str, limit: u64) -> Option<Vec<u8>> {
        let bytes = sys.read_whole(format!("/proc/{}/{name}", self.pid), limit).ok()?;
        self.is_still_there(sys).then_some(bytes)
    }

    /// Where one descriptor of the process leads, checked as [`Self::read_file`] is.
    pub fn fd_link(&self, sys: &SysRoot, fd: u32) -> Option<String> {
        let link = sys.read_link(format!("/proc/{}/fd/{fd}", self.pid))?;
        self.is_still_there(sys).then_some(link)
    }

    /// What the descriptors of the process lead to: (number, link text), checked at the end.
    pub fn fd_links(&self, sys: &SysRoot) -> Vec<(String, String)> {
        let links: Vec<(String, String)> = sys
            .dir_names(format!("/proc/{}/fd", self.pid))
            .into_iter()
            .filter_map(|fd| sys.read_link(format!("/proc/{}/fd/{fd}", self.pid)).map(|target| (fd, target)))
            .collect();
        if self.is_still_there(sys) {
            links
        } else {
            Vec::new()
        }
    }

    /// The path without " (deleted)".
    pub fn exe_path(&self) -> Option<&str> {
        self.exe.as_deref().map(|e| e.strip_suffix(" (deleted)").unwrap_or(e))
    }

    pub fn exe_basename(&self) -> Option<&str> {
        self.exe_path().map(basename)
    }

    /// The path the program file claims, when it is not shown to be the file installed there.
    pub fn claimed(&self) -> Option<&str> {
        self.mounts.as_ref()?.claimed.as_deref()
    }

    /// Is that the case in a namespace made without root, where anyone decides what is at a path?
    /// Then no path or name earns any exception, and a path that looks installed is shown in `exe`
    /// as leading through `/proc/<pid>/root`.
    pub fn forged(&self) -> bool {
        self.claimed().is_some() && self.mounts.as_ref().is_some_and(|m| m.user_made)
    }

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
            return format!("reads from {} {UNKNOWN}", crate::modules::common::clip_id(&link, 200));
        }
        let shown = format!("reads its program from {}", crate::modules::common::clip_id(&link, 200));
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
                _ => {
                    return looks
                        .then(|| format!("{} (content not checked)", crate::modules::common::clip_id(word, 200)))
                }
            }
        };
        let shown = crate::modules::common::clip_id(&path, 200);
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

    /// The process start time in nanoseconds since 1970: the current time, minus the uptime, plus
    /// the process's start offset after boot.
    ///
    /// The kernel counts the start from boot, and the clock may have been adjusted since: NTP
    /// usually steps it a few seconds after boot. For a process started before such a step, the
    /// result is off by the step, while a file's ctime uses the clock of its own moment. A clock
    /// that was ahead and was set back makes files changed shortly before the start look changed
    /// after it (a false "changed after the process started"); a clock that was behind and was set
    /// forward hides a change made within that offset after the start. (`btime` in /proc/stat is
    /// also derived from the current clock, so it would be no better.)
    pub(crate) fn started_ns(&self, sys: &SysRoot) -> Option<i128> {
        let ticks = self.start_ticks?;
        let uptime: f64 = sys.read_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos() as i128;
        Some(now - (uptime * 1e9) as i128 + i128::from(ticks) * i128::from(1_000_000_000 / TICKS))
    }

    /// The groups the process holds, from its status (`Groups:`, and its group id), read as
    /// [`Self::read_file`] reads, so that it is still the same process.
    fn groups(&self, sys: &SysRoot) -> Vec<u32> {
        let Some(status) = self.read_file(sys, "status") else { return Vec::new() };
        let mut groups: Vec<u32> = Vec::new();
        for line in status.lines() {
            if let Some(list) = line.strip_prefix("Groups:") {
                groups.extend(list.split_whitespace().filter_map(|g| g.parse::<u32>().ok()));
            } else if let Some(ids) = line.strip_prefix("Gid:") {
                // real, effective, saved, file system
                groups.extend(ids.split_whitespace().filter_map(|g| g.parse::<u32>().ok()));
            }
        }
        groups
    }

    /// Open the file at `path` as this process sees it, if its user may read it.
    fn open_script(&self, sys: &SysRoot, path: &str) -> std::io::Result<std::fs::File> {
        let reader = self.euid.unwrap_or(self.uid);
        let Some(mounts) = &self.mounts else { return sys.open_named_by(path, reader) };
        // in its own mount namespace the path can lead to a different file than here; it is looked
        // up there without following links, and only read if its owner is running it or everyone
        // may read it
        if mounts.table_unknown {
            return Err(std::io::Error::other("its mount table could not be read in full"));
        }
        if mounts.in_fuse(path) || sys.in_user_fuse(path) {
            return Err(std::io::Error::other("it is in a FUSE file system"));
        }
        let found = mounts::find_in_process_root(sys, self.pid, path)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let m = found.metadata()?;
        if !m.is_file() {
            return Err(std::io::Error::other("it is not a regular file"));
        }
        // read by the process's user as the system reads it: owner, group (the groups the process
        // holds, from its status) and access list, on the file that was found in the process's root
        if !sys.may_read_as(&found, reader, &self.groups(sys)) {
            return Err(std::io::Error::other("the process's user may not read it"));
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

    /// The name of the program file, unless it runs whatever it is given (an interpreter, a shell
    /// or the dynamic loader). Only `/proc/<pid>/exe` counts, which the kernel sets; a process
    /// chooses its `comm` (prctl) and `argv[0]` (`exec -a`) itself.
    pub fn program_name(&self) -> Option<&str> {
        self.exe_basename().filter(|name| !self.forged() && !runs_any_code(name))
    }

    /// Is the program file one of these? Use this wherever a name earns an exception, never
    /// `candidate_names` or `display_name`. The caller judges where the file is.
    pub fn is_program<S: AsRef<str>>(&self, names: &[S]) -> bool {
        !self.forged() && self.exe_path().is_some_and(|exe| is_program_path(exe, names))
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
        let installed = self.claimed().is_none()
            && self.exe_path().is_some_and(|e| e.starts_with("/usr/") && !e.starts_with("/usr/local/"));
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

    /// [`Self::foreign_code`] without the exceptions: for programs that handle keys, and for the
    /// owner of the password wallet's bus name.
    pub fn foreign_code_strict(&self, sys: &SysRoot) -> Option<Vec<String>> {
        self.code_from_writable_places(sys).map(|(code, _)| code)
    }

    /// The address ranges of this process that are writable and executable and belong to no file,
    /// from its `maps` (see [`crate::mapped::anonymous_rwx`]). `None` when the list could not be
    /// read whole.
    pub fn anonymous_exec(&self, sys: &SysRoot) -> Option<Vec<String>> {
        let maps = self.read_file_whole(sys, "maps", 64 * 1024 * 1024)?;
        Some(crate::mapped::anonymous_rwx(&String::from_utf8_lossy(&maps)))
    }

    /// Does the process run in a Flatpak: has its own root a `/.flatpak-info`?
    ///
    /// A `/.flatpak-info` is a file anyone can make in a root of their own, so it is not enough: the
    /// process's `/app` must be mounted, according to its own mount table, from a Flatpak
    /// installation (`/var/lib/flatpak/app/` or `~/.local/share/flatpak/app/`).
    pub fn in_flatpak(&self, sys: &SysRoot) -> bool {
        crate::mounts::find_in_process_root(sys, self.pid, "/.flatpak-info").is_some()
            && crate::mounts::app_is_from_flatpak(sys, self.pid)
            && self.is_still_there(sys)
    }

    fn code_from_writable_places(&self, sys: &SysRoot) -> Option<(Vec<String>, String)> {
        // every running program has memory mappings, so an empty list means nothing was seen;
        // a list too long to read whole could hide a mapping in the part left out
        let maps = self.read_file_whole(sys, "maps", 64 * 1024 * 1024)?;
        let maps = Some(String::from_utf8_lossy(&maps).into_owned()).filter(|m| !m.trim().is_empty())?;
        let exe = self.exe_path();
        let own_mount = exe
            .and_then(|e| e.strip_prefix("/tmp/.mount_")?.split_once('/'))
            .map(|(name, _)| format!("/tmp/.mount_{name}/"));
        let mut code = crate::mapped::odd_libraries(&maps);
        code.retain(|path| {
            Some(path.strip_suffix(" (deleted)").unwrap_or(path)) != exe
                && !own_mount.as_deref().is_some_and(|m| path.starts_with(m))
        });
        // an installed program in a namespace someone made: each file it runs must be the one its
        // path names (a program that is not the installed one gets no exceptions anyway)
        if let Some(mounts) = self.mounts.as_ref().filter(|m| m.user_made && m.claimed.is_none()) {
            for mapping in executable_mappings(&maps) {
                if !code.iter().any(|c| c == mapping.path) && !mounts.maps_true(sys, self.pid, &mapping) {
                    code.push(mapping.path.to_string());
                }
            }
            code.sort();
            code.dedup();
        }
        // the mappings were looked at one by one, after the maps were read: only if it is still this process
        self.is_still_there(sys).then_some((code, maps))
    }

    /// [`Self::is_program`], the program file is the one its path names, and the process is seen to
    /// run no foreign code: an installed program with such code in it does that code's bidding,
    /// whatever its file is. A process whose code cannot be seen does not count as clean either.
    /// Use this for every exception in the sensitive checks (saved passwords, the wallet, the
    /// keyboard).
    pub fn is_clean_program<S: AsRef<str>>(&self, ctx: &ScanCtx, names: &[S]) -> bool {
        self.claimed().is_none() && self.is_program(names) && self.foreign_code(ctx).is_some_and(|code| code.is_empty())
    }

    /// Every name the process uses: program file name, comm and argv[0]. The process chooses the
    /// last two itself, so they may only add suspicion (known malware, shells), never remove it.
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

/// Where one browser, run by one user, keeps its video module.
pub struct BrowserModule {
    /// The folder with one subfolder per version.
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

/// The video module folder of this process, if it is one of those browsers: its own profile in the
/// home folder of the user it runs as.
pub fn browser_module_of(p: &ProcInfo, accounts: &[Account]) -> Option<BrowserModule> {
    let exe = p.exe_path().filter(|_| p.claimed().is_none())?;
    let profile = exceptions::BROWSER_PROFILES.iter().find(|(program, _)| *program == exe)?.1;
    let home = &accounts.iter().find(|a| a.uid == p.uid)?.home;
    (home.len() > 1).then(|| BrowserModule { folder: format!("{}/{profile}/WidevineCdm", home.trim_end_matches('/')) })
}

/// Interpreters and shells: what they do depends on the script or command they are given.
const ANY_CODE: [&str; 33] = [
    "python", "pypy", "perl", "ruby", "node", "nodejs", "deno", "bun", "bash", "rbash", "sh", "dash", "zsh", "ksh",
    "mksh", "csh", "tcsh", "fish", "busybox", "toybox", "php", "lua", "luajit", "tclsh", "wish", "expect", "awk",
    "gawk", "mawk", "nawk", "java", "guile", "gjs",
];

/// Does this program run whatever code it is given? "python3.13" counts as python; the dynamic
/// loader (`ld-linux ...`) runs any program.
pub fn runs_any_code(name: &str) -> bool {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    ANY_CODE.contains(&name)
        || ANY_CODE.contains(&stem)
        || ["ld-linux", "ld.so", "ld-musl"].iter().any(|loader| name.starts_with(loader))
}

/// Is the program file at `exe` one of these? Never true for interpreters, whatever the list says.
pub fn is_program_path<S: AsRef<str>>(exe: &str, names: &[S]) -> bool {
    let name = basename(exe.strip_suffix(" (deleted)").unwrap_or(exe));
    !runs_any_code(name) && names.iter().any(|n| n.as_ref() == name)
}

/// All numeric folders in /proc (visible process ids).
pub fn list_pids(sys: &SysRoot) -> Vec<u32> {
    let mut pids: Vec<u32> = sys.dir_names("/proc").into_iter().filter_map(|n| n.parse::<u32>().ok()).collect();
    pids.sort_unstable();
    pids
}

/// The descriptor number a path refers to in the process that names it.
fn descriptor(path: &str) -> Option<u32> {
    if path == "/dev/stdin" {
        return Some(0);
    }
    ["/dev/fd/", "/proc/self/fd/"].iter().find_map(|start| path.strip_prefix(start)?.parse().ok())
}

/// Parse /proc/<pid>/stat. The command name can contain spaces and parentheses, so the last ')'
/// marks its end.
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

/// A field of /proc/<pid>/status, such as "Uid" or "Tgid".
pub fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k == key).then_some(v.trim())
    })
}

/// The start time of a process (field 22 of its `stat`, in clock ticks since boot). The name in
/// parentheses may contain spaces, so the fields are counted from its end.
/// The device and inode of the file a process runs, as the kernel names them.
fn program_file(sys: &SysRoot, pid: u32) -> Option<(u64, u64)> {
    crate::mounts::FileId::of(sys, &format!("/proc/{pid}/exe")).map(|id| (id.dev, id.ino))
}

pub(crate) fn start_ticks_of(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// Read a process. `None` if it has exited, cannot be read, or was replaced by another process with
/// the same id while it was read.
///
/// The files of a process are read one after another through `/proc/<pid>/...`, a few milliseconds
/// in all. A pid is given to a new process once the old one is gone, so in principle a file could be
/// read from another process than the first. The start time is read again at the end: if it is not
/// the same, or the process is gone, nothing of what was read is taken.
pub fn read_proc(sys: &SysRoot, pid: u32) -> Option<ProcInfo> {
    read_proc_checked(sys, pid, || {})
}

/// [`read_proc`], where `between` runs after the files are read and before the start time is checked
/// again (a test uses it to replace the process at that moment).
pub fn read_proc_checked(sys: &SysRoot, pid: u32, between: impl FnOnce()) -> Option<ProcInfo> {
    let base = format!("/proc/{pid}");
    let stat = sys.read_string(format!("{base}/stat")).ok();
    let status = sys.read_string(format!("{base}/status")).ok();
    if stat.is_none() && status.is_none() {
        return None;
    }

    let mut info = ProcInfo { pid, tgid: pid, state: '?', ..Default::default() };

    // field 22; the process name in parentheses may contain spaces
    info.start_ticks = stat.as_deref().and_then(start_ticks_of);
    info.exe_id = program_file(sys, pid);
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
    // a forged path that looks installed is shown as reachable from here, so that no check mistakes
    // it for the installed file; a path in a place the user's programs can write to stays as it is,
    // and gets a closer look
    if info.forged() && info.exe.as_deref().is_some_and(|exe| !in_writable_place(exe)) {
        info.exe = info.exe.map(|exe| format!("/proc/{pid}/root{exe}"));
    }
    info.cwd = sys.read_link(format!("{base}/cwd"));

    // found as every other lookup finds it (inside another root, never in a user's FUSE mount),
    // then exactly that folder is listed
    let listing = sys
        .find(format!("{base}/fd"))
        .and_then(|found| std::fs::read_dir(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&found))));
    if let Ok(rd) = listing {
        info.fds_readable = true;
        for entry in rd.filter_map(|e| e.ok()) {
            let fd: u32 = match entry.file_name().to_string_lossy().parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if let Some(target) = sys.read_link(format!("{base}/fd/{fd}")) {
                if let Some(inode) = parse_socket_link(&target) {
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
    between();
    // the same process still: a process that has gone, or one that took its id, is not this one
    match info.start_ticks {
        Some(started) => {
            let now = sys.read_string(format!("{base}/stat")).ok().as_deref().and_then(start_ticks_of);
            if now != Some(started) || info.exe_id.is_some_and(|id| program_file(sys, pid) != Some(id)) {
                return None;
            }
        }
        // on the running system every process has a start time; one that shows none (its stat could
        // not be read) cannot be told from a new one later, so it is not accepted
        None if sys.is_live() => return None,
        None => {}
    }
    Some(info)
}

/// "socket:[12345]" -> 12345
pub fn parse_socket_link(target: &str) -> Option<u64> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Is this the scanner's own process? Only that one is left out of the checks (it inherits the
/// environment of whoever started it), never another process that runs the same program: the
/// window, or a program that someone started under the scanner's name from `/usr/bin/scanner`
/// with a `LD_PRELOAD` of their own.
pub fn is_own_process(sys: &SysRoot, p: &ProcInfo) -> bool {
    sys.is_live() && p.pid == std::process::id()
}

/// The scanner's own program file on the live system: its own processes (including the root copy
/// started through sudo) are not reported.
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

/// An account from /etc/passwd: (name, uid, gid, home, shell).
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

pub fn names_match(a0: &str, exe_b: &str) -> bool {
    if a0.is_empty() || exe_b.is_empty() {
        return true;
    }
    a0 == exe_b || exe_b.starts_with(a0) || a0.starts_with(exe_b) || exe_b.ends_with(&format!("-{a0}"))
}
