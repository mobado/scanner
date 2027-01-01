//! Reading processes from /proc. Processes can exit at any moment, so every read is tolerant:
//! missing files give empty fields, never a panic.

use crate::exceptions;
use crate::mapped::in_writable_place;
use crate::mounts::{self, executable_mappings, Mounts};
use crate::sys::SysRoot;
use serde::{Deserialize, Serialize};

/// Marks a subject that depends on what the process says about itself (see [`ProcInfo::subject`]).
pub const CLAIM: &str = "[command line";

/// The kernel reports a process's start time in ticks of 1/100 second.
const TICKS: u64 = 100;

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
    /// The process ran another program at each of [`PROGRAM_TRIES`] readings (same id and start
    /// time, another program file): what belongs to a program (its file, name, command line,
    /// environment) is left out, so that two are not mixed, and what belongs to the process stays.
    #[serde(default)]
    pub program_changing: bool,
    /// The command line was longer than could be kept: what it was in all. `cmdline` then holds
    /// its beginning, with secrets hidden, and a last argument that says what was cut.
    #[serde(default)]
    pub cmdline_cut: Option<CmdlineCut>,
    /// The secrets with spaces of the whole command line, when it was cut (see
    /// [`ProcInfo::spaced_secrets`]); never written anywhere.
    #[serde(skip)]
    pub spaced_cut: Vec<(String, String)>,
    /// A thread that still runs, when the main thread has ended (`pthread_exit` in `main`) and the
    /// kernel shows the process as a zombie: its program, command line, open files and memory map
    /// are read through `/proc/<pid>/task/<tid>/` (see [`ProcInfo::dir`]).
    #[serde(default)]
    pub live_thread: Option<u32>,
}

/// What a command line that was cut held in all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdlineCut {
    pub arguments: usize,
    pub bytes: usize,
    /// The digest of the whole command line, secrets hidden: two cut ones stay apart.
    pub digest: String,
}

/// The most of a process's command line that is kept: thousands of processes with megabytes of
/// arguments each must not fill the memory of the nightly service.
pub const CMDLINE_BYTES: usize = 64 * 1024;
pub const CMDLINE_ARGS: usize = 1000;
/// The most the command lines of all processes may keep together; after that, each keeps
/// [`CMDLINE_AFTER_BUDGET`] bytes.
pub const CMDLINE_TOTAL: usize = 32 * 1024 * 1024;
pub const CMDLINE_AFTER_BUDGET: usize = 1024;

/// Cut the command line of `info` to `max_bytes` and `max_args`, with a last argument that says
/// how much there was and gives the digest of the whole. The first cut hides the secrets of the
/// whole command line before anything is cut: a secret cut in two would no longer be recognised,
/// and one past the cut would no longer be known (see [`crate::redact::Known`]).
pub fn limit_cmdline(info: &mut ProcInfo, max_bytes: usize, max_args: usize) {
    let bytes: usize = info.cmdline.iter().map(|a| a.len() + 1).sum();
    if bytes <= max_bytes && info.cmdline.len() <= max_args {
        return;
    }
    let mut args = std::mem::take(&mut info.cmdline);
    if info.cmdline_cut.is_some() {
        // cut again (by the budget): the last argument is the note, made anew below
        args.pop();
    } else {
        let pairs = crate::redact::spaced_arguments(&args);
        let mut whole = args.join(" ");
        crate::redact::hide_known(&mut whole, &pairs);
        crate::redact::hide(&mut whole);
        info.cmdline_cut =
            Some(CmdlineCut { arguments: args.len(), bytes, digest: crate::display::fingerprint(&whole) });
        hide_spaced(&mut args, &pairs);
        info.spaced_cut = pairs;
    }
    let mut kept = Vec::new();
    let mut used = 0;
    for mut arg in args.into_iter().take(max_args) {
        if used + arg.len() + 1 > max_bytes {
            let mut end = max_bytes.saturating_sub(used + 1);
            while !arg.is_char_boundary(end) {
                end -= 1;
            }
            arg.truncate(end);
            // a hidden value cut in two would no longer read as hidden: the cut goes before it
            if let Some(at) = arg.rfind("<hidden").filter(|at| !arg[*at..].contains('>')) {
                arg.truncate(at);
            }
            if !arg.is_empty() {
                kept.push(arg);
            }
            break;
        }
        used += arg.len() + 1;
        kept.push(arg);
    }
    if let Some(cut) = &info.cmdline_cut {
        kept.push(format!("… [cut: {} arguments, {} bytes in all, sha256 {}]", cut.arguments, cut.bytes, cut.digest));
    }
    info.cmdline = kept;
}

/// Hide in the arguments themselves the secrets with spaces that [`crate::redact::spaced_arguments`]
/// found: `--password` followed by the value, `name=value` and mysql's `-pvalue`. Looked up, so the
/// time is in proportion to the number of arguments.
fn hide_spaced(args: &mut [String], pairs: &[(String, String)]) {
    if pairs.is_empty() {
        return;
    }
    let known: std::collections::HashSet<(&str, &str)> = pairs.iter().map(|(b, v)| (b.as_str(), v.as_str())).collect();
    let hidden = |value: &str| {
        let mut text = value.to_string();
        crate::redact::hide_known(&mut text, &[(String::new(), value.to_string())]);
        text
    };
    for i in 1..args.len() {
        let before = format!("{} ", args[i - 1]);
        if known.contains(&(before.as_str(), args[i].as_str())) {
            args[i] = hidden(&args[i]);
            continue;
        }
        let split = args[i].split_once('=').map(|(name, value)| (format!("{name}="), value.to_string()));
        let mysql = args[i].strip_prefix("-p").map(|value| ("-p".to_string(), value.to_string()));
        for (name, value) in split.into_iter().chain(mysql) {
            if known.contains(&(name.as_str(), value.as_str())) {
                args[i] = format!("{name}{}", hidden(&value));
                break;
            }
        }
    }
}

impl ProcInfo {
    pub fn is_kernel_thread(&self) -> bool {
        if self.flags & PF_KTHREAD != 0 {
            return true;
        }
        (self.pid == 2 || self.ppid == 2) && self.exe.is_none() && self.cmdline.is_empty()
    }

    /// The secrets with spaces of the whole command line, as [`crate::redact::spaced_arguments`]
    /// finds them: of what was read before it was cut, when it was cut.
    pub fn spaced_secrets(&self) -> Vec<(String, String)> {
        if self.cmdline_cut.is_some() {
            self.spaced_cut.clone()
        } else {
            crate::redact::spaced_arguments(&self.cmdline)
        }
    }

    /// The folder in `/proc` to read the process's program, files and memory from: its own, or that
    /// of a thread that still runs when the main thread has ended ([`ProcInfo::live_thread`]).
    pub fn dir(&self) -> String {
        match self.live_thread {
            Some(tid) => format!("/proc/{}/task/{tid}", self.pid),
            None => format!("/proc/{}", self.pid),
        }
    }

    /// A real zombie: it has ended, and no thread of it runs on.
    pub fn is_dead(&self) -> bool {
        self.state == 'Z' && self.live_thread.is_none()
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
        !self.is_dead()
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
        // which program it runs at any moment is not known: nothing is read of it as of one of them
        if self.program_changing {
            return false;
        }
        let Some(started) = self.start_ticks else { return !sys.is_live() };
        let same_start = sys.read_string(format!("/proc/{}/stat", self.pid)).ok().as_deref().and_then(start_ticks_of)
            == Some(started);
        // ... and the same program file: execve() keeps the start time
        same_start && self.exe_id.is_none_or(|id| program_file_at(sys, &self.dir()) == Some(id))
    }

    /// The text of `/proc/<pid>/<name>` (`status`, `cgroup`...), only if the process is still this
    /// one after it was read (see [`Self::is_still_there`]).
    pub fn read_file(&self, sys: &SysRoot, name: &str) -> Option<String> {
        let text = sys.read_string(format!("{}/{name}", self.dir())).ok()?;
        self.is_still_there(sys).then_some(text)
    }

    /// The bytes of `/proc/<pid>/<name>` (`environ`), checked as [`Self::read_file`] is.
    pub fn read_file_bytes(&self, sys: &SysRoot, name: &str) -> Option<Vec<u8>> {
        let bytes = sys.read_bytes(format!("{}/{name}", self.dir())).ok()?;
        self.is_still_there(sys).then_some(bytes)
    }

    /// The whole of `/proc/<pid>/<name>` (`maps`) up to `limit` bytes, or nothing if it is longer or
    /// the process is not the same any more.
    pub fn read_file_whole(&self, sys: &SysRoot, name: &str, limit: u64) -> Option<Vec<u8>> {
        let bytes = sys.read_whole(format!("{}/{name}", self.dir()), limit).ok()?;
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
    pub(crate) fn open_script(&self, sys: &SysRoot, path: &str) -> std::io::Result<std::fs::File> {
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

    pub(crate) fn code_from_writable_places(&self, sys: &SysRoot) -> Option<(Vec<String>, String)> {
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
        // the command a file of Debian's is (`inetutils-telnet` is `telnet`), so that every list
        // of names, also an older whitelist's, knows it
        let commands: Vec<String> = v.iter().filter_map(|n| debian_command(n)).map(String::from).collect();
        v.extend(commands);
        v.sort();
        v.dedup();
        v
    }

    pub fn display_name(&self) -> String {
        self.exe_basename().map(|s| s.to_string()).unwrap_or_else(|| self.comm.clone())
    }
}

/// Files that Debian 13 runs under another name than the command's: the alternatives and
/// links point `telnet` to `inetutils-telnet`, `ksh` to `ksh93` and so on, and the process shows
/// the real file. (file name, the command it is)
const DEBIAN_FILES: [(&str, &str); 10] = [
    ("inetutils-telnet", "telnet"),
    // the process name, cut to 15 bytes by the kernel
    ("inetutils-telne", "telnet"),
    ("telnet.netkit", "telnet"),
    ("telnet-ssl", "telnet"),
    ("ksh93", "ksh"),
    ("bsd-csh", "csh"),
    ("mksh-static", "mksh"),
    ("lksh", "mksh"),
    ("original-awk", "awk"),
    ("wget2", "wget"),
];

/// The command a file of Debian's with another name is (see [`DEBIAN_FILES`]), if it is one.
pub fn debian_command(file: &str) -> Option<&'static str> {
    DEBIAN_FILES.iter().find(|(f, _)| *f == file).map(|(_, command)| *command)
}

/// The command a program file's name is: itself, or what [`debian_command`] says.
pub fn command_of(file: &str) -> &str {
    debian_command(file).unwrap_or(file)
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
    let name = command_of(name);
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

/// Which process holds each socket now: inode -> the first process id found with it. Every
/// process's descriptors are read once; the running step's time limit (`deadline`) ends the look
/// early, and then `None`, since a cut look cannot tell that a socket has no owner.
pub fn socket_owners(sys: &SysRoot) -> Option<std::collections::HashMap<u64, u32>> {
    let mut owners = std::collections::HashMap::new();
    for pid in list_pids(sys) {
        if crate::deadline::passed() {
            return None;
        }
        for (_, inode) in socket_fds(sys, &format!("/proc/{pid}")).1 {
            owners.entry(inode).or_insert(pid);
        }
    }
    Some(owners)
}

/// The descriptor number a path refers to in the process that names it.
pub(crate) fn descriptor(path: &str) -> Option<u32> {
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
    program_file_at(sys, &format!("/proc/{pid}"))
}

/// The device and inode of the program file of the process or thread whose `/proc` folder is `dir`.
fn program_file_at(sys: &SysRoot, dir: &str) -> Option<(u64, u64)> {
    crate::mounts::FileId::of(sys, &format!("{dir}/exe")).map(|id| (id.dev, id.ino))
}

/// The most threads of a zombie process that are looked at for one that still runs.
const THREADS_LOOKED_AT: usize = 4096;

/// A thread of process `pid` that still runs, its main thread being a zombie: the lowest thread
/// id that is not the process's own, whose state is not Z or X and whose program file can be read.
/// `None` for a real zombie (one thread, or none left).
fn live_thread(sys: &SysRoot, pid: u32, status: Option<&str>) -> Option<u32> {
    let threads: u32 =
        status.and_then(|st| status_field(st, "Threads")).and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    if threads < 2 {
        return None;
    }
    let mut tids: Vec<u32> = sys
        .dir_names(format!("/proc/{pid}/task"))
        .into_iter()
        .take(THREADS_LOOKED_AT)
        .filter_map(|name| name.parse().ok())
        .filter(|tid| *tid != pid)
        .collect();
    tids.sort_unstable();
    tids.into_iter().find(|tid| {
        let dir = format!("/proc/{pid}/task/{tid}");
        let running = sys
            .read_string(format!("{dir}/stat"))
            .ok()
            .as_deref()
            .and_then(parse_stat)
            .is_some_and(|(_, state, _, _)| state != 'Z' && state != 'X');
        running && sys.read_link(format!("{dir}/exe")).is_some()
    })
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
pub fn read_proc_checked(sys: &SysRoot, pid: u32, mut between: impl FnMut()) -> Option<ProcInfo> {
    for _ in 0..PROGRAM_TRIES {
        match read_once(sys, pid, &mut between) {
            Reading::Taken(info) => return Some(*info),
            Reading::Gone => return None,
            // the same process ran another program while it was read (`execve` keeps the id and
            // the start time): read it again, as it is now
            Reading::OtherProgram => {}
        }
    }
    still_changing(sys, pid)
}

/// How often a process that ran another program while it was read is read again. A program that
/// runs another one when it starts is read well within this; one that is never read with the same
/// program from start to end is kept with [`ProcInfo::program_changing`].
pub const PROGRAM_TRIES: usize = 5;

enum Reading {
    Taken(Box<ProcInfo>),
    /// It has gone, or another process took its id.
    Gone,
    /// The same process (the same start time) runs another program than when it was first read.
    OtherProgram,
}

/// A process that ran another program at every reading: what belongs to the process, not to a
/// program (its id, parent, owner, start time and sockets), read once more; `None` if it has gone.
fn still_changing(sys: &SysRoot, pid: u32) -> Option<ProcInfo> {
    let base = format!("/proc/{pid}");
    let stat = sys.read_string(format!("{base}/stat")).ok()?;
    let started = start_ticks_of(&stat)?;
    let mut info = ProcInfo { pid, tgid: pid, state: '?', program_changing: true, ..Default::default() };
    info.start_ticks = Some(started);
    if let Some((_, state, ppid, flags)) = parse_stat(&stat) {
        (info.state, info.ppid, info.flags) = (state, ppid, flags);
    }
    if let Ok(st) = sys.read_string(format!("{base}/status")) {
        if let Some(ids) = status_field(&st, "Uid") {
            let mut ids = ids.split_whitespace().map(|id| id.parse::<u32>().ok());
            info.uid = ids.next().flatten().unwrap_or(0);
            info.euid = ids.next().flatten();
        }
        if let Some(t) = status_field(&st, "Tgid") {
            info.tgid = t.parse().unwrap_or(pid);
        }
        if info.ppid == 0 {
            info.ppid = status_field(&st, "PPid").and_then(|p| p.parse().ok()).unwrap_or(0);
        }
    }
    let (readable, sockets) = socket_fds(sys, &base);
    (info.fds_readable, info.socket_fds) = (readable, sockets);
    // still the same process
    let now = sys.read_string(format!("{base}/stat")).ok().as_deref().and_then(start_ticks_of);
    (now == Some(started)).then_some(info)
}

/// The sockets a process holds, as (fd, inode), and whether its fd folder could be listed.
fn socket_fds(sys: &SysRoot, base: &str) -> (bool, Vec<(u32, u64)>) {
    // found as every other lookup finds it (inside another root, never in a user's FUSE mount),
    // then exactly that folder is listed
    let listing = sys
        .find(format!("{base}/fd"))
        .and_then(|found| std::fs::read_dir(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&found))));
    let Ok(rd) = listing else { return (false, Vec::new()) };
    let mut out = Vec::new();
    for entry in rd.filter_map(|e| e.ok()) {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        if let Some(inode) = sys.read_link(format!("{base}/fd/{fd}")).as_deref().and_then(parse_socket_link) {
            out.push((fd, inode));
        }
    }
    out.sort_unstable();
    (true, out)
}

fn read_once(sys: &SysRoot, pid: u32, between: &mut dyn FnMut()) -> Reading {
    let base = format!("/proc/{pid}");
    let stat = sys.read_string(format!("{base}/stat")).ok();
    let status = sys.read_string(format!("{base}/status")).ok();
    if stat.is_none() && status.is_none() {
        return Reading::Gone;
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
    // a main thread that has ended while other threads run on: what belongs to the program is read
    // through one of them
    if info.state == 'Z' {
        info.live_thread = live_thread(sys, pid, status.as_deref());
        if info.live_thread.is_some() {
            info.exe_id = program_file_at(sys, &info.dir());
        }
    }
    let base = info.dir();

    if let Ok(raw) = sys.read_bytes(format!("{base}/cmdline")) {
        info.cmdline =
            raw.split(|b| *b == 0).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        limit_cmdline(&mut info, CMDLINE_BYTES, CMDLINE_ARGS);
    }
    info.exe = sys.read_link(format!("{base}/exe"));
    info.mounts = info.exe.as_deref().and_then(|exe| mounts::examine_at(sys, pid, &base, exe));
    // a forged path that looks installed is shown as reachable from here, so that no check mistakes
    // it for the installed file; a path in a place the user's programs can write to stays as it is,
    // and gets a closer look
    if info.forged() && info.exe.as_deref().is_some_and(|exe| !in_writable_place(exe)) {
        info.exe = info.exe.map(|exe| format!("/proc/{pid}/root{exe}"));
    }
    info.cwd = sys.read_link(format!("{base}/cwd"));

    (info.fds_readable, info.socket_fds) = socket_fds(sys, &base);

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
            let now = sys.read_string(format!("/proc/{pid}/stat")).ok().as_deref().and_then(start_ticks_of);
            if now != Some(started) {
                return Reading::Gone;
            }
            if info.exe_id.is_some_and(|id| program_file_at(sys, &base) != Some(id)) {
                return Reading::OtherProgram;
            }
        }
        // on the running system every process has a start time; one that shows none (its stat could
        // not be read) cannot be told from a new one later, so it is not accepted
        None if sys.is_live() => return Reading::Gone,
        None => {}
    }
    Reading::Taken(Box::new(info))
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
/// Stops at the running step's time limit (`deadline`): the processes not read by then are left out,
/// and the scan says so.
///
/// The command lines of all processes keep at most [`CMDLINE_TOTAL`] bytes together; once that is
/// used, each further one is cut to [`CMDLINE_AFTER_BUDGET`] bytes.
pub fn snapshot(sys: &SysRoot) -> Vec<ProcInfo> {
    let mut used = 0usize;
    list_pids(sys)
        .into_iter()
        .take_while(|_| !crate::deadline::passed())
        .filter_map(|pid| read_proc(sys, pid))
        .map(|mut p| {
            if used >= CMDLINE_TOTAL {
                limit_cmdline(&mut p, CMDLINE_AFTER_BUDGET, CMDLINE_ARGS);
            }
            used = used.saturating_add(p.cmdline.iter().map(|a| a.len() + 1).sum());
            p
        })
        .collect()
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
    // as glibc reads the file: `evil:x: 0:0` and `evil:x:0:0` are root too
    crate::account_lines::passwd(&text)
        .0
        .into_iter()
        .map(|e| Account {
            name: e.name.to_string(),
            uid: e.uid,
            gid: e.gid,
            home: e.home.to_string(),
            shell: e.shell.to_string(),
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
