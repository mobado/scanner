//! Reads processes from /proc. Processes can disappear at any time, so every
//! read is tolerant: missing files give empty fields, never a panic.

use crate::modules::persistence::keys::in_writable_place;
use crate::modules::ScanCtx;
use crate::mounts::{self, executable_mappings, Mounts};
use crate::sys::SysRoot;
use serde::{Deserialize, Serialize};

/// Flag in /proc/<pid>/stat that marks kernel threads.
pub const PF_KTHREAD: u64 = 0x0020_0000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    pub uid: u32,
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

    pub fn exe_deleted(&self) -> bool {
        self.exe
            .as_deref()
            .map(|e| e.ends_with(" (deleted)"))
            .unwrap_or(false)
    }

    /// The path without " (deleted)".
    pub fn exe_path(&self) -> Option<&str> {
        self.exe
            .as_deref()
            .map(|e| e.strip_suffix(" (deleted)").unwrap_or(e))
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

    /// A line for the evidence when the program file is not the one its path names.
    /// What a finding about this process is about: the program file it runs, not its number.
    pub fn subject(&self) -> String {
        self.exe_path().map(str::to_string).unwrap_or_else(|| format!("{} (program file unknown)", self.display_name()))
    }

    /// [`ProcInfo::subject`], and for a shell or an interpreter also what it was told to run.
    pub fn subject_with_task(&self, cfg: &crate::config::Config) -> String {
        let program = self.subject();
        if !self.candidate_names().iter().any(|n| cfg.is_shell(n) || cfg.is_interpreter(n)) {
            return program;
        }
        let mut words = self.cmdline.iter().skip(1);
        let mut task = None;
        while let Some(word) = words.next() {
            if word == "-c" || word == "-e" {
                task = Some(format!("{word} {}", crate::modules::common::clip_id(words.next().map_or("", String::as_str), 200)));
                break;
            }
            if !word.starts_with('-') {
                task = Some(crate::modules::common::clip_id(word, 200));
                break;
            }
        }
        task.map_or(program.clone(), |task| format!("{program} {task}"))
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
    /// module where that browser puts it, or Qt's compiled QML in the programs that use it.
    /// `None` when the memory maps cannot be read: nothing is known then.
    pub fn foreign_code(&self, ctx: &ScanCtx) -> Option<Vec<String>> {
        let (mut code, maps) = self.code_from_writable_places(ctx.sys)?;
        // the name of a memory file is chosen by whoever makes it, so only a few installed
        // programs that compile QML may run memory files with Qt's name
        let installed = self.claimed().is_none() && self.exe_path().is_some_and(|e| e.starts_with("/usr/") && !e.starts_with("/usr/local/"));
        let compiles_qml = installed && self.is_program(&QML_PROGRAMS) && crate::modules::persistence::keys::loads_qml(&maps);
        let module = browser_module_of(self, &ctx.accounts);
        code.retain(|path| {
            let file = path.strip_suffix(" (deleted)").unwrap_or(path);
            !(compiles_qml && path.starts_with("/memfd:JITCode:")) && !module.as_ref().is_some_and(|m| m.accepts(file))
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
        let own_mount = exe.and_then(|e| e.strip_prefix("/tmp/.mount_")?.split_once('/')).map(|(name, _)| format!("/tmp/.mount_{name}/"));
        let mut code = crate::modules::persistence::keys::odd_libraries(&maps);
        code.retain(|path| Some(path.strip_suffix(" (deleted)").unwrap_or(path)) != exe && !own_mount.as_deref().is_some_and(|m| path.starts_with(m)));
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
        self.exe_basename()
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.comm.clone())
    }
}

pub fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Installed programs whose QML is compiled to machine code in memory files while they run.
const QML_PROGRAMS: [&str; 17] = [
    "plasmashell", "kwin_wayland", "kwin_x11", "systemsettings", "krunner", "kscreenlocker_greet",
    "ksmserver-logout-greeter", "ksplashqml", "plasma-discover", "plasma-systemmonitor", "kinfocenter",
    "plasmawindowed", "spectacle", "sddm-greeter", "sddm-greeter-qt6", "xdg-desktop-portal-kde",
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
    ANY_CODE.contains(&name) || ANY_CODE.contains(&stem) || ["ld-linux", "ld.so", "ld-musl"].iter().any(|loader| name.starts_with(loader))
}

/// Is the program file at `exe` one of these? Never for interpreters, whatever the list says.
pub fn is_program_path<S: AsRef<str>>(exe: &str, names: &[S]) -> bool {
    let name = basename(exe.strip_suffix(" (deleted)").unwrap_or(exe));
    !runs_any_code(name) && names.iter().any(|n| n.as_ref() == name)
}

/// All numeric directories in /proc (visible PIDs).
pub fn list_pids(sys: &SysRoot) -> Vec<u32> {
    let mut pids: Vec<u32> = sys
        .dir_names("/proc")
        .into_iter()
        .filter_map(|n| n.parse::<u32>().ok())
        .collect();
    pids.sort_unstable();
    pids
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

    let mut info = ProcInfo {
        pid,
        tgid: pid,
        state: '?',
        ..Default::default()
    };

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
        if let Some(u) = status_field(st, "Uid").and_then(|v| v.split_whitespace().next()) {
            info.uid = u.parse().unwrap_or(0);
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
        info.comm = sys
            .read_string(format!("{base}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
    }

    if let Ok(raw) = sys.read_bytes(format!("{base}/cmdline")) {
        info.cmdline = raw
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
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
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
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
    list_pids(sys)
        .into_iter()
        .filter_map(|pid| read_proc(sys, pid))
        .collect()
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
    accounts
        .iter()
        .find(|a| a.uid == uid)
        .map(|a| a.name.clone())
        .unwrap_or_else(|| uid.to_string())
}
