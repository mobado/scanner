//! What the scanner runs with root rights, or obeys as root, must be changeable only by root:
//! `sudo` itself, the program started through it, and the whitelist. Otherwise any program of the
//! user could replace them with its own code and get root the next time the scanner asks for it.
//! The same test decides who writes a file (see [`crate::saving`]).
//!
//! Every judgement fails closed. A group counts as having members besides root unless the account
//! lists show it has none, so an account list that is missing, unreadable or does not mention the
//! group makes a group-writable place count as changeable. An access list that cannot be read, or
//! is not valid, makes the place count as changeable. A place that cannot be examined at all is
//! never judged safe.
//!
//! Each file and folder is examined through one `O_PATH` handle that does not follow links: its
//! owner, mode, access list and link target all describe the same object. Since every folder on
//! the way is changeable by root only, nobody else can replace anything on the path between the
//! check and its use.

use crate::sys::{access_list, Acl};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// The account lists used to decide whether a group has members besides root. `None`: the file
/// could not be read, so no group can be shown to be root's only.
#[derive(Debug, Clone, Default)]
pub struct Accounts {
    pub group: Option<String>,
    pub passwd: Option<String>,
    /// The groups of this process when it is not root's: they have a member besides root.
    pub own_groups: Vec<u32>,
    /// Asked for a group that /etc/group shows no one else in: does the name service switch (sssd,
    /// LDAP, NIS...) give it members? `None` where it is not asked (the account lists of a test, a scan
    /// of another root).
    pub nss: Option<fn(u32) -> bool>,
}

impl Accounts {
    /// The system's own account lists, and this process's groups.
    pub fn of_system() -> Accounts {
        Accounts { nss: Some(nss_has_members), ..Accounts::read(Path::new("/etc/group"), Path::new("/etc/passwd")) }
    }

    /// The account lists at these paths, and this process's groups.
    pub fn read(group: &Path, passwd: &Path) -> Accounts {
        Accounts {
            group: fs::read_to_string(group).ok(),
            passwd: fs::read_to_string(passwd).ok(),
            own_groups: own_groups(),
            nss: None,
        }
    }

    /// Does group `gid` have members besides root? See [`group_has_others`].
    pub fn has_others(&self, gid: u32) -> bool {
        match (&self.group, &self.passwd) {
            (Some(group), Some(passwd)) => {
                group_has_others(gid, group, passwd, &self.own_groups) || self.nss.is_some_and(|ask| ask(gid))
            }
            _ => true,
        }
    }
}

/// Does a group have members besides root: a listed member other than root, an account other than
/// root with it as primary group, or this process (when it is not root)? This applies to the root
/// group (id 0) too: an administrator can add a user to it. A group missing from `group`, or listed
/// more than once, counts as having others, and so does a line that does not parse. Debian lets the
/// `staff` group write in `/usr/local`, and nobody is in it unless the administrator adds them.
pub fn group_has_others(gid: u32, group: &str, passwd: &str, own_groups: &[u32]) -> bool {
    let fields = |line: &str| line.split(':').map(str::to_string).collect::<Vec<_>>();
    let lines: Vec<Vec<String>> = group
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(fields)
        .filter(|f| f.len() != 4 || f[2].parse::<u32>().map_or(true, |v| v == gid))
        .collect();
    // a damaged line could be this group's
    if lines.len() != 1 || lines[0].len() != 4 {
        return true;
    }
    let listed = lines[0][3].split(',').map(str::trim).any(|m| !m.is_empty() && m != "root");
    let mut main = false;
    for account in passwd.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(fields) {
        let (Some(uid), Some(primary)) =
            (account.get(2).and_then(|v| v.parse::<u32>().ok()), account.get(3).and_then(|v| v.parse::<u32>().ok()))
        else {
            // a damaged account line could give anyone this group
            return true;
        };
        if primary == gid && uid != 0 {
            main = true;
        }
    }
    listed || main || own_groups.contains(&gid)
}

/// Members of a group that /etc/group does not list, because they come from the name service switch
/// (sssd, LDAP, NIS): a group that is local and empty can still have members there. `getent group GID`
/// is asked, once for each group. If it cannot be asked (it did not answer in time, it failed) the
/// group counts as having others, as a damaged line does; a computer without `getent`, or a group
/// that no service knows, has none. Limit: users whose *primary* group is this one only through the
/// service cannot be listed (a service that does not allow listing its accounts, which is the usual
/// setting), so they are not found.
pub fn nss_has_members(gid: u32) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static ASKED: OnceLock<Mutex<HashMap<u32, bool>>> = OnceLock::new();
    let asked = ASKED.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(known) = asked.lock().ok().and_then(|m| m.get(&gid).copied()) {
        return known;
    }
    let answer = {
        let getent = Path::new("/usr/bin/getent");
        if !getent.is_file() {
            false
        } else if let Some(why) = getent_problem(getent) {
            // not run, so not known; the scan reports the program, as it does every one it does not run
            note_changeable("/usr/bin/getent", getent.to_path_buf(), why);
            true
        } else {
            match crate::getent::group(getent, gid) {
                Some((0, said)) => nss_entry_has_members(&said),
                // not found in any service
                Some((2, _)) => false,
                // did not answer, or failed: not known, so not "only root's"
                _ => true,
            }
        }
    };
    if let Ok(mut m) = asked.lock() {
        m.insert(gid, answer);
    }
    answer
}

/// Why `getent` must not be run. This check never asks the name service, since asking it runs
/// `getent`, which would be checked again, without end. A place on the way that a group may write
/// therefore counts as changeable: whether the group has members cannot be settled here.
fn getent_problem(getent: &Path) -> Option<String> {
    let accounts =
        Accounts { nss: Some(|_| true), ..Accounts::read(Path::new("/etc/group"), Path::new("/etc/passwd")) };
    match follow_with(getent, &accounts) {
        Ok(true) => None,
        Ok(false) => Some(format!("{} cannot be checked", getent.display())),
        Err(why) => Some(why),
    }
}

/// Does the line that `getent group` prints (`name:x:gid:member,member`) list a member other than root?
pub fn nss_entry_has_members(entry: &str) -> bool {
    entry
        .lines()
        .filter_map(|l| l.split(':').nth(3))
        .any(|members| members.split(',').map(str::trim).any(|m| !m.is_empty() && m != "root"))
}

/// Programs found but not run because someone other than root can change them: name -> (path, why).
/// The scan makes a finding of each at its end ([`take_changeable`]).
///
/// Belongs to the scan that is running on this thread, as the notes of searches that stopped early do
/// (`cutshort`): not to the process, where another scan or test on another thread would find, and
/// take, what this one noted. `run_scan` starts with it empty ([`forget_changeable`]).
type Changeable = std::collections::BTreeMap<String, (PathBuf, String)>;
thread_local! {
    static CHANGEABLE: std::cell::RefCell<Changeable> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

pub fn note_changeable(name: &str, path: PathBuf, why: String) {
    CHANGEABLE.with(|c| c.borrow_mut().insert(name.to_string(), (path, why)));
}

/// The programs found changeable by others since the last call: (path, why).
pub fn take_changeable() -> Vec<(PathBuf, String)> {
    CHANGEABLE.with(|c| std::mem::take(&mut *c.borrow_mut())).into_values().collect()
}

/// Forget what was noted before: a scan reports only the programs it found changeable itself.
pub fn forget_changeable() {
    CHANGEABLE.with(|c| c.borrow_mut().clear());
}

/// The group ids of this process, or none when it runs as root (whose groups are root's own).
fn own_groups() -> Vec<u32> {
    let Ok(status) = fs::read_to_string("/proc/self/status") else { return Vec::new() };
    let root = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1))
        .is_some_and(|v| v == "0");
    if root {
        return Vec::new();
    }
    status
        .lines()
        .filter_map(|l| l.strip_prefix("Groups:").or_else(|| l.strip_prefix("Gid:")))
        .flat_map(|v| v.split_whitespace())
        .filter_map(|v| v.parse().ok())
        .collect()
}

/// Why someone other than root can change one file or folder, judged by its owner, mode, access
/// list and which groups have members besides root (`others_in`).
///
/// With an access list, the mode's group bits are the list's mask, so the owning group's rights
/// come from its own entry. Each group named in the list (the root group too) counts when it has
/// members besides root; each user named, except root.
pub fn judge(place: &str, uid: u32, gid: u32, mode: u32, acl: &Acl, others_in: &dyn Fn(u32) -> bool) -> Option<String> {
    const USER: u16 = 0x02;
    const OWNING_GROUP: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    if uid != 0 {
        return Some(format!("{place} belongs to user id {uid}"));
    }
    if crate::perms::others_write(mode) {
        return Some(format!("everyone can write to {place}"));
    }
    let entries = match acl {
        Acl::Plain => {
            return (crate::perms::group_write(mode) && others_in(gid))
                .then(|| format!("group id {gid} can write to {place}"));
        }
        Acl::Unknown => return Some(format!("the access list of {place} cannot be read")),
        Acl::Entries(entries) => entries,
    };
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    let writes = |rights: u16| rights & mask & 2 != 0;
    for &(kind, _, id) in entries.iter().filter(|e| writes(e.1)) {
        match kind {
            OWNING_GROUP if others_in(gid) => return Some(format!("group id {gid} can write to {place}")),
            USER if id != 0 => return Some(format!("an access list lets user id {id} write to {place}")),
            GROUP if others_in(id) => return Some(format!("an access list lets group id {id} write to {place}")),
            _ => {}
        }
    }
    None
}

/// The components of a path, with `..` kept.
fn parts(path: &Path) -> impl DoubleEndedIterator<Item = OsString> + '_ {
    let kept: Vec<OsString> = path
        .components()
        .filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir))
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    kept.into_iter()
}

/// What one look at a path component found.
enum Look {
    Link(PathBuf),
    Other,
    Missing,
}

/// Follow `path` as the kernel does, through every link, and judge `/`, each folder and the final
/// file. `Ok(true)`: everything exists and only root can change it. `Ok(false)`: the same up to a
/// part that does not exist yet, which therefore only root can create. `Err`: why someone else can
/// change where the path leads or what is there, or why that cannot be ruled out.
pub fn follow(path: &Path) -> Result<bool, String> {
    follow_with(path, &Accounts::of_system())
}

/// [`follow`] with the given account lists.
pub fn follow_with(path: &Path, accounts: &Accounts) -> Result<bool, String> {
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{shown} is not a full path"));
    }
    let others = |gid: u32| accounts.has_others(gid);
    // examine and judge one component through a single handle that does not follow links
    let look = |place: &Path| -> Result<Look, String> {
        use rustix::fs::{Mode, OFlags};
        let name = place.display().to_string();
        let handle = match rustix::fs::open(place, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
            Ok(handle) => fs::File::from(handle),
            Err(rustix::io::Errno::NOENT) => return Ok(Look::Missing),
            Err(_) => return Err(format!("{name} cannot be checked")),
        };
        let meta = handle.metadata().map_err(|_| format!("{name} cannot be checked"))?;
        if meta.file_type().is_symlink() {
            // a link is as safe as the folder it is in, which has been judged; its target is
            // followed next
            let target =
                rustix::fs::readlinkat(&handle, "", Vec::new()).map_err(|_| format!("{name} cannot be checked"))?;
            return Ok(Look::Link(PathBuf::from(OsString::from_vec(target.into_bytes()))));
        }
        let acl = access_list(&handle);
        judge(&name, meta.uid(), meta.gid(), meta.mode(), &acl, &others).map_or(Ok(Look::Other), Err)
    };
    let mut here = PathBuf::from("/");
    look(&here)?;
    let mut rest: VecDeque<OsString> = parts(path).collect();
    let mut links = 0;
    while let Some(part) = rest.pop_front() {
        if part == ".." {
            here.pop();
            continue;
        }
        let next = here.join(&part);
        match look(&next)? {
            Look::Link(target) => {
                links += 1;
                if links > 40 {
                    return Err(format!("{shown} cannot be checked"));
                }
                if target.is_absolute() {
                    here = PathBuf::from("/");
                }
                for part in parts(&target).rev() {
                    rest.push_front(part);
                }
            }
            Look::Other => here = next,
            Look::Missing => {
                if rest.iter().any(|p| p == "..") {
                    return Err(format!("{shown} goes back out of a folder that does not exist"));
                }
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// The first reason why someone other than root could change `path`: the file itself or any folder
/// above it, including along links.
pub fn changeable_by_others(path: &Path) -> Option<String> {
    match follow(path) {
        Ok(true) => None,
        Ok(false) => Some(format!("{} cannot be checked", path.display())),
        Err(why) => Some(why),
    }
}

/// Why this `sudo` must not be used: it must be root's own set-uid program.
pub fn sudo_problem(sudo: &Path) -> Option<String> {
    if let Some(why) = changeable_by_others(sudo) {
        return Some(why);
    }
    match fs::metadata(sudo) {
        Ok(meta) if !meta.is_file() => Some(format!("{} is not a program", sudo.display())),
        Ok(meta) if meta.mode() & 0o4000 == 0 => {
            Some(format!("{} does not have the set-uid bit that sudo needs", sudo.display()))
        }
        Ok(_) => None,
        Err(e) => Some(format!("{}: {e}", sudo.display())),
    }
}
