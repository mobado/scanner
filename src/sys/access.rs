//! Who may use a file: access lists (ACLs), the owner, group and mode, decided as the kernel does.

use super::*;

/// A file or folder passed on a path, with what decides who may use it.
#[derive(Debug)]
pub(crate) struct Held {
    /// An `O_PATH` handle on it, kept until its access list has been read.
    pub(crate) file: Option<fs::File>,
    pub(crate) meta: fs::Metadata,
    /// Read when first needed.
    pub(crate) acl: OnceLock<Acl>,
}

impl Held {
    pub(crate) fn of(file: &fs::File) -> io::Result<Held> {
        Ok(Held { file: Some(file.try_clone()?), meta: file.metadata()?, acl: OnceLock::new() })
    }

    /// A copy with the access list read and the handle closed: a walk may keep many of these.
    pub(crate) fn settled(&self) -> io::Result<Held> {
        Ok(Held { file: None, meta: self.meta.clone(), acl: OnceLock::from(self.acl().clone()) })
    }

    pub(crate) fn acl(&self) -> &Acl {
        self.acl.get_or_init(|| self.file.as_ref().map_or(Acl::Unknown, access_list))
    }

    /// May this user do `rights` with it, by owner, group, mode and access list?
    pub(crate) fn permits(&self, user: u32, groups: &BTreeSet<u32>, rights: u32) -> bool {
        permits(self.meta.uid(), self.meta.gid(), self.meta.mode(), self.acl(), user, groups, rights)
    }
}

/// The path a walk took to a folder: the folders on it and who could change them.
#[derive(Debug)]
pub struct Trail {
    pub(crate) up: Option<Arc<Trail>>,
    pub(crate) folders: Vec<Held>,
    pub(crate) choosers: BTreeSet<u32>,
    pub(crate) through_link: bool,
}

impl Trail {
    /// Every folder on the path, from the top.
    pub(crate) fn folders(&self) -> Vec<&Held> {
        let mut out: Vec<&Held> = self.up.as_ref().map(|up| up.folders()).unwrap_or_default();
        out.extend(self.folders.iter());
        out
    }
}

/// What [`SysRoot::walk_start`] found.
pub(crate) struct StartFound {
    pub(crate) found: fs::File,
    pub(crate) meta: fs::Metadata,
    pub(crate) trail: Arc<Trail>,
    pub(crate) folder: Option<(fs::File, Arc<Trail>)>,
}

/// A file's POSIX access list (`setfacl`), as far as the scanner can tell.
#[derive(Debug, Clone, PartialEq)]
pub enum Acl {
    /// No access list: owner, group and mode decide.
    Plain,
    /// Its entries: (tag, rights, id).
    Entries(Vec<(u16, u16, u32)>),
    /// It may have an access list, but it could not be read or is not valid: nothing may be assumed
    /// about it. It grants nobody access, and nobody counts as kept out by it.
    Unknown,
}

/// The access list of the file `file` refers to (a handle from [`find_file`] or similar).
pub fn access_list(file: &fs::File) -> Acl {
    // the attribute of the file the handle refers to, through the kernel's link to it (an O_PATH
    // handle cannot be asked directly)
    access_list_at(Path::new(&format!("/proc/self/fd/{}", file.as_raw_fd())), true)
}

/// The access list of what `path` names: of a link's target with `follow`, else of the link itself.
/// Only "no access list" (or a file system without them) is [`Acl::Plain`]; any other error, and an
/// attribute that is not a valid access list, is [`Acl::Unknown`].
pub fn access_list_at(path: &Path, follow: bool) -> Acl {
    const NAME: &str = "system.posix_acl_access";
    let read = |buffer: &mut Vec<u8>| {
        if follow {
            rustix::fs::getxattr(path, NAME, &mut buffer[..])
        } else {
            rustix::fs::lgetxattr(path, NAME, &mut buffer[..])
        }
    };
    let mut buffer = vec![0u8; 4096];
    let mut result = read(&mut buffer);
    // a list longer than the buffer: ask for its size once, then read it again
    if result == Err(rustix::io::Errno::RANGE) {
        let size =
            if follow { rustix::fs::getxattr_query(path, NAME) } else { rustix::fs::lgetxattr_query(path, NAME) };
        match size {
            Ok(size) if size <= 1 << 20 => {
                buffer = vec![0u8; size];
                result = read(&mut buffer);
            }
            _ => return Acl::Unknown,
        }
    }
    match result {
        Ok(length) => buffer
            .get(..length)
            .and_then(parse_acl)
            .filter(|entries| valid_acl(entries))
            .map_or(Acl::Unknown, Acl::Entries),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Acl::Plain,
        Err(_) => Acl::Unknown,
    }
}

/// Is this a well-formed access list as the kernel requires one (`posix_acl_valid`)? Exactly one
/// entry each for the owner, the owning group and others; named users and groups only with a mask;
/// at most one mask; no id named twice; no unknown tags; no rights beyond read, write and execute.
pub fn valid_acl(entries: &[(u16, u16, u32)]) -> bool {
    const OWNER: u16 = 0x01;
    const USER: u16 = 0x02;
    const OWNING_GROUP: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    let count = |tag: u16| entries.iter().filter(|e| e.0 == tag).count();
    let named = count(USER) + count(GROUP);
    let unique = |tag: u16| {
        let ids: BTreeSet<u32> = entries.iter().filter(|e| e.0 == tag).map(|e| e.2).collect();
        ids.len() == count(tag)
    };
    entries.iter().all(|e| matches!(e.0, OWNER | USER | OWNING_GROUP | GROUP | MASK | OTHER) && e.1 & !7 == 0)
        && count(OWNER) == 1
        && count(OWNING_GROUP) == 1
        && count(OTHER) == 1
        && count(MASK) <= 1
        && (named == 0 || count(MASK) == 1)
        && unique(USER)
        && unique(GROUP)
}

/// Do owner, group, mode and access list let `user` do `rights` (4 read, 1 pass) with a file of
/// `owner` and `group`? Decided as the kernel does (POSIX.1e): the owner gets the owner bits; then
/// a named entry for the user, limited by the mask; then every group of the user that has an entry
/// (including the file's own group), limited by the mask, where any one granting access is enough;
/// only a user in none of these gets the bits for others. A group entry that denies access does not
/// fall through to the bits for others.
pub fn permits(owner: u32, group: u32, mode: u32, acl: &Acl, user: u32, groups: &BTreeSet<u32>, rights: u32) -> bool {
    const USER: u16 = 0x02;
    const OWNING_GROUP: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    let by_mode = |shift: u32| (mode >> shift) & rights == rights;
    if owner == user {
        return by_mode(6);
    }
    let entries = match acl {
        Acl::Plain => return by_mode(if groups.contains(&group) { 3 } else { 0 }),
        Acl::Unknown => return false,
        Acl::Entries(entries) => entries,
    };
    let wanted = rights as u16;
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    if let Some(named) = entries.iter().find(|e| e.0 == USER && e.2 == user) {
        return named.1 & mask & wanted == wanted;
    }
    let mut matched = entries
        .iter()
        .filter(|e| (e.0 == OWNING_GROUP && groups.contains(&group)) || (e.0 == GROUP && groups.contains(&e.2)))
        .peekable();
    if matched.peek().is_some() {
        return matched.any(|e| e.1 & mask & wanted == wanted);
    }
    by_mode(0)
}

/// User id -> (name, group ids), from the text of passwd and group.
pub(crate) fn people_of(passwd: &str, group: &str) -> BTreeMap<u32, (String, BTreeSet<u32>)> {
    let mut people: BTreeMap<u32, (String, BTreeSet<u32>)> = BTreeMap::new();
    for fields in passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
        if let (Ok(uid), Ok(gid)) = (fields[2].parse(), fields[3].parse()) {
            people.entry(uid).or_insert_with(|| (fields[0].to_string(), BTreeSet::new())).1.insert(gid);
        }
    }
    for fields in group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
        let Ok(gid) = fields[2].parse::<u32>() else { continue };
        for member in fields[3].split(',').map(str::trim) {
            for (_, groups) in people.values_mut().filter(|(name, _)| name == member) {
                groups.insert(gid);
            }
        }
    }
    people
}

/// One entry of a POSIX access list: (tag, rights, user or group id).
pub type AclEntry = (u16, u16, u32);

/// Parse the value of the `system.posix_acl_access` attribute: a version, then 8 bytes per entry.
pub fn parse_acl(data: &[u8]) -> Option<Vec<AclEntry>> {
    let (version, entries) = data.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*version) != 2 || entries.len() % 8 != 0 {
        return None;
    }
    Some(
        entries
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| {
                (
                    u16::from_le_bytes([e[0], e[1]]),
                    u16::from_le_bytes([e[2], e[3]]),
                    u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                )
            })
            .collect(),
    )
}
