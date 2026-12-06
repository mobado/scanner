//! Reading a file's mode: the permission bits and what they mean, named once.
//!
//! The scanner asks the same few questions of a mode in many places: can anyone run it, can others
//! write to it, is it set-uid. They are asked here, so that every place means the same by them (and
//! a `0o022` in a check is not a typo for `0o002`). All take the mode as `MetadataExt::mode()`
//! gives it.

/// Set-user-id, set-group-id and the sticky bit.
pub const SUID: u32 = 0o4000;
pub const SGID: u32 = 0o2000;
pub const STICKY: u32 = 0o1000;

/// Write permission for the group and for everyone else.
pub const GROUP_WRITE: u32 = 0o020;
pub const OTHERS_WRITE: u32 = 0o002;

/// Can anyone run it (an execute bit for the owner, the group or others)?
pub fn executable(mode: u32) -> bool {
    mode & 0o111 != 0
}

/// Can everyone write to it?
pub fn others_write(mode: u32) -> bool {
    mode & OTHERS_WRITE != 0
}

/// Can its group write to it?
pub fn group_write(mode: u32) -> bool {
    mode & GROUP_WRITE != 0
}

/// Can its group or everyone else write to it?
pub fn group_or_others_write(mode: u32) -> bool {
    mode & (GROUP_WRITE | OTHERS_WRITE) != 0
}

/// Is the sticky bit set (in a folder: only an owner may remove what it holds)?
pub fn sticky(mode: u32) -> bool {
    mode & STICKY != 0
}

/// The permission bits only, without the file type: `0o100755` is `0o755`.
pub fn bits(mode: u32) -> u32 {
    mode & 0o7777
}

/// The permission bits as four octal digits, as `ls` and `chmod` write them: `0755`, `4755`.
pub fn octal(mode: u32) -> String {
    format!("{:04o}", bits(mode))
}
