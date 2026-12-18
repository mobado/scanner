//! The mount table, read in one place. `/proc/mounts` writes a space, tab, newline and backslash in
//! a mount point as octal escapes (`\040`, `\011`, `\012`, `\134`), so that a field has no white
//! space in it. Anything that compares a mount point with a path must compare the decoded one: an
//! AppImage whose folder has a space in its name is a mount like any other.

use crate::sys::SysRoot;

/// One line of `/proc/mounts`, its fields decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub point: String,
    /// The file system type (`ext4`, `fuse.fuse-appimage`, `nfs4` ...).
    pub kind: String,
    pub options: String,
}

/// Decode the octal escapes of a field of the mount table: `\` and three octal digits is the byte
/// they stand for. What is not such an escape is left as it is.
pub fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            let value = bytes[i + 1..i + 4].iter().fold(0u32, |acc, b| acc * 8 + u32::from(b - b'0'));
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The lines of a mount table, fields decoded. A line with fewer than four fields is left out.
pub fn parse(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (source, point, kind, options) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
            Some(Mount {
                source: unescape(source),
                point: unescape(point),
                kind: kind.to_string(),
                options: options.to_string(),
            })
        })
        .collect()
}

/// The mount table of this system (or of the root being scanned); empty when it cannot be read.
pub fn read(sys: &SysRoot) -> Vec<Mount> {
    parse(&sys.read_string("/proc/mounts").unwrap_or_default())
}
