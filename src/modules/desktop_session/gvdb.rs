//! Reader for dconf's settings database (`~/.config/dconf/user`, the GVDB format). Only the value
//! types the checks need are decoded. Every offset is checked, so a damaged or hostile file gives
//! fewer settings, never a crash.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Setting {
    Text(String),
    Flag(bool),
    Number(u64),
    List(Vec<String>),
    Other,
}

impl Setting {
    pub fn text(&self) -> Option<&str> {
        match self {
            Setting::Text(t) => Some(t),
            _ => None,
        }
    }
}

const SIGNATURE: &[u8] = b"GVariant";
const ITEM: usize = 24;
pub const LIMIT_ITEMS: usize = 100_000;
const LIMIT: usize = LIMIT_ITEMS;
/// The most a database may give, keys and values together. A key or value of an item may point at
/// any part of the file, so a small hostile file could otherwise give many copies of itself.
pub const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
/// The longest key that is read. dconf's keys are a few dozen bytes; a key is built from a chain of
/// parents, each of which may name up to 64 KiB of the file.
pub const KEY_LIMIT: usize = 4096;

/// What a database holds, and whether something was left out because a limit was reached.
#[derive(Debug, Default)]
pub struct Database {
    pub settings: BTreeMap<String, Setting>,
    /// Items left out: too many, a key too long, or more than [`OUTPUT_LIMIT`] in all.
    pub cut: bool,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.strip_suffix(&[0]).unwrap_or(bytes)).into_owned()
}

/// A serialised array of strings: the strings, then the end offset of each one.
fn string_list(data: &[u8]) -> Option<Vec<String>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let width = if data.len() <= 0xff {
        1
    } else if data.len() <= 0xffff {
        2
    } else {
        4
    };
    let offset = |at: usize| -> Option<usize> {
        let bytes = data.get(at..at.checked_add(width)?)?;
        Some(bytes.iter().rev().fold(0usize, |n, b| (n << 8) | *b as usize))
    };
    let table = offset(data.len().checked_sub(width)?)?;
    let count = data.len().checked_sub(table)? / width;
    let mut start = 0;
    let mut out = Vec::new();
    for i in 0..count.min(LIMIT) {
        let end = offset(table + i * width)?;
        out.push(text_of(data.get(start..end)?));
        start = end;
    }
    Some(out)
}

/// A serialised variant: the value, a zero byte, then its type.
fn decode(variant: &[u8]) -> Setting {
    let Some(split) = variant.iter().rposition(|b| *b == 0) else { return Setting::Other };
    let (data, kind) = (&variant[..split], &variant[split + 1..]);
    match kind {
        b"s" => Setting::Text(text_of(data)),
        b"b" => Setting::Flag(data.first().map(|b| *b != 0).unwrap_or(false)),
        b"as" => string_list(data).map(Setting::List).unwrap_or(Setting::Other),
        b"u" => {
            data.try_into().map(|bytes| Setting::Number(u32::from_le_bytes(bytes).into())).unwrap_or(Setting::Other)
        }
        _ => Setting::Other,
    }
}

/// Every setting in a database, by its full path ("/org/gnome/.../key"). `None` when the file is
/// not a (little-endian) GVDB file. At most [`LIMIT`] items, keys of [`KEY_LIMIT`] bytes and
/// [`OUTPUT_LIMIT`] bytes in all are read; `cut` says that something was left out.
pub fn read_database(data: &[u8]) -> Option<Database> {
    if !data.starts_with(SIGNATURE) {
        return None;
    }
    let start = u32_at(data, 16)? as usize;
    let end = u32_at(data, 20)? as usize;
    let table = data.get(start..end)?;
    let bloom = (u32_at(table, 0)? & 0x07ff_ffff) as usize;
    let buckets = u32_at(table, 4)? as usize;
    let first = 8usize.checked_add(bloom.checked_mul(4)?)?.checked_add(buckets.checked_mul(4)?)?;
    let chunks = table.get(first..)?.as_chunks::<ITEM>().0;
    let mut out = Database { cut: chunks.len() > LIMIT, ..Database::default() };
    let items: Vec<&[u8]> = chunks.iter().take(LIMIT).map(|item| item.as_slice()).collect();
    // an item holds only the last component of its key; its parents hold the rest
    let part = |item: &[u8]| -> Option<&[u8]> {
        let at = u32_at(item, 8)? as usize;
        let size = u16::from_le_bytes(item.get(12..14)?.try_into().ok()?) as usize;
        data.get(at..at.checked_add(size)?)
    };
    let mut given = 0usize;
    'items: for item in &items {
        if item[14] != b'v' {
            continue;
        }
        // the parts from the last to the first, measured before anything is copied
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut length = 0usize;
        let mut current: Option<&[u8]> = Some(item);
        // a key has only a few levels; the limit stops loops in damaged files
        for _ in 0..64 {
            let Some(node) = current else { break };
            let piece = part(node)?;
            length += piece.len();
            if length > KEY_LIMIT {
                out.cut = true;
                continue 'items;
            }
            parts.push(piece);
            let parent = u32_at(node, 4)?;
            current = if parent == u32::MAX { None } else { items.get(parent as usize).copied() };
        }
        let from = u32_at(item, 16)? as usize;
        let to = u32_at(item, 20)? as usize;
        let Some(value) = data.get(from..to) else { continue };
        given = given.saturating_add(length).saturating_add(value.len());
        if given > OUTPUT_LIMIT {
            out.cut = true;
            break;
        }
        let key: Vec<u8> = parts.iter().rev().flat_map(|p| p.iter().copied()).collect();
        out.settings.insert(String::from_utf8_lossy(&key).into_owned(), decode(value));
    }
    Some(out)
}

/// The text key files of a system database (`/etc/dconf/db/local.d/*`).
pub fn read_keyfile(text: &str) -> BTreeMap<String, Setting> {
    let unquote = |v: &str| v.trim().trim_start_matches(['\'', '"']).trim_end_matches(['\'', '"']).to_string();
    let mut folder = String::new();
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        if let Some(name) = line.strip_prefix('[') {
            folder = format!("/{}/", name.trim_end_matches(']').trim_matches('/'));
        } else if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            let setting = match value {
                "true" => Setting::Flag(true),
                "false" => Setting::Flag(false),
                _ => match value.strip_prefix('[') {
                    Some(list) => Setting::List(
                        list.trim_end_matches(']').split(',').map(unquote).filter(|v| !v.is_empty()).collect(),
                    ),
                    // "uint32 0", or a bare number
                    None => match value.strip_prefix("uint32 ").unwrap_or(value).parse() {
                        Ok(number) => Setting::Number(number),
                        Err(_) => Setting::Text(unquote(value)),
                    },
                },
            };
            out.insert(format!("{folder}{}", key.trim()), setting);
        }
    }
    out
}
