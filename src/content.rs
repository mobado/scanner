//! What is known about the content of a file the scanner keeps for a baseline: the hash of all of
//! it, the hash of the beginning of a file that is larger than the limit (with its size), or
//! nothing, because it could not be read. A file is never left out because it is large or
//! unreadable: that would make it vanish from the baseline and from every comparison.
//!
//! The inventory and the baseline keep it as one string, so that older baselines (a plain hash)
//! are read as they are: [`Content::encode`] and [`Content::parse`].

use crate::sys::SysRoot;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// The SHA-256 of the whole file.
    Whole(String),
    /// The file is larger than the limit: the SHA-256 of its first part, and its size.
    Partial { hash_of_first: String, size: u64 },
    /// The file could not be read.
    Unreadable,
}

const PARTIAL: &str = "partial:";
const UNREADABLE: &str = "unreadable";

impl Content {
    /// The form kept in the inventory and the baseline.
    pub fn encode(&self) -> String {
        match self {
            Content::Whole(hash) => hash.clone(),
            Content::Partial { hash_of_first, size } => format!("{PARTIAL}{size}:{hash_of_first}"),
            Content::Unreadable => UNREADABLE.to_string(),
        }
    }

    /// Read what [`Self::encode`] made. A plain string is a hash of the whole file (every baseline
    /// before this form).
    pub fn parse(text: &str) -> Content {
        if text == UNREADABLE {
            return Content::Unreadable;
        }
        if let Some((size, hash)) = text.strip_prefix(PARTIAL).and_then(|rest| rest.split_once(':')) {
            if let Ok(size) = size.parse() {
                return Content::Partial { hash_of_first: hash.to_string(), size };
            }
        }
        Content::Whole(text.to_string())
    }

    /// For a person: "hash …", "the first part only (N bytes in all) …" or "not read".
    pub fn describe(text: &str) -> String {
        match Content::parse(text) {
            Content::Whole(hash) => format!("sha256 {hash}"),
            Content::Partial { hash_of_first, size } => {
                format!("{size} bytes, larger than the limit: sha256 of the first part {hash_of_first}")
            }
            Content::Unreadable => "content not read (the file could not be read)".to_string(),
        }
    }

    /// The content of the file at `real`, hashed up to `limit` bytes.
    pub fn of_file(sys: &SysRoot, real: &Path, limit: u64) -> Content {
        let Some((hash, whole)) = sys.sha256_real_part(real, limit) else { return Content::Unreadable };
        if whole {
            return Content::Whole(hash);
        }
        match sys.metadata_real(real) {
            Ok(meta) => Content::Partial { hash_of_first: hash, size: std::os::unix::fs::MetadataExt::size(&meta) },
            Err(_) => Content::Unreadable,
        }
    }
}
