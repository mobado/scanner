//! What can be learned about a program file without running it: its SHA-256 (to look up on
//! VirusTotal or MalwareBazaar), whether it is compiled, and whether it is packed with UPX. Files
//! are opened under the rules of [`SysRoot`].

use crate::procinfo::ProcInfo;
use crate::sys::SysRoot;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};

/// The maximum part of a program that is hashed.
pub const HASH_BYTES: u64 = 512 * 1024 * 1024;

/// UPX writes its marker in the first header it adds, right after the program's own headers...
const UPX_HEAD: usize = 4096;
/// ...and again in the trailer at the very end.
const UPX_TAIL: u64 = 64;

#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    /// SHA-256 of the file, or of its first [`HASH_BYTES`] when it is larger.
    pub sha256: String,
    pub whole: bool,
    pub elf: bool,
    /// A script: it starts with "#!".
    pub script: bool,
    pub upx: bool,
    pub bytes: u64,
}

impl Facts {
    /// "sha256 ...", saying so when it does not cover the whole file.
    pub fn hash(&self) -> String {
        if self.whole {
            format!("sha256 {}", self.sha256)
        } else {
            format!("sha256 of the first {} MiB {} ({} bytes)", HASH_BYTES / 1024 / 1024, self.sha256, self.bytes)
        }
    }

    /// "ELF program, sha256 ..., packed with UPX"
    pub fn line(&self) -> String {
        let kind = if self.elf {
            "ELF program"
        } else if self.script {
            "script"
        } else {
            "file"
        };
        let packed = if self.upx { ", packed with UPX" } else { "" };
        format!("{kind}, {}{packed}", self.hash())
    }
}

/// The first bytes of a file: is it a compiled program, or a script?
pub fn starts_as(file: &File) -> (bool, bool) {
    let mut magic = [0u8; 4];
    let read = file.read_at(&mut magic, 0).unwrap_or(0);
    (read == 4 && &magic == b"\x7fELF", read >= 2 && &magic[..2] == b"#!")
}

/// Is this file a Java archive, which `java -jar` runs as a program: a ZIP file (`PK\x03\x04`)?
pub fn is_java_archive(file: &File) -> bool {
    let mut magic = [0u8; 4];
    file.read_at(&mut magic, 0).unwrap_or(0) == 4 && &magic == b"PK\x03\x04"
}

fn holds_upx_mark(data: &[u8]) -> bool {
    data.windows(4).any(|w| w == b"UPX!")
}

/// Inspect an open file.
pub fn of_file(sys: &SysRoot, file: File) -> Option<Facts> {
    let bytes = file.metadata().ok()?.size();
    let (elf, script) = starts_as(&file);
    let upx = elf && {
        let mut head = vec![0u8; UPX_HEAD];
        let read = file.read_at(&mut head, 0).unwrap_or(0);
        let mut tail = vec![0u8; UPX_TAIL as usize];
        let end = file.read_at(&mut tail, bytes.saturating_sub(UPX_TAIL)).unwrap_or(0);
        holds_upx_mark(&head[..read]) || holds_upx_mark(&tail[..end])
    };
    let (sha256, whole) = sys.sha256_once(file, HASH_BYTES)?;
    Some(Facts { sha256, whole, elf, script, upx, bytes })
}

/// Inspect the file at this path (under the scanned root).
pub fn at(sys: &SysRoot, path: &str) -> Option<Facts> {
    of_file(sys, sys.open(path).ok()?)
}

/// [`at`] for a compiled program or a script; other files are not read.
pub fn program_at(sys: &SysRoot, path: &str) -> Option<Facts> {
    let file = sys.open(path).ok()?;
    let (elf, script) = starts_as(&file);
    (elf || script).then(|| of_file(sys, file)).flatten()
}

/// Inspect the program a process runs: exactly that file, even if it has been deleted.
pub fn of_process(sys: &SysRoot, p: &ProcInfo) -> Option<Facts> {
    if !sys.is_live() {
        // a made-up /proc: its links name files under the scanned root
        return at(sys, p.exe.as_deref()?);
    }
    // proc-unchecked: checked with is_still_there right after
    let file = sys.open(format!("/proc/{}/exe", p.pid)).ok()?;
    // the process id may have been reused by another process since the processes were read
    p.is_still_there(sys).then(|| of_file(sys, file)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upx_is_found_where_upx_puts_its_mark() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys = SysRoot::new(dir.path());
        let facts = |name: &str, data: &[u8]| {
            std::fs::write(dir.path().join(name), data).expect("write");
            at(&sys, &format!("/{name}")).expect("facts")
        };
        let mut elf = b"\x7fELF".to_vec();
        elf.resize(100_000, 0);
        assert!(!facts("plain", &elf).upx && facts("plain", &elf).elf);
        let mut head = elf.clone();
        head[236..240].copy_from_slice(b"UPX!");
        assert!(facts("head", &head).upx);
        let mut tail = elf.clone();
        let at_end = tail.len() - 36;
        tail[at_end..at_end + 4].copy_from_slice(b"UPX!");
        assert!(facts("tail", &tail).upx);
        // a program that only mentions the marker somewhere is not packed
        let mut inside = elf.clone();
        inside[50_000..50_004].copy_from_slice(b"UPX!");
        assert!(!facts("inside", &inside).upx);
        // and neither is a text about it
        assert!(!facts("note", b"#!/bin/sh\necho UPX!\n").upx);
        assert_eq!(
            facts("note", b"#!/bin/sh\n").hash(),
            format!("sha256 {}", crate::sys::sha256_bytes(b"#!/bin/sh\n"))
        );
    }
}
