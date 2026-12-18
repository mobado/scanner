//! One reading of dpkg's records per scan: which package lists a path, which checksum a package
//! records for it, the diversions, the installed packages and the conffiles.
//!
//! Every question about package ownership used to read all of `/var/lib/dpkg/info` again. The
//! index is built once (lazily, on the first question) and shared by every copy of a `SysRoot`
//! until the next scan starts ([`SysRoot::reset_dpkg_index`]) or it gets old.

use crate::sys::SysRoot;
use std::collections::{HashMap, HashSet};

/// Larger than any real status file, so a big machine is read in full.
const LARGE_READ: u64 = 256 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct DpkgIndex {
    /// Name as dpkg writes it (no leading `/`) -> the packages whose `.list` holds it.
    pub listed: HashMap<String, Vec<String>>,
    /// Name -> (package, md5) from the `.md5sums` files.
    pub sums: HashMap<String, Vec<(String, String)>>,
    /// (from, to, package) of `/var/lib/dpkg/diversions`.
    pub diversions: Vec<(String, String, String)>,
    /// The packages dpkg knows (status file, and those waiting in `updates`).
    pub known: HashSet<String>,
    /// (package, path) of the conffiles in /etc.
    pub settings: HashSet<(String, String)>,
    /// Conffile path -> (package, md5) from the status file (not the obsolete ones).
    pub conffile_sums: HashMap<String, Vec<(String, String)>>,
    /// The packages that have an `.md5sums` file.
    pub with_sums: HashSet<String>,
}

impl DpkgIndex {
    pub fn build(sys: &SysRoot) -> DpkgIndex {
        let diversions = sys.read_string("/var/lib/dpkg/diversions").map(|t| diversions(&t)).unwrap_or_default();
        let mut index = DpkgIndex { diversions, ..DpkgIndex::default() };
        index.read_status(sys);
        for file in sys.dir_names("/var/lib/dpkg/info") {
            if let Some(pkg) = file.strip_suffix(".list") {
                let Ok(text) = sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
                for line in text.lines() {
                    index.listed.entry(line.trim_start_matches('/').to_string()).or_default().push(pkg.to_string());
                }
            } else if let Some(pkg) = file.strip_suffix(".md5sums") {
                index.with_sums.insert(pkg.to_string());
                let Ok(text) = sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
                for line in text.lines() {
                    let Some((sum, name)) = line.split_once("  ") else { continue };
                    index
                        .sums
                        .entry(name.trim_start_matches("./").to_string())
                        .or_default()
                        .push((pkg.to_string(), sum.to_string()));
                }
            }
        }
        index
    }

    fn read_status(&mut self, sys: &SysRoot) {
        let Ok(text) = sys.read_string_max("/var/lib/dpkg/status", LARGE_READ) else { return };
        let (mut package, mut inside) = (String::new(), false);
        for line in text.lines() {
            if let Some(name) = line.strip_prefix("Package: ") {
                package = name.trim().to_string();
                self.known.insert(package.clone());
                inside = false;
            } else if line.starts_with("Conffiles:") {
                inside = true;
            } else if inside && line.starts_with(' ') {
                let mut f = line.split_whitespace();
                let (Some(path), sum) = (f.next(), f.next()) else { continue };
                // only in /etc: a "conffile" among the programs would excuse its content
                if path.starts_with("/etc/") {
                    self.settings.insert((package.clone(), path.to_string()));
                }
                if let Some(sum) = sum {
                    if f.next() != Some("obsolete") {
                        self.conffile_sums
                            .entry(path.to_string())
                            .or_default()
                            .push((package.clone(), sum.to_string()));
                    }
                }
            } else {
                inside = false;
            }
        }
        // while dpkg is working, the newest entries wait in a journal before they reach the status file
        if !self.known.is_empty() {
            for name in sys.dir_names("/var/lib/dpkg/updates") {
                let Ok(text) = sys.read_string(format!("/var/lib/dpkg/updates/{name}")) else { continue };
                self.known
                    .extend(text.lines().filter_map(|l| l.strip_prefix("Package: ")).map(|n| n.trim().to_string()));
            }
        }
    }
}

/// (original path, new name, package) from `/var/lib/dpkg/diversions`; the package ":" means someone
/// ran `dpkg-divert` by hand.
pub fn diversions(text: &str) -> Vec<(String, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    lines.as_chunks::<3>().0.iter().map(|c| (c[0].to_string(), c[1].to_string(), c[2].to_string())).collect()
}
