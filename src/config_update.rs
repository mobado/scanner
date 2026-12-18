//! Adding the default entries of new versions to the whitelist.
//!
//! A new version may add default entries (a newly recognised harmless program, a new PAM module
//! and so on). They are added to the user's whitelist:
//!
//! * in memory, whenever the program loads a whitelist;
//! * to the file by `scanner --update-config` (run by the Debian package on every install and
//!   upgrade), keeping comments and the user's own entries, after saving a `.bak` copy.
//!
//! A record next to the file (`whitelist.defaults.json`) lists the defaults already offered, so
//! an entry the user removed is not added again. `add_new_defaults = false` in the file turns
//! this off.

use crate::config::Config;
use crate::error::ScanError;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The lists that new versions may add entries to. Lists only the user fills (ignored findings,
/// own units, key comments, scan roots) are never changed.
const GROWING_LISTS: [&str; 25] = [
    "remote_desktop_programs",
    "tunnel_programs",
    "cpu_heavy_programs",
    "download_dirs",
    "allowed_capability_files",
    "trusted_apt_hosts",
    "common_remote_ports",
    "trusted_resolvers",
    "allowed_out_of_tree_modules",
    "known_rootkit_modules",
    "web_roots",
    "allowed_listen_ports",
    "allowed_listen_processes",
    "suspicious_remote_ports",
    "temp_dirs",
    "shell_names",
    "script_interpreters",
    "known_malware_names",
    "allowed_argv0_mismatch",
    "kernel_thread_prefixes",
    "allowed_suid",
    "fs_exclude_paths",
    "allowed_cron_files",
    "allowed_pam_modules",
    "allowed_ld_preload",
];

fn to_map(cfg: &Config) -> Map<String, Value> {
    match serde_json::to_value(cfg) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn key(field: &str, v: &Value) -> String {
    format!("{field}={v}")
}

/// Default entries that are neither in `current` nor already offered, per list.
fn missing(current: &Map<String, Value>, seen: &BTreeSet<String>) -> Vec<(&'static str, Vec<Value>)> {
    let defaults = to_map(&Config::default());
    let mut out = Vec::new();
    for field in GROWING_LISTS {
        let Some(Value::Array(def)) = defaults.get(field) else { continue };
        let have: &[Value] = current.get(field).and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]);
        let mut add: Vec<Value> = Vec::new();
        for v in def {
            if !have.contains(v) && !add.contains(v) && !seen.contains(&key(field, v)) {
                add.push(v.clone());
            }
        }
        if !add.is_empty() {
            out.push((field, add));
        }
    }
    out
}

/// Add new defaults to a loaded configuration (in memory). Returns how many were added.
pub fn merge(cfg: &mut Config, seen: &BTreeSet<String>) -> usize {
    if !cfg.add_new_defaults {
        return 0;
    }
    let mut map = to_map(cfg);
    let additions = missing(&map, seen);
    let mut n = 0;
    for (field, values) in additions {
        if let Some(Value::Array(a)) = map.get_mut(field) {
            n += values.len();
            a.extend(values);
        }
    }
    if n > 0 {
        if let Ok(new) = serde_json::from_value(Value::Object(map)) {
            *cfg = new;
        }
    }
    n
}

/// `whitelist.toml` → `whitelist.defaults.json`
pub fn record_path(file: &Path) -> PathBuf {
    file.with_extension("defaults.json")
}

/// The defaults already offered for this file. No record (an older version wrote none) is an empty
/// one. A record that is damaged, too large, unreadable, or (as root) changeable by others is an
/// error, never taken as empty: that would offer every default again, also those the user
/// removed, and the defaults are entries that hide findings.
pub fn read_record(file: &Path) -> Result<BTreeSet<String>, String> {
    use std::io::Read;
    let path = record_path(file);
    let shown = path.display();
    let handle = match std::fs::File::open(&path) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(format!("{shown} could not be read: {e}")),
    };
    if crate::sys::is_root() {
        if let Some(why) = crate::trust::changeable_by_others(&path) {
            return Err(format!("{shown} was not used, because {why}"));
        }
    }
    let mut text = String::new();
    handle
        .take(crate::config::MOST_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{shown} could not be read: {e}"))?;
    if text.len() as u64 > crate::config::MOST_BYTES {
        return Err(format!("{shown} is larger than any record the scanner writes"));
    }
    serde_json::from_str(&text)
        .map_err(|e| format!("{shown} is damaged ({e}); remove it only if you want every default offered again"))
}

/// The record saying that every current default has been offered, as text.
pub fn record_text() -> Result<String, ScanError> {
    let defaults = to_map(&Config::default());
    let mut all = BTreeSet::new();
    for field in GROWING_LISTS {
        if let Some(Value::Array(a)) = defaults.get(field) {
            all.extend(a.iter().map(|v| key(field, v)));
        }
    }
    serde_json::to_string_pretty(&all).map_err(|e| ScanError::Config(e.to_string()))
}

/// Record that every current default has been offered for this file.
pub fn write_record(file: &Path) -> Result<(), ScanError> {
    let path = record_path(file);
    crate::saving::save_readable(&path, record_text()?.as_bytes()).map_err(|e| ScanError::io(path, e))
}

#[derive(Debug, PartialEq)]
pub enum Update {
    /// There was no file; one with the defaults was written.
    Created,
    /// Entries were added ("list: value" each); the old file was saved as the backup.
    Added {
        entries: Vec<String>,
        backup: PathBuf,
    },
    UpToDate,
    /// The file says `add_new_defaults = false`.
    SwitchedOff,
}

fn show(v: &Value) -> String {
    v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string())
}

/// Add new defaults to a TOML document without disturbing comments or layout.
fn edit_toml(text: &str, additions: &[(&str, Vec<Value>)]) -> Result<String, ScanError> {
    let mut doc: toml_edit::DocumentMut =
        text.parse().map_err(|e: toml_edit::TomlError| ScanError::Config(e.to_string()))?;
    for (field, values) in additions {
        if !doc.contains_key(field) {
            doc.insert(field, toml_edit::value(toml_edit::Array::new()));
        }
        let Some(array) = doc.get_mut(field).and_then(|i| i.as_array_mut()) else { continue };
        for v in values {
            let mut item = match v {
                Value::Number(n) => toml_edit::Value::from(n.as_i64().unwrap_or_default()),
                other => toml_edit::Value::from(show(other)),
            };
            item.decor_mut().set_prefix("\n    ");
            array.push_formatted(item);
        }
        array.set_trailing("\n");
        array.set_trailing_comma(true);
    }
    Ok(doc.to_string())
}

/// The text of a whitelist after a change that gave `cfg`, made from the file as it is: a setting
/// that did not change keeps its lines (comments and layout), a setting that did is replaced, and
/// everything the scanner does not know (comments, other keys) stays where it is. `existing` is
/// `None` for a file that does not exist yet.
pub fn edited_whitelist(existing: Option<&str>, cfg: &Config, header: &str) -> Result<String, ScanError> {
    let body = cfg.to_toml()?;
    let Some(existing) = existing else { return Ok(format!("{header}\n{body}")) };
    let new_doc: toml_edit::DocumentMut =
        body.parse().map_err(|e: toml_edit::TomlError| ScanError::Config(e.to_string()))?;
    let mut doc: toml_edit::DocumentMut =
        existing.parse().map_err(|e: toml_edit::TomlError| ScanError::Config(e.to_string()))?;
    // what each key means, not how it is written, decides whether it changed
    let old_values: toml::Table = toml::from_str(existing).map_err(|e| ScanError::Config(e.to_string()))?;
    let new_values: toml::Table = toml::from_str(&body).map_err(|e| ScanError::Config(e.to_string()))?;
    for (key, item) in new_doc.iter() {
        if old_values.get(key).is_some() && old_values.get(key) == new_values.get(key) {
            continue;
        }
        doc.insert(key, item.clone());
    }
    // a setting of the scanner that is empty now is left out of the new text (`approved_findings`):
    // it goes from the file as well. A key the scanner does not know stays.
    let unknown = Config::unknown_keys(existing, false);
    for key in old_values.keys().filter(|k| new_values.get(*k).is_none() && !unknown.contains(*k)) {
        doc.remove(key);
    }
    Ok(doc.to_string())
}

/// A whitelist, its record of defaults and its copy of the old file are meant to be read by
/// everyone. Versions 0.40.43 and 0.40.44 made them with mode 0600, so that the window and every scan
/// of an ordinary user stopped on "could not read the whitelist". Whoever owns the file gives it the
/// mode back (a link is left alone: it is not what is read).
fn make_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let siblings = [path.to_path_buf(), record_path(path), path.with_extension("toml.bak")];
    for file in siblings {
        let Ok(meta) = std::fs::symlink_metadata(&file) else { continue };
        let mode = crate::perms::bits(std::os::unix::fs::MetadataExt::mode(&meta));
        if meta.is_file() && mode & 0o044 != 0o044 {
            let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode | 0o644));
        }
    }
}

/// Create or update a whitelist file with the defaults of this version.
pub fn update_file(path: &Path) -> Result<Update, ScanError> {
    make_readable(path);
    if !path.exists() {
        let body = Config::default().to_toml()?;
        let text = format!(
            "# Whitelist for scanner (Debian 13 \"Trixie\").\n# New default entries are added automatically when scanner is upgraded; your own changes\n# are kept, and entries you remove stay removed. Set add_new_defaults = false to stop that.\n# '*' in allowed_suid and fs_exclude_paths matches one name (not '/').\n\n{body}"
        );
        crate::saving::save_readable(path, text.as_bytes()).map_err(|e| ScanError::io(path, e))?;
        write_record(path)?;
        return Ok(Update::Created);
    }
    let text = std::fs::read_to_string(path).map_err(|e| ScanError::io(path, e))?;
    let is_json = path.extension().map(|e| e.eq_ignore_ascii_case("json")).unwrap_or(false);
    // what the file itself contains (missing fields count as empty here)
    let present: Value = if is_json {
        serde_json::from_str(&text).map_err(|e| ScanError::Config(format!("{}: {e}", path.display())))?
    } else {
        toml::from_str(&text).map_err(|e| ScanError::Config(format!("{}: {e}", path.display())))?
    };
    // a file that does not load is never rewritten
    let cfg: Config =
        serde_json::from_value(present.clone()).map_err(|e| ScanError::Config(format!("{}: {e}", path.display())))?;
    if !cfg.add_new_defaults {
        return Ok(Update::SwitchedOff);
    }
    let mut map = present.as_object().cloned().unwrap_or_default();
    let seen = read_record(path).map_err(|why| ScanError::Config(format!("no defaults were added: {why}")))?;
    let additions = missing(&map, &seen);
    if additions.is_empty() {
        write_record(path)?;
        return Ok(Update::UpToDate);
    }
    let new_text = if is_json {
        for (field, values) in &additions {
            if let Some(a) = map.entry(field.to_string()).or_insert_with(|| Value::Array(Vec::new())).as_array_mut() {
                a.extend(values.clone());
            }
        }
        serde_json::to_string_pretty(&map).map_err(|e| ScanError::Config(e.to_string()))?
    } else {
        edit_toml(&text, &additions)?
    };
    let mut backup = path.as_os_str().to_owned();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    crate::saving::save_readable(&backup, text.as_bytes()).map_err(|e| ScanError::io(&backup, e))?;
    crate::saving::save_readable(path, new_text.as_bytes()).map_err(|e| ScanError::io(path, e))?;
    write_record(path)?;
    let entries = additions.iter().flat_map(|(f, v)| v.iter().map(move |v| format!("{f}: {}", show(v)))).collect();
    Ok(Update::Added { entries, backup })
}
