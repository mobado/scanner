//! Files in home folders (part of `fs_perms`): the contents of the download folder, scripts in
//! `~/.local/bin`, and program files hidden in dot folders. Nothing is executed or changed.

use super::common::{analyze_user_command, capped, clip, reasons};
use super::filemarks::program_kind;
use super::fs_perms::MODULE;
use super::persistence::history::judge_command;
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::programs;
use crate::verify::Verify;
use crate::walk::Entry as DirEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// The maximum number of files checked per folder tree.
const LIMIT: usize = 300_000;
/// Scripts larger than this are not read.
const SCRIPT_LIMIT: u64 = 256 * 1024;
/// The maximum number of single findings per kind and user.
const SHOWN: usize = 20;

const DOCUMENT_LIKE: [&str; 11] = ["pdf", "doc", "docx", "xls", "xlsx", "odt", "jpg", "jpeg", "png", "txt", "mp4"];
const RUNNABLE: [&str; 9] = ["desktop", "sh", "run", "bin", "elf", "appimage", "exe", "scr", "bat"];

/// Folders that hold thousands of ordinary program files (games, sandboxes, the trash).
const SKIPPED: [&str; 8] =
    ["Trash", "Steam", "flatpak", "containers", "docker", "node_modules", "ms-playwright", ".git"];

/// "invoice.pdf.desktop": looks like a document but runs.
pub fn is_disguised(name: &str) -> bool {
    let lower = name.to_lowercase();
    let mut parts = lower.rsplit('.');
    let (Some(last), Some(before), Some(_)) = (parts.next(), parts.next(), parts.next()) else { return false };
    RUNNABLE.contains(&last) && DOCUMENT_LIKE.contains(&before.trim())
}

/// The download folders of one home: the configured names and the user's XDG setting.
pub fn download_folders(ctx: &ScanCtx, home: &str) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = ctx.cfg.download_dirs.iter().map(|d| format!("{home}/{d}")).collect();
    if let Ok(text) = ctx.sys.read_string(format!("{home}/.config/user-dirs.dirs")) {
        for line in text.lines() {
            let Some(value) = line.trim().strip_prefix("XDG_DOWNLOAD_DIR=") else { continue };
            let value = value.trim_matches('"').trim_end_matches('/');
            // "$HOME" alone would mean the whole home folder
            if let Some(rest) = value.strip_prefix("$HOME/").filter(|r| !r.is_empty()) {
                names.insert(format!("{home}/{rest}"));
            }
        }
    }
    names
        .into_iter()
        .filter(|d| ctx.sys.symlink_metadata(d).map(|m| m.is_dir()).unwrap_or(false) && ctx.sys.may_read(d))
        .collect()
}

fn files<'a>(ctx: &'a ScanCtx, folder: &str, depth: usize) -> impl Iterator<Item = DirEntry> + 'a {
    // a folder that is a link to one the user cannot read is not walked on their behalf
    let top = if ctx.sys.may_read(folder) { ctx.sys.path(folder) } else { Default::default() };
    let walk = ctx
        .sys
        .walk(&top)
        .max_depth(depth)
        .filter_entry(|e| e.depth() == 0 || !SKIPPED.iter().any(|s| e.file_name() == *s))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file());
    capped(walk, LIMIT, folder)
}

/// The first line of a script that looks like an intrusion command.
fn suspicious_line(ctx: &ScanCtx, entry: &DirEntry) -> Option<String> {
    if entry.metadata().ok()?.len() > SCRIPT_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    ctx.sys.open_entry(entry).ok()?.take(SCRIPT_LIMIT).read_to_end(&mut bytes).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    // /dev/tcp is also the usual way for a script to test whether a port answers
    let shell = hands_over_a_shell(&text);
    text.lines()
        .map(str::trim)
        // lines that search for or print such text are common in security scripts
        .filter(|l| !l.starts_with('#') && !l.contains("grep") && !l.starts_with("echo ") && !l.starts_with("printf "))
        .find_map(|l| match judge_command(ctx, l) {
            Some((Severity::High | Severity::Critical, why)) if shell || !why.starts_with("uses /dev/tcp") => {
                Some(format!("{}  ← {why}", crate::modules::common::clip_id(l, 200)))
            }
            _ => None,
        })
}

/// Does a script that uses `/dev/tcp` also feed what arrives there to a shell?
pub fn hands_over_a_shell(text: &str) -> bool {
    [
        "0>&1",
        "0<&",
        ">& /dev/tcp",
        ">&/dev/tcp",
        "sh -i",
        "| sh",
        "|sh",
        "| bash",
        "|bash",
        "| /bin/sh",
        "| /bin/bash",
        "do $",
    ]
    .iter()
    .any(|sign| text.contains(sign))
}

fn looks_like_script(name: &str, kind: Option<&str>) -> bool {
    kind == Some("script") || [".sh", ".py", ".pl", ".run"].iter().any(|e| name.ends_with(e))
}

fn suspicious_script(path: &str, line: &str) -> Finding {
    Finding::new(Severity::High, MODULE, "FS-SCRIPT-SUSPICIOUS", format!("Script with suspicious commands: {path}"))
        .evidence(format!("{path}\n{line}"))
        .about([format!("{path}: {line}")])
        .description("The script contains a command typical of a break-in (a reverse shell, deleting logs, switching off the history …). Do not run it. If you did not put it there, find out when it appeared.")
        .verify(Verify::cmd("less").arg(path))
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
}

fn check_downloads(ctx: &ScanCtx, col: &mut Collector, folder: &str) {
    let mut programs = Vec::new();
    let mut odd = 0usize;
    for entry in files(ctx, folder, 3) {
        let Ok(meta) = entry.metadata() else { continue };
        let path = ctx.sys.display(entry.path());
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if is_disguised(&name) {
            odd += 1;
            if odd <= SHOWN {
                col.push(disguised(&path, &entry));
            }
        }
        let executable = crate::perms::executable(meta.mode());
        let kind = if executable { program_kind(ctx.sys, entry.path()) } else { None };
        if looks_like_script(&name, kind) {
            if let Some(line) = suspicious_line(ctx, &entry) {
                odd += 1;
                if odd <= SHOWN {
                    col.push(suspicious_script(&path, &line));
                }
            }
        }
        if let Some(kind) = kind.or_else(|| (executable && name.ends_with(".desktop")).then_some("launcher")) {
            programs.push(format!("{path} ({kind}, {} bytes)", meta.size()));
        }
    }
    if odd > SHOWN {
        col.note(format!("{} more suspicious files in {folder} were not listed", odd - SHOWN));
    }
    if programs.is_empty() {
        return;
    }
    programs.sort();
    let about: Vec<String> =
        programs.iter().map(|p| p.rsplit_once(" (").map_or(p.as_str(), |(path, _)| path).to_string()).collect();
    let count = programs.len();
    if count > 15 {
        programs.truncate(15);
        programs.push(format!("… and {} more", count - 15));
    }
    col.push(
        Finding::new(Severity::Low, MODULE, "FS-DOWNLOAD-PROGRAM", format!("Programs ready to run in the download folder: {folder}"))
            .evidence(clip(&programs.join("\n"), 1500))
            .about(about)
            .description("These downloaded files are allowed to run. Installers and AppImages you fetched yourself are normal; remove what you do not recognise.")
            .verify(Verify::cmd("find").arg(folder).fixed("-maxdepth 3 -type f -perm /111 -exec file {} +")),
    );
}

fn hidden_program(path: &str, size: u64) -> Finding {
    Finding::new(Severity::Medium, MODULE, "FS-HOME-HIDDEN-PROGRAM", format!("Program file hidden in a home folder: {path}"))
        .evidence(format!("{path} (ELF program, {size} bytes)"))
        .description("A compiled program with a hidden name, or lying loose in a settings or cache folder. Programs normally have their own folder or come from a package; miners and backdoors installed without root often hide like this.")
        .verify(Verify::cmd("file").arg(path))
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
        .verify(Verify::cmd("sha256sum").arg(path))
}

fn check_hidden(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let mut found: BTreeSet<(String, u64)> = BTreeSet::new();
    // (folder, depth, report every program at the top level)
    let places = [
        (home.to_string(), 1, false),
        (format!("{home}/.cache"), 4, true),
        (format!("{home}/.config"), 4, true),
        (format!("{home}/.local/share"), 4, true),
        (format!("{home}/.local"), 1, true),
    ];
    for (folder, depth, loose_counts) in places {
        for entry in files(ctx, &folder, depth) {
            let hidden = entry.file_name().to_string_lossy().starts_with('.');
            if !(hidden || (loose_counts && entry.depth() == 1)) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if crate::perms::executable(meta.mode()) && program_kind(ctx.sys, entry.path()) == Some("ELF program") {
                found.insert((ctx.sys.display(entry.path()), meta.size()));
            }
        }
    }
    let total = found.len();
    for (path, size) in found.into_iter().take(SHOWN) {
        col.push(hidden_program(&path, size));
    }
    if total > SHOWN {
        col.note(format!("{} more hidden program files in {home} were not listed", total - SHOWN));
    }
    for entry in [".local/bin", "bin"].iter().flat_map(|d| files(ctx, &format!("{home}/{d}"), 1)) {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if looks_like_script(&name, program_kind(ctx.sys, entry.path())) {
            if let Some(line) = suspicious_line(ctx, &entry) {
                col.push(suspicious_script(&ctx.sys.display(entry.path()), &line));
            }
        }
    }
}

/// Disguised files, suspicious scripts and launchers on the desktop itself.
fn check_desktop_folder(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let mut folders: BTreeSet<String> = ["Desktop", "Skrivbord"].iter().map(|d| format!("{home}/{d}")).collect();
    if let Ok(text) = ctx.sys.read_string(format!("{home}/.config/user-dirs.dirs")) {
        let desktop = text.lines().find_map(|l| l.trim().strip_prefix("XDG_DESKTOP_DIR="));
        if let Some(rest) = desktop
            .and_then(|v| v.trim_matches('"').trim_end_matches('/').strip_prefix("$HOME/"))
            .filter(|r| !r.is_empty())
        {
            folders.insert(format!("{home}/{rest}"));
        }
    }
    for folder in folders {
        for entry in files(ctx, &folder, 2) {
            let path = ctx.sys.display(entry.path());
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if is_disguised(&name) {
                col.push(disguised(&path, &entry));
            }
            if name.ends_with(".desktop") {
                let text = ctx.sys.read_string(&path).unwrap_or_default();
                // every Exec of the file is judged; the command with the worst reasons is shown
                let command = crate::modules::desktop_file::exec_values(&text)
                    .into_iter()
                    .max_by_key(|c| analyze_user_command(c, ctx.cfg).iter().map(|i| i.severity).max())
                    .unwrap_or_default();
                let command = command.as_str();
                let worst = analyze_user_command(command, ctx.cfg)
                    .into_iter()
                    .filter(|i| i.severity >= Severity::High)
                    .collect::<Vec<_>>();
                if let Some(severity) = worst.iter().map(|i| i.severity).max() {
                    col.push(
                        Finding::new(severity, MODULE, "FS-SCRIPT-SUSPICIOUS", format!("Desktop icon with a suspicious command: {path}"))
                            .about([format!("{path}: Exec={}", crate::modules::common::clip_id(command, 300))])
                            .evidence(format!("{path}\nExec={}  ← {}", clip(command, 300), reasons(&worst)))
                            .description("Clicking this icon runs a command typical of a break-in. Do not click it; find out where it came from.")
                            .verify(Verify::cmd("cat").arg(&path)),
                    );
                }
            } else if looks_like_script(&name, None) {
                if let Some(line) = suspicious_line(ctx, &entry) {
                    col.push(suspicious_script(&path, &line));
                }
            }
        }
    }
}

fn disguised(path: &str, entry: &DirEntry) -> Finding {
    let size = entry.metadata().map(|m| m.size()).unwrap_or(0);
    Finding::new(Severity::Medium, MODULE, "FS-DOWNLOAD-DISGUISED", format!("File that pretends to be a document: {path}"))
        .evidence(format!("{path} ({size} bytes)"))
        .description("The name looks like a document or picture, but the last ending makes it something that runs. That is how malicious downloads trick people into starting them. Do not open it.")
        .verify(Verify::cmd("file").arg(path))
        .verify(Verify::cmd("less").arg(path))
}

/// The maximum number of programs recorded for the baseline.
const PROGRAMS: usize = 5000;
const PROGRAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Record every program directly in a home folder, its download folders and `~/.local/bin`, so that
/// the baseline can show new ones: compiled programs and scripts that may be run.
fn record_programs(ctx: &ScanCtx, col: &mut Collector, homes: &[String]) {
    let mut found = BTreeMap::new();
    let (mut hashed, mut left_out) = (0u64, 0usize);
    for home in homes {
        let mut places = vec![(home.clone(), 1), (format!("{home}/.local/bin"), 1)];
        places.extend(download_folders(ctx, home).into_iter().map(|folder| (folder, 3)));
        for (folder, depth) in places {
            for entry in files(ctx, &folder, depth) {
                let Some(meta) = entry.metadata().ok().filter(|m| crate::perms::executable(m.mode())) else { continue };
                let Ok(file) = ctx.sys.open_entry(&entry) else { continue };
                let (elf, script) = programs::starts_as(&file);
                if !(elf || script) {
                    continue;
                }
                let path = ctx.sys.display(entry.path());
                if found.len() >= PROGRAMS {
                    left_out += 1;
                    continue;
                }
                let size = meta.size().min(programs::HASH_BYTES);
                let facts = (hashed + size <= PROGRAM_BYTES).then(|| programs::of_file(ctx.sys, file)).flatten();
                hashed += if facts.is_some() { size } else { 0 };
                let kind = if elf { "ELF program" } else { "script" };
                found.insert(path, facts.map(|f| f.line()).unwrap_or_else(|| format!("{kind}, (content not checked)")));
            }
        }
    }
    if left_out > 0 {
        col.note(format!("{left_out} programs in home folders were not recorded for the baseline (limit {PROGRAMS})"));
    }
    col.inventory.home_programs = Some(found);
}

pub(crate) fn check_home_files(ctx: &ScanCtx, col: &mut Collector, homes: &[String]) {
    record_programs(ctx, col, homes);
    for home in homes {
        for folder in download_folders(ctx, home) {
            check_downloads(ctx, col, &folder);
        }
        check_desktop_folder(ctx, col, home);
        check_hidden(ctx, col, home);
    }
}
