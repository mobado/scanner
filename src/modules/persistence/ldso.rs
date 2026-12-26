//! The dynamic linker's files: ld.so.conf, the library cache and ld.so.preload.

use super::*;

/// The folders the loader searches without being told to.
pub(crate) const LIBRARY_DEFAULTS: [&str; 6] = [
    "/lib",
    "/usr/lib",
    "/lib64",
    "/usr/lib64",
    concat!("/lib/", crate::multiarch!()),
    concat!("/usr/lib/", crate::multiarch!()),
];

/// Why a folder of libraries (or programs) is a danger: a temporary or home folder, or one that an
/// ordinary user can change: the folder itself, or any folder above it, since whoever can write
/// there can move the one below aside and put their own in its place. A folder that is not there
/// yet is judged by the nearest one that is: whoever can write there can make it. The loader's cache
/// is used by setuid programs too, so a library from such a folder is a way to become root.
pub(crate) fn unsafe_library_folder(ctx: &ScanCtx, dir: &str) -> Option<String> {
    if ctx.cfg.is_temp_path(dir) || ["/home/", "/root/", "/var/www/"].iter().any(|p| dir.starts_with(p)) {
        return Some("a temporary, home or web folder".into());
    }
    let walked = system::walked(ctx, dir);
    let mut at = std::path::Path::new(&walked);
    let mut missing = false;
    // the folder below the one looked at, when it is there and belongs to root
    let mut below_is_roots = false;
    loop {
        let name = at.to_string_lossy().into_owned();
        match ctx.sys.metadata(&name) {
            Ok(m) => {
                // in a sticky folder (like /tmp) others cannot move what is not theirs
                let held = below_is_roots && crate::perms::sticky(m.mode());
                // Debian's `staff` may write below /usr/local
                let staff = m.gid() == 50
                    && (name == "/usr/local"
                        || crate::exceptions::comes_from(&name, &[crate::exceptions::Origin::UsrLocal]));
                let others = crate::perms::others_write(m.mode()) && !held;
                let group = crate::perms::group_write(m.mode()) && m.gid() != 0 && !staff && !held;
                if others || ctx.sys.is_live() && (group || m.uid() != 0) {
                    let which = match (name == walked, missing) {
                        (true, _) => "a folder".to_string(),
                        (false, true) => format!("a folder that is not there yet and can be made, since {name}"),
                        (false, false) => format!("a folder below {name}, which"),
                    };
                    return Some(format!(
                        "{which} that others than root can write to (owner {}:{}, mode {})",
                        m.uid(),
                        m.gid(),
                        mode_string(m.mode())
                    ));
                }
                below_is_roots = !ctx.sys.is_live() || m.uid() == 0;
            }
            Err(_) => {
                missing = true;
                below_is_roots = false;
            }
        }
        at = at.parent()?;
    }
}

/// /etc/ld.so.conf, the files it includes and /etc/ld.so.conf.d/*: library search paths. ldconfig
/// also puts folders given on its command line in the cache, so the cache is compared with them.
pub(crate) fn check_ld_conf(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = vec!["/etc/ld.so.conf".to_string()];
    files.extend(listed(ctx, col, "/etc/ld.so.conf.d").into_iter().map(|n| format!("/etc/ld.so.conf.d/{n}")));
    let listed = files.len();
    let mut seen: HashSet<String> = files.iter().cloned().collect();
    let mut configured: Vec<String> = LIBRARY_DEFAULTS.iter().map(|d| d.to_string()).collect();
    let mut at = 0;
    let mut cut = false;
    while at < files.len() {
        let path = files[at].clone();
        at += 1;
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if at > listed {
            record_as(ctx, col, &path, "ld-include");
        } else {
            record(ctx, col, &path);
        }
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("hwcap ") {
                continue;
            }
            if let Some(patterns) = line.strip_prefix("include ").or_else(|| line.strip_prefix("include\t")) {
                // relative to the folder of the file that names it
                let base = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/etc");
                for pattern in patterns.split_whitespace() {
                    let pattern =
                        if pattern.starts_with('/') { pattern.to_string() } else { format!("{base}/{pattern}") };
                    for file in expand_glob(ctx, col, &pattern) {
                        if seen.insert(file.clone()) {
                            add_included(col, &mut files, listed, "ld.so.conf", &mut cut, file);
                        }
                    }
                }
                continue;
            }
            // "folder=type" is an old form
            let dir = line.split('=').next().unwrap_or(line).trim();
            configured.push(dir.to_string());
            if let Some(why) = unsafe_library_folder(ctx, dir) {
                col.push(
                    Finding::new(Severity::High, MODULE, "PERS-LDCONF", format!("Library search path in an unusual place: {dir}"))
                        .path(&path)
.evidence(format!("{path}:{}: {dir}\n{why}", i + 1))
                        .about([format!("{path}: {dir}")])
                        .description("ld.so.conf lists folders where the system looks for shared libraries, setuid programs included. A library put in this folder replaces a real one for every program – a rootkit technique, and a way to become root.")
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("ls -ld").arg(dir)),
                );
            }
        }
    }
    check_library_cache(ctx, col, &configured);
}

/// The folders of `ldconfig -p`'s libraries that no configured folder holds (a folder holds what
/// is in it and below it, such as glibc's `glibc-hwcaps`). Folders are compared as walked.
pub fn cache_folders_outside(listing: &str, configured: &[String], walked: impl Fn(&str) -> String) -> Vec<String> {
    let configured: Vec<String> = configured.iter().map(|d| walked(d.trim_end_matches('/'))).collect();
    let mut out: Vec<String> = listing
        .lines()
        .filter_map(|line| line.split_once(" => ").and_then(|(_, library)| library.trim().rsplit_once('/')))
        .map(|(folder, _)| folder.to_string())
        .filter(|folder| {
            let real = walked(folder);
            !configured.iter().any(|d| real == *d || real.starts_with(&format!("{d}/")))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub(crate) fn check_library_cache(ctx: &ScanCtx, col: &mut Collector, configured: &[String]) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(bin) = crate::external_tools::find_binary("ldconfig") else { return };
    let listing = match crate::external_tools::run_capture(&bin, &["-p"], 30) {
        Ok(output) => output.stdout,
        Err(e) => {
            col.note(format!("The library cache could not be listed: {e}"));
            return;
        }
    };
    for folder in cache_folders_outside(&listing, configured, |d| system::walked(ctx, d)) {
        let unsafe_why = unsafe_library_folder(ctx, &folder);
        col.push(
            Finding::new(
                if unsafe_why.is_some() { Severity::High } else { Severity::Medium },
                MODULE,
                "PERS-LDCACHE",
                format!("The library cache holds a folder no configuration names: {folder}"),
            )
            .evidence(format!("ldconfig -p lists libraries in {folder}{}", unsafe_why.map(|w| format!("\n{w}")).unwrap_or_default()))
            .about([&folder])
            .description("Every program, setuid programs too, can load libraries from the folders in the cache. A folder that no ld.so.conf file names was put there by running ldconfig with it; running ldconfig without it removes it.")
            .verify(Verify::cmd("ldconfig -p | grep -F").arg(&folder))
            .verify(Verify::cmd("ls -ld").arg(&folder)),
        );
    }
}

pub(crate) fn check_ld_preload(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/ld.so.preload";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    let libs: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if libs.is_empty() {
        return;
    }
    // a line may name several libraries; a replaced library file is also a change
    let about: Vec<String> = libs
        .iter()
        .flat_map(|line| line.split([' ', '\t', ':']).filter(|l| !l.is_empty()))
        .map(|lib| {
            match lib.starts_with('/').then(|| ctx.sys.sha256_real(&ctx.sys.path(lib), 64 * 1024 * 1024)).flatten() {
                Some(hash) => format!("{lib} (sha256 {hash})"),
                None => format!("{lib} (content not checked)"),
            }
        })
        .collect();
    col.push(
        Finding::new(Severity::Critical, MODULE, "PERS-LDPRELOAD", "/etc/ld.so.preload loads libraries into every program")
            .path(path)
.evidence(format!("{path}:\n{}", libs.join("\n")))
            .about(about)
            .description("Libraries in /etc/ld.so.preload are loaded into every dynamically linked program. It is the most common method for user-mode rootkits to hide files, processes and connections.")
            .verify(Verify::cmd("cat").arg(path))
            .verify_all(libs.iter().map(|l| Verify::cmd("ls -l").arg(l).and(Verify::cmd("dpkg -S").arg(l)))),
    );
}

/// The folders of hand-installed libraries that Debian's `ld.so.conf.d` puts before `/usr/lib`.
const LOCAL_LIBRARY_FOLDERS: [&str; 2] = ["/usr/local/lib", concat!("/usr/local/lib/", crate::multiarch!())];

/// How many libraries of the local folders are read at most.
const LOCAL_LIBRARIES: usize = 2000;

/// Is this a library's file name (`libz.so.1`, `libx.so`, `ld-…`)?
fn library_name(name: &str) -> bool {
    (name.starts_with("lib") || name.starts_with("ld-")) && (name.ends_with(".so") || name.contains(".so."))
}

/// Libraries in /usr/local/lib and its multiarch folder, which the loader searches before the
/// system's: each one (links and glibc's `glibc-hwcaps` folders too) is recorded, and one with the
/// name of a library in /usr/lib's multiarch folder takes that library's place for every program,
/// root's and setuid ones too: Medium, High for a library that logins and root's programs load.
pub(crate) fn check_local_libraries(ctx: &ScanCtx, col: &mut Collector) {
    let system = concat!("/usr/lib/", crate::multiarch!());
    let system_names: std::collections::HashSet<String> = ctx.sys.dir_names(system).into_iter().collect();
    let mut found = Vec::new();
    for dir in LOCAL_LIBRARY_FOLDERS {
        let mut folders = vec![dir.to_string()];
        let hwcaps = format!("{dir}/glibc-hwcaps");
        folders.extend(ctx.sys.dir_names(&hwcaps).into_iter().map(|n| format!("{hwcaps}/{n}")));
        for folder in folders {
            for name in ctx.sys.dir_names(&folder).into_iter().filter(|n| library_name(n)) {
                if found.len() >= LOCAL_LIBRARIES {
                    ctx.sys.note_cut_short(dir, LOCAL_LIBRARIES);
                    break;
                }
                let path = format!("{folder}/{name}");
                record(ctx, col, &path);
                found.push((path, name));
            }
        }
    }
    for (path, name) in found {
        if !system_names.contains(&name) {
            continue;
        }
        let login = crate::modules::filemarks::LOGIN_LIBRARIES.iter().any(|p| name.starts_with(p));
        col.push(
            Finding::new(
                if login { Severity::High } else { Severity::Medium },
                MODULE,
                "PERS-LIB-SHADOW",
                format!("A library in /usr/local takes the place of the system's: {path}"),
            )
            .path(&path)
            .evidence(format!("{path}\nhas the name of {system}/{name}, and the loader looks in /usr/local first"))
            .about([format!("{path} {}", ctx.sys.sha256_real(&ctx.sys.path(&path), 256 * 1024 * 1024).unwrap_or_default())])
            .description("Debian's loader settings put /usr/local/lib before /usr/lib, so after ldconfig every program that uses this library, root's and setuid programs too, loads this copy instead of the one Debian installed. Check that you built and installed it yourself.")
            .verify(Verify::cmd("ls -l").arg(&path))
            .verify(Verify::cmd("ldconfig -p | grep -F").arg(&name)),
        );
    }
}
