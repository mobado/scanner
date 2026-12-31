//! services: web shells in web folders, and risky container setups.

use super::{webcode, Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::modules::common::{clip, clip_id, mode_string};
use crate::modules::net_proc::{parse_proc_net, Proto};
use crate::procinfo::status_field;
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

pub const MODULE: &str = "services";

const MAX_FILES: usize = 40_000;
const MAX_BYTES: u64 = 1024 * 1024;

/// Code that runs whatever a web visitor sends (spaces removed, lower case).
const SHELL_PATTERNS: [&str; 17] = [
    "eval($_post",
    "eval($_get",
    "eval($_request",
    "eval($_cookie",
    "assert($_",
    "system($_",
    "exec($_",
    "passthru($_",
    "shell_exec($_",
    "popen($_",
    "proc_open($_",
    "eval(base64_decode(",
    "eval(gzinflate(",
    "eval(str_rot13(",
    "eval(gzuncompress(",
    "runtime.getruntime().exec(request",
    "preg_replace(\"/.*/e\"",
];

/// What a visitor sends, as PHP names it.
const VISITOR_INPUT: [&str; 4] = ["$_get", "$_post", "$_request", "$_cookie"];

/// Files PHP reads and runs (`include($_GET['p'])`, also without parentheses).
const PHP_INCLUDES: [&str; 4] = ["include", "include_once", "require", "require_once"];

pub fn webshell_pattern(content: &str) -> Option<&'static str> {
    pattern_in(content, &without_php_comments(content))
}

/// The pattern of a text: the older forms are looked for in the whole text, the forms that are
/// also the usual way of writing code in a comment (`` `$_GET` ``) only in `code`, the text
/// without its comments.
fn pattern_in(content: &str, code: &str) -> Option<&'static str> {
    let squeeze = |text: &str| text.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    if let Some(p) = SHELL_PATTERNS.iter().copied().find(|p| squeeze(content).contains(p)) {
        return Some(p);
    }
    let squeezed = squeeze(code);
    // backquotes run their content as a shell command: `` `$_GET[c]` ``
    if VISITOR_INPUT.iter().any(|input| squeezed.contains(&format!("`{input}"))) {
        return Some("`$_GET[…]` (a shell command from the visitor)");
    }
    if PHP_INCLUDES.iter().any(|call| {
        VISITOR_INPUT
            .iter()
            .any(|input| squeezed.contains(&format!("{call}({input}")) || squeezed.contains(&format!("{call}{input}")))
    }) {
        return Some("include($_GET[…]) (a file the visitor names is run)");
    }
    if calls_a_variable_with_input(&squeezed) {
        return Some("$f($_POST[…]) (a function the visitor names is called)");
    }
    None
}

/// PHP code without its comments (`//` and `#` to the end of the line or `?>`, `/* … */`); a
/// comment sign in a string is none, nor is `#[`, an attribute. Line breaks are kept, so the
/// lines of the result stand beside those of the code.
fn without_php_comments(text: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(text.len()), text.chars().peekable());
    // outside `<?php … ?>` is the page itself, where an apostrophe starts no string; a file
    // without `<?` is code throughout
    let mut php = !text.contains("<?");
    while let Some(c) = chars.next() {
        if !php || c == '?' && chars.peek() == Some(&'>') {
            php = c == '<' && chars.peek() == Some(&'?');
            out.push(c);
            continue;
        }
        match c {
            '\'' | '"' => {
                out.push(c);
                while let Some(s) = chars.next() {
                    out.push(s);
                    if s == '\\' {
                        out.extend(chars.next());
                    } else if s == c {
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for s in chars.by_ref() {
                    if s == '\n' {
                        out.push('\n');
                    }
                    if last == '*' && s == '/' {
                        break;
                    }
                    last = s;
                }
                out.push(' ');
            }
            '/' | '#' if c == '#' && chars.peek() != Some(&'[') || c == '/' && chars.peek() == Some(&'/') => {
                while let Some(&s) = chars.peek() {
                    if s == '\n' || s == '?' && chars.clone().nth(1) == Some('>') {
                        break;
                    }
                    chars.next();
                }
                out.push(' ');
            }
            c => out.push(c),
        }
    }
    out
}

/// The line of a text that holds its pattern.
fn pattern_line(text: &str) -> &str {
    let code = without_php_comments(text);
    text.lines().zip(code.lines()).find(|(line, code)| pattern_in(line, code).is_some()).map_or("", |(line, _)| line)
}

/// A function named by a variable called with what a visitor sends: `$f($_POST['x'])`.
fn calls_a_variable_with_input(squeezed: &str) -> bool {
    VISITOR_INPUT.iter().any(|input| {
        let needle = format!("({input}[");
        squeezed.match_indices(&needle).any(|(at, _)| {
            let before = &squeezed[..at];
            let name_len = before.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').count();
            name_len > 0 && before[..before.len() - name_len].ends_with('$')
        })
    })
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    check_web_roots(ctx, col);
    check_docker(ctx, col);
    check_containers(ctx, col);
}

/// The endings of the files in web folders that are read as code.
fn code_ending(ext: &str) -> bool {
    webcode::PHP_ENDINGS.contains(&ext) || ["jsp", "jspx", "cgi", "py"].contains(&ext)
}

/// A file of a web folder: where it is on this computer, and as it is shown.
struct WebFile {
    real: std::path::PathBuf,
    shown: String,
}

/// The first `MAX_BYTES` of a file, if it can be read.
fn read_start(ctx: &ScanCtx, real: &std::path::Path) -> Option<String> {
    let file = ctx.sys.open_real(real).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Whether a text holds PHP code that PHP would run.
fn holds_php(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("<?php") || lower.contains("<?=")
}

/// What `.user.ini` and `.htaccess` files make PHP run besides its own files: (the folder and the
/// endings it hands to PHP, the files added to every page).
#[derive(Default)]
struct MadePhp {
    endings: Vec<(String, Vec<String>)>,
    files: std::collections::BTreeSet<String>,
    /// The files added to every page that are outside the web folders, read as well.
    outside: Vec<WebFile>,
}

impl MadePhp {
    fn covers(&self, shown: &str, ext: &str) -> bool {
        self.files.contains(shown)
            || self.endings.iter().any(|(dir, endings)| {
                shown.starts_with(&format!("{}/", dir.trim_end_matches('/')))
                    && endings.iter().any(|e| e == "*" || e == ext)
            })
    }
}

/// Reads the settings files among `files`, reports the ones that make PHP run files that are not
/// PHP's own, and returns what they make PHP run.
fn php_settings_files(ctx: &ScanCtx, col: &mut Collector, files: &[WebFile]) -> MadePhp {
    let mut made = MadePhp::default();
    for f in files {
        let name = f.shown.rsplit('/').next().unwrap_or("");
        let ini = name.eq_ignore_ascii_case(".user.ini");
        if !ini && !name.eq_ignore_ascii_case(".htaccess") {
            continue;
        }
        let Some(text) = read_start(ctx, &f.real) else { continue };
        let settings = webcode::php_settings(&text, ini);
        let dir = f.shown.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
        let mut lines: Vec<String> = Vec::new();
        let mut runs: Vec<String> = Vec::new();
        for (line, file) in &settings.added_files {
            let path = if file.starts_with('/') { file.clone() } else { format!("{dir}/{file}") };
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if !webcode::PHP_ENDINGS.contains(&ext.as_str()) || path.contains("/.") {
                lines.push(line.clone());
                runs.push(path.clone());
            }
            made.files.insert(path);
        }
        for (line, endings) in webcode::unusual_endings(&settings) {
            lines.push(line);
            made.endings.push((dir.clone(), endings));
        }
        for path in &runs {
            if !files.iter().any(|w| w.shown == *path) && !made.outside.iter().any(|w| w.shown == *path) {
                made.outside.push(WebFile { real: ctx.sys.path(path), shown: path.clone() });
            }
        }
        if lines.is_empty() {
            continue;
        }
        // a file it makes PHP that holds PHP code: an image or text with a program hidden in it
        let hidden: Vec<&WebFile> = files
            .iter()
            .chain(made.outside.iter())
            .filter(|w| {
                let ext = w.shown.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                !webcode::PHP_ENDINGS.contains(&ext.as_str())
                    && (runs.contains(&w.shown)
                        || made.endings.iter().any(|(d, e)| {
                            *d == dir
                                && e.iter().any(|e| *e == "*" || *e == ext)
                                && w.shown.starts_with(&format!("{d}/"))
                        }))
                    && !w.shown.ends_with("/.htaccess")
                    && !w.shown.ends_with("/.user.ini")
            })
            .filter(|w| read_start(ctx, &w.real).is_some_and(|t| holds_php(&t)))
            .take(10)
            .collect();
        let severity = if hidden.is_empty() { Severity::High } else { Severity::Critical };
        let mut evidence =
            format!("{}\n{}", f.shown, lines.iter().map(|l| clip(l, 200)).collect::<Vec<_>>().join("\n"));
        for w in &hidden {
            evidence.push_str(&format!("\nholds PHP code: {}", w.shown));
        }
        col.push(
            Finding::new(severity, MODULE, "SVC-PHP-SETTING", format!("PHP is made to run files that are not PHP: {}", f.shown))
                .path(&f.shown)
                .evidence(evidence)
                .about(lines.iter().map(|l| format!("{}: {}", f.shown, clip_id(l, 200))))
                .description("A .user.ini or .htaccess file makes PHP run a file before every page, or run images or text files as programs. Attackers use it to hide a web shell in a file that does not look like code, such as an uploaded picture.")
                .verify(Verify::cmd("cat").arg(&f.shown)),
        );
    }
    made
}

/// What in a code file runs what a visitor sends: (the level, what, the line).
fn judge_web_code(text: &str, python: bool) -> Option<(Severity, String, String)> {
    if let Some(pattern) = webshell_pattern(text) {
        let direct = pattern.contains("$_") || pattern.contains("request");
        let severity = if direct { Severity::Critical } else { Severity::High };
        return Some((severity, pattern.to_string(), pattern_line(text).to_string()));
    }
    let found = if python { webcode::python_taints(text) } else { webcode::php_taints(&without_php_comments(text)) };
    let first = found.first()?;
    let (severity, how) = match first.reach {
        webcode::Reach::Direct => (Severity::Critical, "what a visitor sends"),
        webcode::Reach::Variable => (Severity::High, "a variable that holds what a visitor sends"),
    };
    let line = text.lines().nth(first.line.saturating_sub(1)).unwrap_or("").to_string();
    Some((severity, format!("{}(…) with {how}", first.sink), line))
}

fn check_web_roots(ctx: &ScanCtx, col: &mut Collector) {
    let mut files: Vec<WebFile> = Vec::new();
    'roots: for root in &ctx.cfg.web_roots {
        let real = ctx.sys.path(root);
        // checked first: it keeps out of file systems that must not be touched
        if !ctx.sys.may_read(root) || !ctx.sys.metadata_real(&real).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        for entry in ctx.sys.walk(&real).max_depth(10).filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            if files.len() >= MAX_FILES {
                col.note(format!("services: stopped after {MAX_FILES} web files"));
                break 'roots;
            }
            files.push(WebFile { real: entry.path().to_path_buf(), shown: ctx.sys.display(entry.path()) });
        }
    }
    let made = php_settings_files(ctx, col, &files);
    let mut found = 0usize;
    for f in files.iter().chain(made.outside.iter()) {
        if crate::deadline::passed() {
            col.gap("Incomplete: the time for this check ran out before all web files were read");
            break;
        }
        let name = f.shown.rsplit('/').next().unwrap_or("").to_lowercase();
        let ext = name.rsplit('.').next().unwrap_or("");
        if !code_ending(ext) && !made.covers(&f.shown, ext) {
            continue;
        }
        let Some(text) = read_start(ctx, &f.real) else { continue };
        let shown = &f.shown;
        let Some((severity, pattern, line)) = judge_web_code(&text, ext == "py" || ext == "cgi" && !holds_php(&text))
        else {
            continue;
        };
        found += 1;
        if found > 50 {
            continue;
        }
        col.push(
            Finding::new(severity, MODULE, "SVC-WEBSHELL", format!("Possible web shell: {shown}"))
                .evidence(format!("{shown}: contains {pattern}\n{}", clip(line.trim(), 240)))
                .about([format!("{shown}: {pattern}: {}", clip_id(line.trim(), 200))])
                .description("The file runs commands or code that a web visitor sends – the way attackers keep control of a web server. Some obfuscated plug-ins look similar; compare with a clean copy of the application.")
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(shown))
                .verify(Verify::cmd("grep -nE 'eval|system|exec|base64_decode'").arg(shown)),
        );
    }
}

fn check_docker(ctx: &ScanCtx, col: &mut Collector) {
    let mut sockets: Vec<String> =
        ["/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock"].map(String::from).to_vec();
    // rootless Podman and Docker have a socket per user
    for user in ctx.sys.dir_names("/run/user") {
        sockets.extend([format!("/run/user/{user}/podman/podman.sock"), format!("/run/user/{user}/docker.sock")]);
    }
    for sock in sockets {
        if let Ok(m) = ctx.sys.symlink_metadata(&sock) {
            if crate::perms::others_write(m.mode()) {
                col.push(
                    Finding::new(
                        Severity::Critical,
                        MODULE,
                        "SVC-CONTAINER-SOCKET",
                        format!("Everyone can control the container engine: {sock}"),
                    )
                    .evidence(format!("{sock} mode {}", mode_string(m.mode())))
                    .description("Access to this socket is the same as root on the whole machine.")
                    .verify(Verify::cmd("stat").arg(&sock)),
                );
            }
        }
    }
    for p in ctx.processes.iter().filter(|p| p.display_name() == "podman") {
        if crate::deadline::passed() {
            break;
        }
        let words = &p.cmdline;
        if words.iter().any(|w| w == "service") && words.iter().any(|w| w.starts_with("tcp:")) {
            col.push(
                Finding::new(Severity::High, MODULE, "SVC-PODMAN-API", "Podman's control service listens on the network")
                    .pid(p.pid)
.evidence(format!("PID {} UID {}\ncmdline=\"{}\"", p.pid, p.uid, clip(&p.cmdline_str(), 300)))
                    .about([format!("{} {}: {}]", p.subject(ctx), crate::procinfo::CLAIM, crate::modules::common::clip_id(&p.cmdline_str(), 200))])
                    .description("Anyone who reaches this port can start containers as this user, and as root when root runs it. It has no password.")
                    .verify(Verify::cmd("ss -tlnp").pipe(Verify::cmd("grep").arg(format!("pid={},", p.pid)))),
            );
        }
    }
    for proto in [Proto::Tcp, Proto::Tcp6] {
        let Ok(text) = ctx.sys.read_string_max(proto.proc_file(), LARGE_READ) else { continue };
        for s in parse_proc_net(&text, proto).0 {
            if s.is_listening() && s.local.port() == 2375 && !s.local.ip().is_loopback() {
                col.push(
                    Finding::new(
                        Severity::High,
                        MODULE,
                        "SVC-DOCKER-API",
                        "Docker API open on the network without encryption (port 2375)",
                    )
                    .evidence(format!("listening on {}", s.local))
                    .about([format!("listening on {}", s.local)])
                    .description("Anyone who reaches this port can start containers as root on this machine.")
                    .verify("ss -tlnp | grep 2375"),
                );
                return;
            }
        }
    }
}

fn check_containers(ctx: &ScanCtx, col: &mut Collector) {
    let mut privileged = Vec::new();
    let mut with_socket = Vec::new();
    for p in ctx.processes {
        if crate::deadline::passed() {
            break;
        }
        if p.is_kernel_thread() {
            continue;
        }
        let Some(cgroup) = p.read_file(ctx.sys, "cgroup") else { continue };
        if !["docker", "libpod", "containerd", "kubepods", "lxc"]
            .iter()
            .any(|m| cgroup.contains(&format!("{m}-")) || cgroup.contains(&format!("/{m}/")))
        {
            continue;
        }
        let status = p.read_file(ctx.sys, "status").unwrap_or_default();
        let caps = status_field(&status, "CapEff").and_then(|c| u64::from_str_radix(c, 16).ok()).unwrap_or(0);
        // CAP_SYS_ADMIN (21) and CAP_SYS_MODULE (16)
        if caps & (1 << 21) != 0 && caps & (1 << 16) != 0 {
            privileged
                .push((format!("PID {} {} (CapEff {caps:x})", p.pid, clip(&p.cmdline_str(), 120)), p.subject(ctx)));
        }
        if let Some(mounts) = p.read_file(ctx.sys, "mountinfo") {
            if mounts.contains("docker.sock") {
                with_socket.push((format!("PID {} {}", p.pid, clip(&p.cmdline_str(), 120)), p.subject(ctx)));
            }
        }
    }
    let mut report = |rule: &str, title: &str, list: Vec<(String, String)>, text: &str| {
        if !list.is_empty() {
            col.findings.push(
                Finding::new(Severity::High, MODULE, rule, title)
                    .about(list.iter().map(|(_, program)| program))
                    .evidence(list.into_iter().take(15).map(|(line, _)| line).collect::<Vec<_>>().join("\n"))
                    .description(text)
                    .verify("docker ps --no-trunc 2>/dev/null; podman ps 2>/dev/null")
                    .verify("docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} {{.HostConfig.Binds}}' $(docker ps -q) 2>/dev/null"),
            );
        }
    };
    report("SVC-CONTAINER-PRIVILEGED", "Privileged container processes", privileged, "A privileged container can load kernel modules and reach the host – a compromised program in it can take over the machine.");
    report(
        "SVC-CONTAINER-SOCKET-MOUNT",
        "Container with access to the container engine",
        with_socket,
        "The engine's socket is mounted into a container, which gives it root on the host.",
    );
}
