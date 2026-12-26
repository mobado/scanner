//! services: web shells in web folders, and risky container setups.

use super::{Collector, ScanCtx};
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

fn check_web_roots(ctx: &ScanCtx, col: &mut Collector) {
    let mut seen = 0usize;
    let mut found = 0usize;
    for root in &ctx.cfg.web_roots {
        let real = ctx.sys.path(root);
        // checked first: it keeps out of file systems that must not be touched
        if !ctx.sys.may_read(root) || !ctx.sys.metadata_real(&real).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        for entry in ctx.sys.walk(&real).max_depth(10).filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            seen += 1;
            if seen > MAX_FILES {
                col.note(format!("services: stopped after {MAX_FILES} web files"));
                return;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let ext = name.rsplit('.').next().unwrap_or("");
            if !["php", "phtml", "php3", "php4", "php5", "php7", "phar", "jsp", "jspx", "cgi", "inc"].contains(&ext) {
                continue;
            }
            let mut buf = Vec::new();
            let Ok(file) = ctx.sys.open_entry(&entry) else { continue };
            if file.take(MAX_BYTES).read_to_end(&mut buf).is_err() {
                continue;
            }
            let text = String::from_utf8_lossy(&buf);
            let shown = ctx.sys.display(entry.path());
            if let Some(pattern) = webshell_pattern(&text) {
                found += 1;
                if found > 50 {
                    continue;
                }
                let direct = pattern.contains("$_") || pattern.contains("request");
                let line = pattern_line(&text);
                col.push(
                    Finding::new(if direct { Severity::Critical } else { Severity::High }, MODULE, "SVC-WEBSHELL", format!("Possible web shell: {shown}"))
                        .evidence(format!("{shown}: contains {pattern}\n{}", clip(line.trim(), 240)))
                        .about([format!("{shown}: {pattern}: {}", clip_id(line.trim(), 200))])
                        .description("The file runs commands or code that a web visitor sends – the way attackers keep control of a web server. Some obfuscated plug-ins look similar; compare with a clean copy of the application.")
                        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&shown))
                        .verify(Verify::cmd("grep -nE 'eval|system|exec|base64_decode'").arg(&shown)),
                );
            }
        }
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
