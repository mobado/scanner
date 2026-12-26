//! Software sources (apt): sources that skip signature checks, sources outside Debian, and
//! commands that apt runs automatically.

use super::system::{walked, walks_inside};
use super::{record, record_as, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, clip, max_severity, reasons, CmdIssue};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{owned_paths, verify_paths, Verdict};
use crate::verify::Verify;
use std::collections::BTreeMap;
use std::time::SystemTime;

/// One software source from a `.list` or `.sources` file.
#[derive(Debug, Clone, PartialEq)]
pub struct AptSource {
    pub uri: String,
    /// The suites it provides ("trixie", "trixie-security"...).
    pub suites: String,
    /// Signature checks are turned off for this source.
    pub unsigned: bool,
    /// Where it was found: "file:line".
    pub origin: String,
    /// The key or keys that may sign it (`Signed-By`), as written.
    pub signed_by: Option<String>,
    /// It only says what to fetch and which key signs it: no option that changes the checks.
    pub plain: bool,
}

fn yes(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on" | "enable")
}

/// Where the scanner's own package fetches new versions from, and the key it ships for that.
const OWN_URI: &str = "https://mobado.github.io/scanner";
const OWN_KEY: &str = "/usr/share/keyrings/scanner-archive-keyring.gpg";
pub(crate) const OWN_PACKAGE: &str = "scanner";
/// How apt names the lists it fetches from that source in `/var/lib/apt/lists`.
const OWN_LISTS: &str = "mobado.github.io_scanner_dists_";

/// Is the scanner's own source configured while apt has not fetched anything from it yet?
pub(crate) fn own_source_not_fetched(ctx: &ScanCtx) -> bool {
    read_sources(ctx).0.iter().any(|s| is_own_source(ctx, s))
        && !ctx.sys.dir_names("/var/lib/apt/lists").iter().any(|n| n.starts_with(OWN_LISTS))
}

/// Is this the source the scanner's package sets up, trusting exactly the key the installed package
/// ships? Anyone can have a page on github.io, so the host alone is not enough: the signature must
/// be checked against the package's own, unchanged key.
fn is_own_source(ctx: &ScanCtx, source: &AptSource) -> bool {
    source.plain
        && !source.unsigned
        && source.uri.strip_suffix('/').unwrap_or(&source.uri) == OWN_URI
        && source.signed_by.as_deref() == Some(OWN_KEY)
        // a link could lead to any key
        && ctx.sys.symlink_metadata(OWN_KEY).is_ok_and(|m| m.is_file())
        && matches!(
            verify_paths(ctx.sys, &[OWN_KEY.to_string()], SystemTime::UNIX_EPOCH).get(OWN_KEY),
            Some(Verdict::Upgraded { package, .. } | Verdict::MatchesButNoUpgrade { package }) if package.split(':').next() == Some(OWN_PACKAGE)
        )
}

/// The one-line format: `deb [trusted=yes] http://host/debian trixie main`.
pub fn parse_list(path: &str, text: &str) -> Vec<AptSource> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((kind, mut rest)) = line.split_once(char::is_whitespace) else { continue };
        if kind != "deb" && kind != "deb-src" {
            continue;
        }
        rest = rest.trim_start();
        let (mut unsigned, mut signed_by, mut plain) = (false, None, true);
        if let Some(options) = rest.strip_prefix('[') {
            let Some((options, tail)) = options.split_once(']') else { continue };
            unsigned = options.split_whitespace().any(|o| {
                o.split_once('=').map(|(k, v)| (k == "trusted" || k == "allow-insecure") && yes(v)).unwrap_or(false)
            });
            for option in options.split_whitespace() {
                match option.split_once('=') {
                    Some(("signed-by", key)) if signed_by.is_none() => signed_by = Some(key.to_string()),
                    Some(("arch", _)) => {}
                    _ => plain = false,
                }
            }
            rest = tail.trim_start();
        }
        let mut words = rest.split_whitespace();
        let Some(uri) = words.next() else { continue };
        let suites = words.next().unwrap_or("").to_string();
        out.push(AptSource {
            uri: uri.to_string(),
            suites,
            unsigned,
            origin: format!("{path}:{}", i + 1),
            signed_by,
            plain,
        });
    }
    out
}

/// The deb822 format: stanzas of `Key: value`, separated by empty lines.
pub fn parse_deb822(path: &str, text: &str) -> Vec<AptSource> {
    let mut out = Vec::new();
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut key = String::new();
    let mut start = 0;
    for (i, line) in text.lines().chain(std::iter::once("")).enumerate() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            let enabled = fields
                .get("enabled")
                .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "no" | "false" | "0" | "off"))
                .unwrap_or(true);
            if enabled {
                let unsigned =
                    ["trusted", "allow-insecure"].iter().any(|k| fields.get(*k).map(|v| yes(v)).unwrap_or(false));
                const PLAIN: [&str; 7] =
                    ["types", "uris", "suites", "components", "architectures", "signed-by", "enabled"];
                let plain = fields.keys().all(|k| PLAIN.contains(&k.as_str()));
                for uri in fields.get("uris").map(|u| u.as_str()).unwrap_or("").split_whitespace() {
                    let suites = fields.get("suites").cloned().unwrap_or_default();
                    let signed_by = fields.get("signed-by").cloned();
                    out.push(AptSource {
                        uri: uri.to_string(),
                        suites,
                        unsigned,
                        origin: format!("{path}:{}", start + 1),
                        signed_by,
                        plain,
                    });
                }
            }
            fields.clear();
            key.clear();
        } else if line.starts_with(char::is_whitespace) {
            if let Some(v) = fields.get_mut(&key) {
                v.push(' ');
                v.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            if fields.is_empty() {
                start = i;
            }
            key = k.trim().to_ascii_lowercase();
            fields.insert(key.clone(), v.trim().to_string());
        }
    }
    out
}

/// "http://user:pw@host:80/debian" -> "host". The server is named before the first `/`, `?` or
/// `#`: an `@` after it is not the end of credentials.
pub fn host_of(uri: &str) -> Option<String> {
    let (_, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn trusted_host(host: &str, trusted: &[String]) -> bool {
    trusted.iter().any(|t| match t.strip_prefix("*.") {
        Some(domain) => host == domain || host.ends_with(&format!(".{domain}")),
        None => host.eq_ignore_ascii_case(t),
    })
}

/// Every enabled software source, with the files they come from.
pub fn read_sources(ctx: &ScanCtx) -> (Vec<AptSource>, Vec<String>) {
    let mut sources = Vec::new();
    let mut files = Vec::new();
    if let Ok(text) = ctx.sys.read_string("/etc/apt/sources.list") {
        files.push("/etc/apt/sources.list".to_string());
        sources.extend(parse_list("/etc/apt/sources.list", &text));
    }
    for name in ctx.sys.dir_names("/etc/apt/sources.list.d") {
        let path = format!("/etc/apt/sources.list.d/{name}");
        // apt ignores other files (.bak, .save, .distUpgrade)
        let list = name.ends_with(".list");
        if !list && !name.ends_with(".sources") {
            continue;
        }
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        sources.extend(if list { parse_list(&path, &text) } else { parse_deb822(&path, &text) });
        files.push(path);
    }
    (sources, files)
}

pub fn check_apt(ctx: &ScanCtx, col: &mut Collector) {
    let (sources, files) = read_sources(ctx);
    for path in files {
        record(ctx, col, &path);
    }
    // the keys apt trusts
    for dir in ["/etc/apt/trusted.gpg.d", "/etc/apt/keyrings", "/etc/apt/preferences.d"] {
        for name in ctx.sys.dir_names(dir) {
            record(ctx, col, &format!("{dir}/{name}"));
        }
    }
    record(ctx, col, "/etc/apt/trusted.gpg");

    let mut third_party: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &sources {
        let line = format!("{} {}", s.origin, s.uri);
        if s.unsigned {
            col.push(
                Finding::new(Severity::Medium, MODULE, "PERS-APT-UNSIGNED", format!("Software source without signature check: {}", s.uri))
                    .evidence(line.clone())
                    .about([without_line_number(&line)])
                    .description("trusted=yes or allow-insecure=yes makes apt install packages from here without checking who made them. Whoever controls the server or the network can install anything as root.")
                    .verify(Verify::cmd("cat").arg(s.origin.rsplit_once(':').map(|(p, _)| p).unwrap_or(&s.origin)))
                    .verify("apt-cache policy"),
            );
        }
        if let Some(path) = s.uri.strip_prefix("file:") {
            let path = path.trim_start_matches('/');
            let path = format!("/{path}");
            if ctx.cfg.is_temp_path(&path) || path.starts_with("/home/") {
                third_party.entry(path).or_default().push(line);
            }
        } else if let Some(host) = host_of(&s.uri) {
            if !trusted_host(&host, &ctx.cfg.trusted_apt_hosts) && !is_own_source(ctx, s) {
                third_party.entry(host).or_default().push(line);
            }
        }
    }
    for (host, mut lines) in third_party {
        lines.sort();
        lines.dedup();
        col.push(
            Finding::new(Severity::Low, MODULE, "PERS-APT-THIRDPARTY", format!("Software source outside Debian: {host}"))
                .evidence(clip(&lines.join("\n"), 600))
                // without the line numbers, which change when the file is edited
                .about(lines.iter().map(|l| without_line_number(l)))
                .description("Packages from this source can run anything as root when they are installed or upgraded. Check that you added it yourself; then add the host to trusted_apt_hosts.")
                .verify("grep -rn . /etc/apt/sources.list /etc/apt/sources.list.d/")
                .verify("apt-cache policy"),
        );
    }

    let files = apt_conf_files(ctx, col);
    check_hooks(ctx, col, &files);
    check_settings(col, &files);
    check_keyrings(ctx, col, &trusted_elsewhere(ctx, &files));
}

/// apt.conf settings as ("Acquire::http::Proxy", value), from both the flat syntax and blocks.
pub fn apt_settings(text: &str) -> Vec<(String, String)> {
    parse_apt_conf(text).0
}

/// The blanks C's `isspace` knows.
fn c_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// apt's `ParseQuoteWord`: a word up to a blank, where a quoted part (or one in brackets) may hold
/// blanks; the quotes are taken away and `%xx` is decoded. `None` when nothing is left or a quote
/// or bracket is not closed. `pos` moves past the word and the blanks after it.
fn apt_quote_word(pos: &mut &str) -> Option<String> {
    let s = pos.trim_start_matches(c_blank);
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut end = 0;
    while end < bytes.len() && !c_blank(bytes[end] as char) {
        match bytes[end] {
            b'"' => end += 1 + s[end + 1..].find('"')?,
            b'[' => end += 1 + s[end + 1..].find(']')?,
            _ => {}
        }
        end += 1;
    }
    let word = &s.as_bytes()[..end];
    let mut out = Vec::with_capacity(word.len());
    let mut i = 0;
    while i < word.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if word[i] == b'%' && i + 2 < word.len() {
            if let (Some(a), Some(b)) = (hex(word[i + 1]), hex(word[i + 2])) {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        if word[i] != b'"' {
            out.push(word[i]);
        }
        i += 1;
    }
    *pos = s[end..].trim_start_matches(c_blank);
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// apt's `ParseCWord`: a value made only of quoted strings, joined with one blank where blanks
/// stand between them, with no decoding. `None` (and `pos` as it was) when anything stands outside
/// the quotes.
fn apt_c_word(pos: &mut &str) -> Option<String> {
    let s = pos.trim_start_matches(c_blank);
    if s.is_empty() {
        return None;
    }
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    let mut last_blank = false;
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '"' {
                    closed = true;
                    break;
                }
                out.push(c);
            }
            if !closed {
                return None;
            }
            last_blank = false;
            continue;
        }
        if !c_blank(c) {
            return None;
        }
        if !last_blank {
            out.push(' ');
        }
        last_blank = true;
    }
    *pos = "";
    Some(out)
}

/// An apt configuration file read as apt reads it (`ReadConfigFile` in apt-pkg): the settings (a
/// value in a list, such as a hook in `DPkg::Post-Invoke { "..."; };`, has the name of its list)
/// and the files its `#include` lines name. `//` and `#` comment to the end of the line outside
/// quotes (`#include` and `#clear` are no comments), `/* ... */` anywhere. A statement ends at `;`,
/// `{` or `}` outside quotes, across lines; its name may be quoted whole or in parts and hold
/// `%xx`, and its value may stand without quotes. A statement apt calls a syntax error (junk after
/// the value) sets nothing (apt stops reading its settings then).
pub fn parse_apt_conf(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut out = Vec::new();
    let mut includes = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut parent = String::new();
    let mut buffer = String::new();
    let mut in_comment = false;
    for raw in text.split('\n') {
        // comments to the end of the line, outside quotes
        let mut line = raw;
        let mut in_quote = false;
        for (i, c) in raw.char_indices() {
            if c == '"' {
                in_quote = !in_quote;
            }
            if in_quote {
                continue;
            }
            let rest = &raw[i..];
            if rest.starts_with("//")
                || (c == '#'
                    && !rest.starts_with("#clear")
                    && !rest.starts_with("#include")
                    && !rest.starts_with("#x-apt-configure-index"))
            {
                line = &raw[..i];
                break;
            }
        }
        // comments over lines; a quote inside such a comment opens nothing,
        // as apt-config shows
        let mut fragment = String::new();
        let mut chars = line.chars().peekable();
        let mut in_quote = false;
        while let Some(c) = chars.next() {
            if in_comment {
                if c == '*' && chars.peek() == Some(&'/') {
                    in_comment = false;
                    chars.next();
                }
                continue;
            }
            if c == '"' {
                in_quote = !in_quote;
            }
            if !in_quote && c == '/' && chars.peek() == Some(&'*') {
                in_comment = true;
                chars.next();
                continue;
            }
            fragment.push(c);
        }
        if fragment.is_empty() {
            continue;
        }
        let mut in_quote = false;
        let mut start = 0;
        for (i, c) in fragment.char_indices() {
            if c == '"' {
                in_quote = !in_quote;
            }
            if in_quote || !matches!(c, '{' | ';' | '}') {
                continue;
            }
            let piece = fragment[start..i].trim_matches(c_blank);
            if !buffer.is_empty() && !piece.is_empty() {
                buffer.push(' ');
            }
            buffer.push_str(piece);
            start = i + 1;
            if buffer.is_empty() {
                if c == '}' {
                    parent = stack.pop().unwrap_or_default();
                }
                continue;
            }
            let mut pos: &str = &buffer;
            let Some(mut tag) = apt_quote_word(&mut pos) else {
                buffer.clear();
                continue;
            };
            let (word, no_word) = match apt_c_word(&mut pos).or_else(|| apt_quote_word(&mut pos)) {
                Some(word) => (word, false),
                None if c != '{' => (std::mem::take(&mut tag), false),
                None => (String::new(), true),
            };
            let junk = !pos.is_empty();
            if c == '{' {
                stack.push(parent.clone());
                parent = if parent.is_empty() { tag.clone() } else { format!("{parent}::{tag}") };
                tag.clear();
            }
            let item = if parent.is_empty() {
                tag.clone()
            } else if c != '{' || !tag.is_empty() {
                format!("{parent}::{tag}")
            } else {
                parent.clone()
            };
            if let Some(directive) = tag.strip_prefix('#') {
                if directive == "include" && !junk {
                    includes.push(word);
                }
            } else if !no_word && !junk && !item.is_empty() {
                // a name ending in `::` adds to the list of that name
                out.push((item.trim_end_matches("::").to_string(), word));
            }
            buffer.clear();
            if c == '}' {
                parent = stack.pop().unwrap_or_default();
            }
        }
        let rest = fragment[start..].trim_matches(c_blank);
        if !rest.is_empty() {
            if !buffer.is_empty() {
                buffer.push(' ');
            }
            buffer.push_str(rest);
        }
    }
    (out, includes)
}

/// apt's configuration files and every file their `#include` lines lead to (a folder: its files),
/// each with its text. An include that leads out of /etc/apt is reported.
fn apt_conf_files(ctx: &ScanCtx, col: &mut Collector) -> Vec<(String, String)> {
    let mut files = vec!["/etc/apt/apt.conf".to_string()];
    files.extend(ctx.sys.dir_names("/etc/apt/apt.conf.d").into_iter().map(|n| format!("/etc/apt/apt.conf.d/{n}")));
    let listed = files.len();
    let mut seen: std::collections::HashSet<String> = files.iter().cloned().collect();
    let mut out = Vec::new();
    let mut at = 0;
    let mut cut = false;
    while at < files.len() {
        let path = files[at].clone();
        at += 1;
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if at > listed {
            record_as(ctx, col, &path, "apt-include");
        } else {
            record(ctx, col, &path);
        }
        for named in parse_apt_conf(&text).1 {
            let target = if named.starts_with('/') { named.clone() } else { format!("/{named}") };
            if !walks_inside(ctx, "/etc/apt", &target) {
                col.push(
                    Finding::new(Severity::High, MODULE, "PERS-APT-INCLUDE", format!("apt includes {target}, outside /etc/apt"))
                        .path(&path)
.evidence(format!("{path}: #include \"{named}\""))
                        .about([format!("{path}: #include \"{named}\"")])
                        .description("apt reads the file as part of its settings, as root, hooks included. Debian's files include nothing. The included file is read like any apt configuration file.")
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("ls -l").arg(&target)),
                );
            }
            let real = walked(ctx, &target);
            let inside = ctx.sys.dir_names(&real);
            let found = if inside.is_empty() {
                vec![real]
            } else {
                inside.into_iter().map(|n| format!("{real}/{n}")).collect()
            };
            for file in found {
                if seen.insert(file.clone()) {
                    super::add_included(col, &mut files, listed, "apt", &mut cut, file);
                }
            }
        }
        out.push((path, text));
    }
    out
}

/// A setting that weakens or redirects downloads: (severity, reason).
pub fn judge_apt_setting(key: &str, value: &str) -> Option<(Severity, &'static str)> {
    let key = key.to_ascii_lowercase();
    let on = yes(value);
    let off = matches!(value.trim().to_ascii_lowercase().as_str(), "false" | "no" | "0" | "off");
    if ["allowinsecurerepositories", "allowdowngradetoinsecurerepositories", "allowunauthenticated"]
        .iter()
        .any(|k| key.ends_with(k))
        && on
    {
        Some((Severity::Medium, "installs without checking signatures"))
    } else if (key.ends_with("verify-peer") || key.ends_with("verify-host")) && off {
        Some((Severity::Medium, "does not check the server's certificate"))
    } else if key.ends_with("check-valid-until") && off {
        Some((Severity::Low, "accepts old, outdated package lists"))
    } else if key.starts_with("acquire::")
        && (key.ends_with("::proxy") || key.ends_with("proxy-auto-detect"))
        && !value.is_empty()
        && value != "DIRECT"
    {
        Some((Severity::Low, "downloads go through another server"))
    } else {
        None
    }
}

/// "/etc/apt/sources.list:3 http://host" without the ":3".
fn without_line_number(line: &str) -> String {
    let (origin, rest) = line.split_once(' ').unwrap_or((line, ""));
    let origin = origin
        .rsplit_once(':')
        .filter(|(_, n)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .map_or(origin, |(path, _)| path);
    format!("{origin} {rest}")
}

fn check_settings(col: &mut Collector, files: &[(String, String)]) {
    for (path, text) in files {
        let found: Vec<(Severity, String)> = apt_settings(text)
            .into_iter()
            .filter_map(|(key, value)| {
                judge_apt_setting(&key, &value).map(|(s, why)| {
                    (s, format!("{key} \"{}\"  ← {why}", crate::modules::common::without_credentials(&value)))
                })
            })
            .collect();
        let Some(severity) = found.iter().map(|f| f.0).max() else { continue };
        let lines: Vec<String> = found.into_iter().map(|f| f.1).collect();
        col.push(
            Finding::new(severity, MODULE, "PERS-APT-CONFIG", format!("apt's download settings are changed: {path}"))
                .path(path)
.evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description("These settings weaken the checks on what apt installs as root, or send the downloads through another server. Company mirrors and caches use some of them; check that you set it.")
                .verify(Verify::cmd("grep -vi -E 'password|auth'").arg(path)),
        );
    }
}

/// The `Dir::Etc::*` settings apt itself reads. Other programs keep settings of their own under the
/// same name (apt-listchanges: `Dir::Etc::apt-listchanges-main`), which move nothing of apt's.
const APT_ETC_NAMES: [&str; 12] = [
    "main",
    "parts",
    "sourcelist",
    "sourceparts",
    "trusted",
    "trustedparts",
    "preferences",
    "preferencesparts",
    "netrc",
    "netrcparts",
    "vendorlist",
    "vendorparts",
];

/// A path of a `Dir::Etc::*` setting as apt resolves it: as written when absolute, otherwise inside
/// `etc` (which is `Dir` and `Dir::Etc`).
fn apt_path(etc: &str, value: &str) -> String {
    if value.starts_with('/') {
        value.to_string()
    } else {
        format!("{}/{value}", etc.trim_end_matches('/'))
    }
}

/// Where apt's own settings folder is: `Dir` (default `/`) and `Dir::Etc` (default `etc/apt`).
fn apt_etc(files: &[(String, String)]) -> String {
    let (mut root, mut etc) = ("/".to_string(), "etc/apt".to_string());
    // apt reads apt.conf.d first and apt.conf last, so what apt.conf says wins
    let main = |file: &&(String, String)| file.0 == "/etc/apt/apt.conf";
    let in_order = files.iter().filter(|f| !main(f)).chain(files.iter().filter(main));
    for (key, value) in in_order.flat_map(|(_, text)| apt_settings(text)) {
        match key.to_ascii_lowercase().as_str() {
            "dir" => root = value,
            "dir::etc" => etc = value,
            _ => {}
        }
    }
    apt_path(&format!("/{}", root.trim_matches('/')), &etc)
}

/// The key files that `Dir::Etc::Trusted` and `Dir::Etc::TrustedParts` make apt trust.
fn trusted_elsewhere(ctx: &ScanCtx, files: &[(String, String)]) -> Vec<String> {
    let etc = apt_etc(files);
    let mut keys = Vec::new();
    for (key, value) in files.iter().flat_map(|(_, text)| apt_settings(text)) {
        let target = apt_path(&etc, &value);
        match key.to_ascii_lowercase().as_str() {
            "dir::etc::trusted" => keys.push(walked(ctx, &target)),
            "dir::etc::trustedparts" => {
                let folder = walked(ctx, &target);
                keys.extend(ctx.sys.dir_names(&folder).into_iter().map(|n| format!("{folder}/{n}")));
            }
            _ => {}
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Signing keys that no package installed. Keys in `trusted.gpg.d` vouch for every source, and so
/// do those in the places apt is told to trust instead (`elsewhere`).
fn check_keyrings(ctx: &ScanCtx, col: &mut Collector, elsewhere: &[String]) {
    let list =
        |dir: &str| -> Vec<String> { ctx.sys.dir_names(dir).into_iter().map(|n| format!("{dir}/{n}")).collect() };
    let mut everywhere = list("/etc/apt/trusted.gpg.d");
    everywhere.push("/etc/apt/trusted.gpg".to_string());
    for path in elsewhere {
        if !everywhere.contains(path) {
            record_as(ctx, col, path, "apt-trust");
            everywhere.push(path.clone());
        }
    }
    let mut scoped = list("/usr/share/keyrings");
    for path in &scoped {
        record(ctx, col, path);
    }
    scoped.extend(list("/etc/apt/keyrings"));
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return;
    }
    let all: Vec<String> = everywhere.iter().chain(scoped.iter()).cloned().collect();
    let owned = owned_paths(ctx.sys, &all);
    let unknown = |paths: Vec<String>| -> Vec<String> {
        paths
            .into_iter()
            .filter(|p| !owned.contains(p) && ctx.sys.metadata(p).map(|m| m.is_file() && m.len() > 0).unwrap_or(false))
            .collect()
    };
    for (severity, files, title, text) in [
        (Severity::Medium, unknown(everywhere), "Keys that apt trusts for every source, from no package", "A key here can sign packages that replace any program, whichever source they come from. Move third-party keys to /etc/apt/keyrings and name them with Signed-By in their source."),
        (Severity::Info, unknown(scoped), "Signing keys added outside the packages", "Third-party software sources bring such keys. Each one vouches for packages from the sources that name it."),
    ] {
        if files.is_empty() {
            continue;
        }
        let first = files[0].clone();
        col.push(
            Finding::new(severity, MODULE, "PERS-APT-KEY", title)
                .evidence(clip(&files.join("\n"), 900))
                .about(&files)
                .description(text)
                .verify(Verify::cmd("gpg --show-keys").arg(&first)),
        );
    }
}

/// A program setting of apt (`Dir::Bin::dpkg`, `Dir::Bin::Methods`...) that points outside the
/// system's own folders: apt runs it as root in place of its own. A bare name is looked for in the
/// system folders.
fn outside_system_folders(ctx: &ScanCtx, value: &str) -> bool {
    if !value.contains('/') {
        return false;
    }
    let target = if value.starts_with('/') { value.to_string() } else { format!("/{value}") };
    let real = walked(ctx, &target);
    !["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| real.starts_with(d))
}

/// The command an apt setting (its name in small letters) runs as root, if it is a hook: the
/// `…Invoke` lists and `Pre-Install-Pkgs`, the program of `Acquire::<method>::Proxy-Auto-Detect`
/// (run before each download), and dpkg's `--pre-invoke=` and `--post-invoke=` given in
/// `DPkg::Options`.
fn hook_command<'a>(lower: &str, value: &'a str) -> Option<&'a str> {
    if lower.contains("invoke") || lower.contains("pre-install-pkgs") && !lower.contains("tools::options") {
        return Some(value);
    }
    if lower.contains("acquire::") && (lower.ends_with("::proxy-auto-detect") || lower.ends_with("::proxyautodetect")) {
        return (!value.is_empty()).then_some(value);
    }
    if lower.ends_with("dpkg::options") {
        return ["--pre-invoke=", "--post-invoke="].iter().find_map(|option| value.strip_prefix(option));
    }
    None
}

/// apt runs no empty hook and takes its own program for an empty program name.
fn runs_nothing(key: &str, value: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    value.is_empty() && ["invoke", "pre-install-pkgs"].iter().any(|w| lower.contains(w))
        || value.is_empty() && ["dir::bin", "apt::compressor::"].iter().any(|w| lower.starts_with(w))
}

/// apt.conf can run commands before and after every update (`DPkg::Post-Invoke { "..."; };`) and say
/// which programs apt runs (`Dir::Bin::dpkg`). apt's names are not case sensitive.
fn check_hooks(ctx: &ScanCtx, col: &mut Collector, files: &[(String, String)]) {
    let has_dpkg = ctx.sys.exists("/var/lib/dpkg/status");
    let paths: Vec<String> = files.iter().map(|f| f.0.clone()).collect();
    let owned = owned_paths(ctx.sys, &paths);
    let etc = apt_etc(files);
    for (path, text) in files {
        let from_package = owned.contains(path);
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut hooks = Vec::new();
        let mut suspicious = Vec::new();
        for (key, value) in apt_settings(text).into_iter().filter(|(k, v)| !runs_nothing(k, v)) {
            let lower = key.to_ascii_lowercase();
            if let Some(command) = hook_command(&lower, &value) {
                let line = format!("{key} \"{value}\"");
                let found: Vec<CmdIssue> =
                    analyze_command(command, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
                if !found.is_empty() {
                    suspicious.push(line.clone());
                }
                for i in found {
                    if !issues.contains(&i) {
                        issues.push(i);
                    }
                }
                hooks.push(line);
            } else if lower == "dir"
                || lower == "dir::etc"
                || lower.strip_prefix("dir::etc::").is_some_and(|name| APT_ETC_NAMES.contains(&name))
            {
                // `Dir` moves every relative path at once; `/dev/null` and `-` only turn a list off
                let outside = match lower.as_str() {
                    "dir" => !value.trim_matches('/').is_empty(),
                    _ if value == "/dev/null" || value == "-" => false,
                    _ => {
                        let base = if lower == "dir::etc" { "/" } else { etc.as_str() };
                        let target = apt_path(base, &value);
                        walked(ctx, &target) != walked(ctx, "/etc/apt") && !walks_inside(ctx, "/etc/apt", &target)
                    }
                };
                col.push(
                    Finding::new(if outside { Severity::High } else { Severity::Medium }, MODULE, "PERS-APT-DIR", format!("apt is told where to find its settings and keys: {key}"))
                        .path(path)
.evidence(format!("{path}: {key} \"{value}\""))
                        .about([format!("{path}: {key} \"{value}\"")])
                        .description("These settings move where apt reads its settings, its software sources and the keys it trusts. Packages signed with a key in such a place are installed as root. Debian sets none of them.")
                        .verify(Verify::cmd("cat").arg(path))
                        .verify("apt-config dump Dir"),
                );
            } else if lower == "dpkg::path" {
                let bad: Vec<String> = value
                    .split(':')
                    .filter(|dir| !dir.starts_with('/') || super::unsafe_library_folder(ctx, dir).is_some())
                    .map(|dir| if dir.is_empty() { "(an empty entry)".to_string() } else { dir.to_string() })
                    .collect();
                if !bad.is_empty() {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-APT-DIR", format!("dpkg looks for programs where others can put them: {}", bad.join(", ")))
                            .path(path)
.evidence(format!("{path}: {key} \"{value}\""))
                            .about([format!("{path}: {key} \"{value}\"")])
                            .description("DPkg::Path is the PATH of dpkg and of every package script, which run as root: a program of an intruder's there runs in place of ldconfig, update-alternatives and the like.")
                            .verify(Verify::cmd("cat").arg(path)),
                    );
                }
            } else if lower.starts_with("apt::compressor::") && lower.ends_with("::binary") {
                // the program apt unpacks its lists with, as root at every update
                let program = (value.contains('/'))
                    .then(|| walked(ctx, &if value.starts_with('/') { value.clone() } else { format!("/{value}") }));
                let why = program.as_ref().and_then(|program| {
                    let folder = program.rsplit_once('/').map_or("/", |(f, _)| if f.is_empty() { "/" } else { f });
                    if outside_system_folders(ctx, program) {
                        Some("outside the system's own folders".to_string())
                    } else if let Some(why) = super::unsafe_library_folder(ctx, folder) {
                        Some(format!("in {why}"))
                    } else if has_dpkg && !owned_paths(ctx.sys, std::slice::from_ref(program)).contains(program) {
                        Some("a file no installed package ships".to_string())
                    } else {
                        None
                    }
                });
                if why.is_some() || has_dpkg && !from_package {
                    col.push(
                        Finding::new(if why.is_some() { Severity::High } else { Severity::Medium }, MODULE, "PERS-APT-BIN", format!("apt is told which program unpacks its lists: {key}"))
                            .path(path)
.evidence(format!("{path}: {key} \"{value}\"{}", why.map(|w| format!("\n{w}")).unwrap_or_default()))
                            .about([format!("{path}: {key} \"{value}\"")])
                            .description("apt runs this program as root at every update to unpack the package lists. Debian sets none of these.")
                            .verify(Verify::cmd("cat").arg(path))
                            .verify(Verify::cmd("dpkg -S").arg(&value)),
                    );
                }
            } else if lower.starts_with("dir::bin") {
                let outside = outside_system_folders(ctx, &value);
                if outside || has_dpkg && !from_package {
                    col.push(
                        Finding::new(if outside { Severity::High } else { Severity::Medium }, MODULE, "PERS-APT-BIN", format!("apt is told which program to run: {key}"))
                            .path(path)
.evidence(format!("{path}: {key} \"{value}\""))
                            .about([format!("{path}: {key} \"{value}\"")])
                            .description("apt runs the programs these settings name as root (dpkg, the download methods ...). Debian sets none of them.")
                            .verify(Verify::cmd("cat").arg(path))
                            .verify(Verify::cmd("dpkg -S").arg(path)),
                    );
                }
            }
        }
        let (severity, lines, why) = if let Some(severity) = max_severity(&issues) {
            (severity, &suspicious, format!(" Suspicious: {}.", reasons(&issues)))
        } else if has_dpkg && !from_package && !hooks.is_empty() {
            (
                Severity::Medium,
                &hooks,
                " No installed package ships this file as it is; check that you wrote it.".to_string(),
            )
        } else {
            continue;
        };
        let title = if issues.is_empty() {
            format!("apt runs a command from a file of no package: {path}")
        } else {
            format!("apt runs a suspicious command: {path}")
        };
        col.push(
            Finding::new(severity, MODULE, "PERS-APT-HOOK", title)
                .path(path)
                .evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description(format!("apt runs this as root on every update or install.{why}"))
                .verify(Verify::cmd("cat").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path)),
        );
    }
}
