//! Web browsers (part of `fs_perms`): add-ons that did not come from the official stores, settings
//! that redirect or remote-control the browser, enforced policies, and modified launchers. Only
//! add-on lists and a few settings are read, never history, cookies or passwords.

use super::common::{clip, risky_home_place};
use super::fs_perms::MODULE;
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::modules::persistence::history::judge_command;
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use serde_json::Value;

/// The kind of a browser's profile folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    Firefox,
    /// Only its saved passwords and cookies are looked after (Thunderbird; Chrome's unstable
    /// channel, whose add-ons were never recorded in a baseline).
    PasswordsOnly,
}

/// One browser's folder in a home: what holds its profiles, and where its native messaging hosts are
/// (only those already recorded in the baseline: a new folder there would be called new).
pub struct BrowserHome {
    pub engine: Engine,
    /// Below the home folder.
    pub profiles: &'static str,
    pub native: Option<&'static str>,
}

const fn home(engine: Engine, profiles: &'static str, native: Option<&'static str>) -> BrowserHome {
    BrowserHome { engine, profiles, native }
}

/// The browsers' folders in a home: the one list that the add-on, setting, password-store and
/// native-messaging checks all read.
pub const BROWSER_HOMES: [BrowserHome; 16] = [
    home(Engine::Chromium, ".config/google-chrome", Some(".config/google-chrome/NativeMessagingHosts")),
    home(Engine::Chromium, ".config/google-chrome-beta", None),
    home(Engine::Chromium, ".config/chromium", Some(".config/chromium/NativeMessagingHosts")),
    home(
        Engine::Chromium,
        ".config/BraveSoftware/Brave-Browser",
        Some(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
    ),
    home(Engine::Chromium, ".config/microsoft-edge", Some(".config/microsoft-edge/NativeMessagingHosts")),
    home(Engine::Chromium, ".config/vivaldi", Some(".config/vivaldi/NativeMessagingHosts")),
    home(Engine::Chromium, ".config/opera", None),
    home(Engine::Chromium, ".var/app/org.chromium.Chromium/config/chromium", None),
    home(Engine::Chromium, ".var/app/com.google.Chrome/config/google-chrome", None),
    home(Engine::Chromium, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser", None),
    home(Engine::Chromium, ".var/app/com.microsoft.Edge/config/microsoft-edge", None),
    home(Engine::Firefox, ".mozilla/firefox", Some(".mozilla/native-messaging-hosts")),
    home(Engine::Firefox, ".config/mozilla/firefox", None),
    home(Engine::Firefox, ".var/app/org.mozilla.firefox/.mozilla/firefox", None),
    home(Engine::PasswordsOnly, ".thunderbird", None),
    home(Engine::PasswordsOnly, ".config/google-chrome-unstable", None),
];

/// The profile folders of one kind of browser.
fn roots(engine: Engine) -> impl Iterator<Item = &'static str> {
    BROWSER_HOMES.iter().filter(move |b| b.engine == engine).map(|b| b.profiles)
}

/// Is `path` inside a browser's profile folder (of any of `BROWSER_HOMES`)?
pub fn in_browser_profile(path: &str) -> bool {
    BROWSER_HOMES.iter().any(|b| {
        path.match_indices(b.profiles)
            .any(|(at, _)| path[..at].ends_with('/') && path[at + b.profiles.len()..].starts_with('/'))
    })
}

/// Permissions that let an add-on read or change everything.
const BROAD: [&str; 7] = ["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "nativeMessaging", "debugger", "proxy"];

/// An add-on that deserves a look.
#[derive(Debug, Clone, PartialEq)]
pub struct AddOn {
    pub name: String,
    pub id: String,
    pub why: String,
    pub severity: Severity,
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Evaluate `extensions.settings` of a Chromium-family `Preferences` file.
pub fn chromium_addons(ctx: &ScanCtx, preferences: &Value) -> Vec<AddOn> {
    let Some(list) = preferences.pointer("/extensions/settings").and_then(Value::as_object) else { return Vec::new() };
    let mut out = Vec::new();
    for (id, entry) in list {
        let disabled = entry.get("state").and_then(Value::as_i64) == Some(0)
            || entry
                .get("disable_reasons")
                .map(|r| r.as_array().map(|a| !a.is_empty()).unwrap_or_else(|| r.as_i64().unwrap_or(0) != 0))
                .unwrap_or(false);
        let path = text(entry, "path");
        // add-ons that Debian packages install are under /usr
        if disabled || crate::exceptions::is_under_usr(path) {
            continue;
        }
        let store = entry.get("from_webstore").and_then(Value::as_bool);
        // Chromium's "ManifestLocation": 4 and 8 are loaded from a folder, 7 and 9 forced by policy
        let (mut severity, why) = match entry.get("location").and_then(Value::as_i64) {
            Some(4) => (Severity::Medium, "loaded from a folder (developer mode)"),
            Some(8) => (Severity::Medium, "loaded by a command line option"),
            Some(7 | 9) => (Severity::Medium, "forced on the browser by a policy"),
            Some(1) if store == Some(false) => (Severity::Medium, "installed from a file, not from the web store"),
            Some(2 | 3 | 6) if store != Some(true) => {
                (Severity::Medium, "added by another program, not from the web store")
            }
            _ => continue,
        };
        let manifest = entry.get("manifest");
        let broad: Vec<&str> = ["permissions", "host_permissions"]
            .iter()
            .filter_map(|k| manifest.and_then(|m| m.get(*k)).and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .filter(|p| BROAD.contains(p))
            .collect();
        let odd_place = ctx.cfg.is_temp_path(path) || risky_home_place(path, ctx.cfg).is_some();
        if odd_place {
            severity = Severity::High;
        }
        let mut why = why.to_string();
        if !path.is_empty() && path.starts_with('/') {
            why.push_str(&format!(" ({path})"));
        }
        if !broad.is_empty() {
            why.push_str(&format!("; may use {}", broad.join(", ")));
        }
        let name = manifest.map(|m| text(m, "name")).filter(|n| !n.is_empty()).unwrap_or("(name unknown)");
        out.push(AddOn { name: name.to_string(), id: id.clone(), why, severity });
    }
    out
}

/// Every enabled add-on, as "id name", for the baseline.
pub fn enabled_addons(data: &Value) -> Vec<String> {
    let mut out = Vec::new();
    // Chromium's Preferences
    for (id, entry) in data.pointer("/extensions/settings").and_then(Value::as_object).into_iter().flatten() {
        let off = entry.get("state").and_then(Value::as_i64) == Some(0)
            || entry
                .get("disable_reasons")
                .map(|r| r.as_array().map(|a| !a.is_empty()).unwrap_or_else(|| r.as_i64().unwrap_or(0) != 0))
                .unwrap_or(false);
        // 5 and 10 are parts of the browser itself
        let built_in = matches!(entry.get("location").and_then(Value::as_i64), Some(5 | 10));
        let Some(name) = entry.pointer("/manifest/name").and_then(Value::as_str) else { continue };
        if !off && !built_in && !crate::exceptions::is_under_usr(text(entry, "path")) {
            out.push(format!("{id} {name}"));
        }
    }
    // Firefox's extensions.json
    for a in data.get("addons").and_then(Value::as_array).into_iter().flatten() {
        let built_in = ["app-builtin", "app-builtin-addons", "app-system-defaults", "app-system-addons"]
            .contains(&text(a, "location"));
        if a.get("active").and_then(Value::as_bool) == Some(true)
            && !built_in
            && text(a, "type") == "extension"
            && !crate::exceptions::is_under_usr(text(a, "path"))
        {
            out.push(format!(
                "{} {}",
                text(a, "id"),
                a.pointer("/defaultLocale/name").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    out
}

fn record_addons(col: &mut Collector, profile: &str, data: &Value) {
    let list = col.inventory.addons.get_or_insert_with(Vec::new);
    for addon in enabled_addons(data) {
        let entry = format!("{profile}: {}", clip(&addon, 160));
        if !list.contains(&entry) {
            list.push(entry);
        }
    }
}

/// Evaluate Firefox's `extensions.json`.
pub fn firefox_addons(data: &Value) -> Vec<AddOn> {
    let Some(list) = data.get("addons").and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for a in list {
        let location = text(a, "location");
        let built_in =
            ["app-builtin", "app-builtin-addons", "app-system-defaults", "app-system-addons"].contains(&location);
        if a.get("active").and_then(Value::as_bool) != Some(true)
            || built_in
            || crate::exceptions::is_under_usr(text(a, "path"))
            || text(a, "type") != "extension"
        {
            continue;
        }
        let unsigned = a.get("signedState").and_then(Value::as_i64).map(|s| s <= 0).unwrap_or(false);
        let why = if location == "app-temporary" {
            "loaded temporarily from a file"
        } else if unsigned {
            "not signed by Mozilla"
        } else if a.get("foreignInstall").and_then(Value::as_bool) == Some(true) {
            "added by another program, not by you in Firefox"
        } else {
            continue;
        };
        let name = a.pointer("/defaultLocale/name").and_then(Value::as_str).unwrap_or("(name unknown)");
        out.push(AddOn {
            name: name.to_string(),
            id: text(a, "id").to_string(),
            why: why.to_string(),
            severity: Severity::Medium,
        });
    }
    out
}

/// The values that Firefox's preference calls set, the last one of each name: `user_pref(…)` in a
/// profile, `pref` and `sticky_pref` in the program's own default files, and `defaultPref` and
/// `lockPref` in its autoconfig script. Read as Firefox's preference parser reads them: calls
/// anywhere on a line and over several lines, blanks before `(`, names and values in single or
/// double quotes with `\` escapes, and `#`, `//` and `/* */` comments; a third argument (`locked`,
/// `sticky`) is left out. A value that is no string is kept as written (`false`, `0`).
pub fn pref_values(prefs: &str) -> std::collections::BTreeMap<String, String> {
    const CALLS: [&str; 5] = ["user_pref", "pref", "sticky_pref", "defaultPref", "lockPref"];
    let text: Vec<char> = prefs.chars().collect();
    let mut map = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        if c == '"' || c == '\'' {
            quoted(&text, &mut i);
        } else if starts_comment(&text, i) {
            skip_comment(&text, &mut i);
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < text.len() && (text[i].is_ascii_alphanumeric() || text[i] == '_') {
                i += 1;
            }
            let word: String = text[start..i].iter().collect();
            if CALLS.contains(&word.as_str()) {
                if let Some((name, value)) = pref_call(&text, &mut i) {
                    map.insert(name, value);
                }
            }
        } else {
            i += 1;
        }
    }
    map
}

fn starts_comment(text: &[char], i: usize) -> bool {
    text[i] == '#' || (text[i] == '/' && matches!(text.get(i + 1), Some('/' | '*')))
}

/// Past a comment that starts at `i`.
fn skip_comment(text: &[char], i: &mut usize) {
    if text[*i] == '/' && text.get(*i + 1) == Some(&'*') {
        *i += 2;
        while *i < text.len() && !(text[*i] == '*' && text.get(*i + 1) == Some(&'/')) {
            *i += 1;
        }
        *i = (*i + 2).min(text.len());
    } else {
        while *i < text.len() && text[*i] != '\n' {
            *i += 1;
        }
    }
}

/// Past blanks and comments.
fn skip_blank(text: &[char], i: &mut usize) {
    while *i < text.len() {
        if text[*i].is_whitespace() {
            *i += 1;
        } else if starts_comment(text, *i) {
            skip_comment(text, i);
        } else {
            break;
        }
    }
}

/// A quoted string that starts at `i`, its escapes carried out; `i` ends past it.
fn quoted(text: &[char], i: &mut usize) -> String {
    let quote = text[*i];
    *i += 1;
    let mut out = String::new();
    while *i < text.len() && text[*i] != quote {
        if text[*i] == '\\' && *i + 1 < text.len() {
            *i += 1;
            let hex = |from: usize, len: usize| {
                let digits: String = text.get(from..from + len)?.iter().collect();
                char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
            };
            match text[*i] {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'x' if hex(*i + 1, 2).is_some() => {
                    out.extend(hex(*i + 1, 2));
                    *i += 2;
                }
                'u' if hex(*i + 1, 4).is_some() => {
                    out.extend(hex(*i + 1, 4));
                    *i += 4;
                }
                other => out.push(other),
            }
        } else {
            out.push(text[*i]);
        }
        *i += 1;
    }
    *i = (*i + 1).min(text.len());
    out
}

/// The name and value of a preference call whose name ends at `i`: `("name", value, …)`.
fn pref_call(text: &[char], i: &mut usize) -> Option<(String, String)> {
    skip_blank(text, i);
    if text.get(*i) != Some(&'(') {
        return None;
    }
    *i += 1;
    skip_blank(text, i);
    if !matches!(text.get(*i), Some('"' | '\'')) {
        return None;
    }
    let name = quoted(text, i);
    skip_blank(text, i);
    if text.get(*i) != Some(&',') {
        return None;
    }
    *i += 1;
    skip_blank(text, i);
    let value = if matches!(text.get(*i), Some('"' | '\'')) {
        quoted(text, i)
    } else {
        // a value as written, to the `,` or `)` that ends it
        let start = *i;
        let mut depth = 0usize;
        while *i < text.len() {
            match text[*i] {
                '(' => depth += 1,
                ')' if depth == 0 => break,
                ')' => depth -= 1,
                ',' if depth == 0 => break,
                '"' | '\'' => {
                    quoted(text, i);
                    continue;
                }
                _ => {}
            }
            *i += 1;
        }
        text[start..*i].iter().collect::<String>().trim().to_string()
    };
    Some((name, value))
}

/// Settings in `prefs.js` or `user.js` that redirect or open up Firefox: (severity, description).
pub fn firefox_settings(prefs: &str) -> Vec<(Severity, String)> {
    let map = pref_values(prefs);
    let get = |k: &str| map.get(k).map(String::as_str).unwrap_or("");
    let mut out = Vec::new();
    match get("network.proxy.type") {
        "1" => {
            let hosts: Vec<String> = ["http", "ssl", "socks"]
                .iter()
                .filter_map(|p| {
                    let host = get(&format!("network.proxy.{p}"));
                    (!host.is_empty()).then(|| format!("{p} {}", crate::modules::common::without_credentials(host)))
                })
                .collect();
            if !hosts.is_empty() {
                out.push((Severity::Medium, format!("traffic goes through a proxy: {}", hosts.join(", "))));
            }
        }
        "2" if !get("network.proxy.autoconfig_url").is_empty() => {
            out.push((
                Severity::Medium,
                format!(
                    "a proxy script decides where traffic goes: {}",
                    crate::modules::common::without_credentials(get("network.proxy.autoconfig_url"))
                ),
            ));
        }
        _ => {}
    }
    // modes 2 and 3 send name lookups to the server in network.trr.uri
    if ["2", "3"].contains(&get("network.trr.mode"))
        && !get("network.trr.uri").is_empty()
        && !is_known_dns(get("network.trr.uri"))
    {
        out.push((
            Severity::Medium,
            format!(
                "name lookups go to an unfamiliar server: {}",
                crate::modules::common::without_credentials(get("network.trr.uri"))
            ),
        ));
    }
    let home_page = get("browser.startup.homepage");
    if home_page.starts_with("http://") {
        out.push((
            Severity::Low,
            format!(
                "the home page is an unencrypted address: {}",
                crate::modules::common::without_credentials(home_page)
            ),
        ));
    }
    if get("xpinstall.signatures.required") == "false" {
        out.push((Severity::Medium, "unsigned add-ons are allowed (xpinstall.signatures.required = false)".into()));
    }
    if get("devtools.debugger.remote-enabled") == "true" && get("devtools.debugger.prompt-connection") == "false" {
        out.push((Severity::High, "remote control of the browser is on, without asking".into()));
    }
    out
}

/// Is a URL on one of these sites (or a subdomain)?
fn on_site(url: &str, sites: &[&str]) -> bool {
    let host = crate::modules::persistence::apt::host_of(url).unwrap_or_default();
    sites.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn is_known_dns(url: &str) -> bool {
    on_site(
        url,
        &[
            "cloudflare-dns.com",
            "dns.google",
            "quad9.net",
            "opendns.com",
            "nextdns.io",
            "adguard.com",
            "adguard-dns.com",
            "mullvad.net",
            "controld.com",
            "cleanbrowsing.org",
        ],
    )
}

const SEARCH_ENGINES: [&str; 13] = [
    "google.com",
    "google.se",
    "duckduckgo.com",
    "bing.com",
    "yahoo.com",
    "ecosia.org",
    "startpage.com",
    "brave.com",
    "qwant.com",
    "kagi.com",
    "yandex.com",
    "baidu.com",
    "swisscows.com",
];

/// A replaced search engine, start pages and DNS server in a Chromium-family `Preferences` file.
pub fn chromium_settings(data: &Value) -> Vec<(Severity, String)> {
    let mut out = Vec::new();
    let engine = data
        .pointer("/default_search_provider_data/template_url_data/url")
        .or_else(|| data.pointer("/default_search_provider/search_url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if engine.starts_with("http") && !on_site(engine, &SEARCH_ENGINES) {
        out.push((
            Severity::Medium,
            format!(
                "searches go to an unfamiliar search engine: {}",
                crate::modules::common::without_credentials(engine)
            ),
        ));
    }
    if data.pointer("/session/restore_on_startup").and_then(Value::as_i64) == Some(4) {
        let pages: Vec<String> = data
            .pointer("/session/startup_urls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(crate::modules::common::without_credentials)
            .collect();
        let odd: Vec<&String> = pages.iter().filter(|p| p.starts_with("http://")).collect();
        if !odd.is_empty() {
            out.push((
                Severity::Low,
                format!(
                    "unencrypted pages open at start: {}",
                    odd.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                ),
            ));
        }
    }
    let dns = data.pointer("/dns_over_https/templates").and_then(Value::as_str).unwrap_or("");
    if dns.starts_with("http") && !is_known_dns(dns) {
        out.push((
            Severity::Medium,
            format!("name lookups go to an unfamiliar server: {}", crate::modules::common::without_credentials(dns)),
        ));
    }
    out
}

// ---------------------------------------------------------------- native messaging

/// The native messaging hosts' folders in a home (see `BROWSER_HOMES`).
pub(crate) fn native_home() -> impl Iterator<Item = &'static str> {
    BROWSER_HOMES.iter().filter_map(|b| b.native)
}
pub(crate) const NATIVE_SYSTEM: [&str; 6] = [
    "/etc/opt/chrome/native-messaging-hosts",
    "/etc/chromium/native-messaging-hosts",
    "/etc/opt/edge/native-messaging-hosts",
    "/usr/lib/mozilla/native-messaging-hosts",
    "/usr/local/lib/mozilla/native-messaging-hosts",
    "/usr/lib64/mozilla/native-messaging-hosts",
];

/// Programs on this computer that browser add-ons may talk to.
fn check_native_messaging(ctx: &ScanCtx, col: &mut Collector, homes: &[String]) {
    let mut files: Vec<(String, bool)> = Vec::new();
    for dir in NATIVE_SYSTEM {
        files.extend(
            ctx.sys.dir_names(dir).into_iter().filter(|n| n.ends_with(".json")).map(|n| (format!("{dir}/{n}"), false)),
        );
    }
    for home in homes {
        for dir in native_home() {
            files.extend(
                ctx.sys
                    .dir_names(format!("{home}/{dir}"))
                    .into_iter()
                    .filter(|n| n.ends_with(".json"))
                    .map(|n| (format!("{home}/{dir}/{n}"), true)),
            );
        }
    }
    let hosts: Vec<(String, bool, String)> = files
        .into_iter()
        .filter_map(|(path, own)| {
            let program = text(&read_json(ctx, &path)?, "path").to_string();
            (!program.is_empty()).then_some((path, own, program))
        })
        .collect();
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let owned = owned_paths(ctx.sys, &hosts.iter().map(|h| h.2.clone()).collect::<Vec<_>>());
    for (path, own, program) in hosts {
        let odd = ctx.cfg.is_temp_path(&program) || risky_home_place(&program, ctx.cfg).is_some();
        let in_home = program.starts_with("/home/") || program.starts_with("/root/");
        // a helper that is a script can be read: does it contain an intrusion command?
        let script = ctx.sys.open(&program).ok().and_then(|file| {
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(file, 256 * 1024), &mut data).ok()?;
            (data.starts_with(b"#!") && data.len() < 256 * 1024).then_some(data)
        });
        let suspicious = script.and_then(|b| {
            String::from_utf8_lossy(&b).lines().filter(|l| !l.starts_with('#') && !l.contains("grep")).find_map(|l| {
                match judge_command(ctx, l) {
                    Some((Severity::High | Severity::Critical, why)) => Some(why),
                    _ => None,
                }
            })
        });
        let (severity, why) = if suspicious.is_some() {
            (Severity::Critical, "the program is a script with a command typical of a break-in")
        } else if odd {
            (Severity::High, "the program is in a temporary, download, cache or hidden place")
        } else if has_dpkg && !in_home && !owned.contains(&program) {
            (Severity::Medium, "no package installed the program")
        } else if in_home || (own && has_dpkg && !owned.contains(&program)) {
            (Severity::Low, "the program is your own")
        } else {
            // an installed program; browser integration packages create these entries
            continue;
        };
        col.push(
            Finding::new(severity, MODULE, "FS-BROWSER-NATIVE", format!("Browser add-ons can start a program: {path}"))
                .path(&path)
.evidence(format!("{path}\npath: {program}\n{why}"))
                .about([format!("{path}: {program}")])
                .description("This 'native messaging host' lets a browser add-on run a program on your computer, outside the browser's protection. Password managers and desktop integration use it; check that you know the program.")
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("ls -l").arg(&program))
                .verify(Verify::cmd("dpkg -S").arg(&program)),
        );
    }
}

/// Dangerous options on a browser's command line.
pub fn browser_options(line: &str) -> Vec<(Severity, &'static str)> {
    let checks: [(&str, Severity, &str); 6] = [
        (
            "--remote-debugging-port",
            Severity::High,
            "lets other programs control the browser (--remote-debugging-port)",
        ),
        ("--load-extension", Severity::High, "loads an add-on from a folder (--load-extension)"),
        ("--disable-web-security", Severity::High, "switches off the web's protection between sites"),
        ("--proxy-server", Severity::Medium, "sends traffic through a proxy (--proxy-server)"),
        ("--proxy-pac-url", Severity::Medium, "uses a proxy script (--proxy-pac-url)"),
        ("--ignore-certificate-errors", Severity::High, "ignores false certificates"),
    ];
    checks.iter().filter(|(flag, _, _)| line.contains(flag)).map(|(_, s, why)| (*s, *why)).collect()
}

fn read_json(ctx: &ScanCtx, path: &str) -> Option<Value> {
    serde_json::from_str(&ctx.sys.read_string(path).ok()?).ok()
}

fn report_addons(col: &mut Collector, profile: &str, addons: Vec<AddOn>) {
    for a in addons {
        col.push(
            Finding::new(a.severity, MODULE, "FS-BROWSER-ADDON", format!("Browser add-on to check: {} ({})", clip(&a.name, 60), a.id))
                .evidence(format!("profile {profile}\n{} [{}]: {}", clip(&a.name, 120), a.id, a.why))
                .about([format!("{profile}: {} {}", a.id, a.why)])
                .description("Add-ons can read pages, passwords as you type them, and send data away. This one did not come the normal way through the browser's store. Remove it in the browser if you do not know it.")
                .verify(Verify::cmd("ls -la").arg(profile)),
        );
    }
}

fn report_settings(col: &mut Collector, place: &str, found: Vec<(Severity, String)>) {
    let Some(severity) = found.iter().map(|(s, _)| *s).max() else { return };
    let lines: Vec<String> = found.into_iter().map(|(_, l)| l).collect();
    col.push(
        Finding::new(severity, MODULE, "FS-BROWSER-SETTING", format!("Browser setting to check: {place}"))
            .evidence(format!("{place}\n{}", clip(&lines.join("\n"), 800)))
            .about(lines.iter().map(|line| format!("{place}: {line}")))
            .description("A setting or start option reroutes, opens up or weakens the browser. VPNs, company networks and web developers use these; so does malware that spies on browsing. Change it back if you did not choose it.")
            .verify(Verify::cmd("ls -l --time-style=full-iso").arg(place)),
    );
}

fn check_chromium(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    for root in roots(Engine::Chromium) {
        let root = format!("{home}/{root}");
        let mut profiles: Vec<String> = ctx
            .sys
            .dir_names(&root)
            .into_iter()
            .filter(|n| n == "Default" || n.starts_with("Profile "))
            .map(|n| format!("{root}/{n}"))
            .collect();
        profiles.push(root.clone()); // Opera keeps one profile in the folder itself
        for profile in profiles {
            let mut addons: Vec<AddOn> = Vec::new();
            let mut settings = Vec::new();
            for file in ["Preferences", "Secure Preferences"] {
                let Some(data) = read_json(ctx, &format!("{profile}/{file}")) else { continue };
                record_addons(col, &profile, &data);
                for s in chromium_settings(&data) {
                    if !settings.contains(&s) {
                        settings.push(s);
                    }
                }
                for a in chromium_addons(ctx, &data) {
                    if !addons.iter().any(|x| x.id == a.id) {
                        addons.push(a);
                    }
                }
                let mode = data.pointer("/proxy/mode").and_then(Value::as_str).unwrap_or("");
                if mode == "fixed_servers" || mode == "pac_script" {
                    let target = data
                        .pointer("/proxy/server")
                        .or_else(|| data.pointer("/proxy/pac_url"))
                        .and_then(Value::as_str)
                        .unwrap_or("?");
                    settings.push((
                        Severity::Medium,
                        format!("proxy ({mode}): {}", crate::modules::common::without_credentials(target)),
                    ));
                }
            }
            report_addons(col, &profile, addons);
            report_settings(col, &profile, settings);
        }
    }
}

fn check_firefox(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    for root in roots(Engine::Firefox) {
        let root = format!("{home}/{root}");
        for name in ctx.sys.dir_names(&root) {
            let profile = format!("{root}/{name}");
            if let Some(data) = read_json(ctx, &format!("{profile}/extensions.json")) {
                record_addons(col, &profile, &data);
                report_addons(col, &profile, firefox_addons(&data));
            }
            // user.js overrides prefs.js, so it comes last
            let prefs: Vec<String> = ["prefs.js", "user.js"]
                .iter()
                .filter_map(|f| ctx.sys.read_string(format!("{profile}/{f}")).ok())
                .collect();
            report_settings(col, &profile, firefox_settings(&prefs.join("\n")));
        }
    }
}

/// Firefox's folders: the program folder, which its autoconfig script is relative to.
const FIREFOX_PROGRAMS: [&str; 3] = ["/usr/lib/firefox-esr", "/usr/lib/firefox", "/opt/firefox"];
/// At most this many default preference files are read, each and the scripts up to this size.
const FIREFOX_PREF_FILES: usize = 200;
const FIREFOX_PREF_BYTES: u64 = 4 * 1024 * 1024;
/// Words of an autoconfig script that start programs.
const STARTS_PROGRAMS: [&str; 6] =
    ["nsIProcess", "@mozilla.org/process/util", "Subprocess", "subprocess.sys.mjs", "child_process", ".launch("];

/// Firefox's default preference files: (program folder, file). `/etc/firefox-esr` is Debian's own.
fn default_pref_files(ctx: &ScanCtx) -> (Vec<(&'static str, String)>, bool) {
    let mut out = Vec::new();
    for program in FIREFOX_PROGRAMS {
        let mut dirs = vec![format!("{program}/defaults/pref"), format!("{program}/browser/defaults/preferences")];
        if program == "/usr/lib/firefox-esr" {
            dirs.push("/etc/firefox-esr".into());
        }
        for dir in dirs {
            let names = ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(".js"));
            out.extend(names.map(|n| (program, format!("{dir}/{n}"))));
        }
    }
    let capped = out.len() > FIREFOX_PREF_FILES;
    out.truncate(FIREFOX_PREF_FILES);
    (out, capped)
}

/// The autoconfig script that a set of default preferences names, decoded: (path, text, whether it
/// was hidden). Firefox subtracts `general.config.obscure_value` (13 unless set) from every byte.
fn autoconfig_script(
    ctx: &ScanCtx,
    program: &str,
    prefs: &std::collections::BTreeMap<String, String>,
) -> Option<(String, String, bool)> {
    let name = prefs.get("general.config.filename").filter(|n| !n.is_empty())?;
    let path = crate::pkgverify::tidy(&format!("{program}/{name}"));
    let bytes = ctx.sys.read_bytes_max(&path, FIREFOX_PREF_BYTES).ok()?;
    let shift = prefs.get("general.config.obscure_value").and_then(|v| v.parse::<u8>().ok()).unwrap_or(13);
    let text = String::from_utf8_lossy(&bytes.iter().map(|b| b.wrapping_sub(shift)).collect::<Vec<u8>>()).into_owned();
    Some((path, text, shift != 0))
}

/// Firefox's default preference files by program, each with its text, in the order Firefox reads
/// them, and the settings of them all together (a later file's value wins).
type ProgramPrefs = (&'static str, Vec<(String, String)>, std::collections::BTreeMap<String, String>);

fn program_prefs(ctx: &ScanCtx, files: Vec<(&'static str, String)>) -> Vec<ProgramPrefs> {
    let mut out: Vec<ProgramPrefs> = Vec::new();
    for (program, file) in files {
        let Ok(text) = ctx.sys.read_string_max(&file, FIREFOX_PREF_BYTES) else { continue };
        if out.last().is_none_or(|(p, _, _)| *p != program) {
            out.push((program, Vec::new(), std::collections::BTreeMap::new()));
        }
        if let Some((_, texts, merged)) = out.last_mut() {
            merged.extend(pref_values(&text));
            texts.push((file, text));
        }
    }
    out
}

/// Firefox's default preference files and the autoconfig scripts they name, for the baseline.
pub(crate) fn firefox_system_files(ctx: &ScanCtx) -> Vec<String> {
    let mut out = Vec::new();
    for (program, texts, merged) in program_prefs(ctx, default_pref_files(ctx).0) {
        out.extend(autoconfig_script(ctx, program, &merged).map(|(script, _, _)| script));
        out.extend(texts.into_iter().map(|(file, _)| file));
    }
    out.sort();
    out.dedup();
    out
}

/// What a Firefox autoconfig script does that matters: it runs with the browser's full rights at
/// every start, so one that starts programs or turns its sandbox off is a strong sign.
pub fn autoconfig_findings(script: &str, text: &str, sandbox_off: bool, hidden: bool) -> Vec<(Severity, String)> {
    let mut out = vec![(Severity::Medium, format!("Firefox runs an autoconfig script at every start: {script}"))];
    if sandbox_off {
        out.push((
            Severity::High,
            "the script runs outside its sandbox (general.config.sandbox_enabled = false)".into(),
        ));
    }
    if hidden {
        out.push((Severity::Medium, "the script is hidden (general.config.obscure_value is not 0)".into()));
    }
    if let Some(word) = STARTS_PROGRAMS.iter().find(|w| text.contains(**w)) {
        out.push((Severity::High, format!("the script starts programs ({word})")));
    }
    out.extend(firefox_settings(text));
    out
}

fn check_firefox_defaults(ctx: &ScanCtx, col: &mut Collector) {
    let (files, capped) = default_pref_files(ctx);
    if capped {
        col.note(format!("Firefox: only the first {FIREFOX_PREF_FILES} default preference files were read"));
    }
    let unchanged = |path: &str| {
        matches!(
            crate::pkgverify::verify_paths(ctx.sys, &[path.to_string()], std::time::SystemTime::UNIX_EPOCH)
                .remove(path),
            Some(crate::pkgverify::Verdict::Upgraded { .. } | crate::pkgverify::Verdict::MatchesButNoUpgrade { .. })
        )
    };
    for (program, texts, merged) in program_prefs(ctx, files) {
        // the script is read with the settings of all the files, and told on the file that names it
        let script = autoconfig_script(ctx, program, &merged).filter(|(path, _, _)| !unchanged(path));
        let names_it = texts
            .iter()
            .rev()
            .find(|(_, text)| pref_values(text).contains_key("general.config.filename"))
            .map(|(file, _)| file.clone());
        for (file, text) in &texts {
            let mut found = if unchanged(file) { Vec::new() } else { firefox_settings(text) };
            if let Some((path, script_text, hidden)) = script.as_ref().filter(|_| names_it.as_ref() == Some(file)) {
                let sandbox_off = merged.get("general.config.sandbox_enabled").is_some_and(|v| v == "false");
                found.extend(autoconfig_findings(path, script_text, sandbox_off, *hidden));
            }
            report_settings(col, file, found);
        }
    }
}

/// Start options in launchers a user (or malware) can change without root.
fn check_launchers(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    const BROWSERS: [&str; 7] = ["chrom", "brave", "firefox", "msedge", "microsoft-edge", "vivaldi", "opera"];
    let apps = format!("{home}/.local/share/applications");
    let mut files: Vec<String> = ctx
        .sys
        .dir_names(&apps)
        .into_iter()
        .filter(|n| n.ends_with(".desktop"))
        .map(|n| format!("{apps}/{n}"))
        .collect();
    files.extend(
        ["chromium-flags.conf", "chrome-flags.conf", "brave-flags.conf"].iter().map(|n| format!("{home}/.config/{n}")),
    );
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let desktop = path.ends_with(".desktop");
        let mut found: Vec<(Severity, String)> = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            if desktop && !(line.starts_with("Exec=") && BROWSERS.iter().any(|b| line.to_lowercase().contains(b))) {
                continue;
            }
            for (severity, why) in browser_options(line) {
                found.push((severity, format!("{why}: {}", crate::modules::common::clip_id(line, 200))));
            }
        }
        report_settings(col, &path, found);
    }
}

/// System-wide browser policies that install add-ons or set a proxy.
/// The extensions an `ExtensionSettings` policy installs (`force_installed` or `normal_installed`):
/// "id force_installed from URL" each, credentials taken out of the address.
fn installed_extensions(settings: &serde_json::Value) -> Vec<String> {
    let Some(map) = settings.as_object() else { return Vec::new() };
    map.iter()
        .filter_map(|(id, entry)| {
            let mode = entry.get("installation_mode")?.as_str()?;
            if !matches!(mode, "force_installed" | "normal_installed") {
                return None;
            }
            let from = ["update_url", "install_url"].iter().find_map(|k| entry.get(*k).and_then(|v| v.as_str()));
            Some(match from {
                Some(url) => format!("{id} {mode} from {}", crate::modules::common::without_credentials(url)),
                None => format!("{id} {mode}"),
            })
        })
        .collect()
}

fn check_policies(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = Vec::new();
    for dir in [
        "/etc/opt/chrome/policies/managed",
        "/etc/chromium/policies/managed",
        "/etc/brave/policies/managed",
        "/etc/opt/edge/policies/managed",
    ] {
        files.extend(ctx.sys.dir_names(dir).into_iter().map(|n| format!("{dir}/{n}")));
    }
    files.extend(
        [
            "/etc/firefox/policies/policies.json",
            "/etc/firefox-esr/policies/policies.json",
            "/usr/lib/firefox-esr/distribution/policies.json",
            "/usr/lib/firefox/distribution/policies.json",
        ]
        .map(String::from),
    );
    for path in files {
        let Some(data) = read_json(ctx, &path) else { continue };
        let mut found = Vec::new();
        for key in ["ExtensionInstallForcelist", "ProxySettings", "ProxyMode", "ProxyServer"] {
            if let Some(v) = data.get(key) {
                found.push((
                    Severity::Medium,
                    format!("{key}: {}", clip(&crate::modules::common::without_credentials(&v.to_string()), 300)),
                ));
            }
        }
        // ExtensionSettings (Chromium at the top, Firefox under "policies"): the extensions it
        // installs, by id, with where they come from
        for key in ["/ExtensionSettings", "/policies/ExtensionSettings"] {
            if let Some(installed) = data.pointer(key).map(installed_extensions).filter(|l| !l.is_empty()) {
                found.push((
                    Severity::Medium,
                    format!("{}: {}", key.rsplit('/').next().unwrap_or(key), clip(&installed.join(", "), 300)),
                ));
            }
        }
        // Firefox trusts a certificate given here as a root: whoever has its key can read and change
        // every site the browser opens
        if let Some(v) = data.pointer("/policies/Certificates/Install") {
            found.push((
                Severity::High,
                format!("Certificates/Install (root certificates the browser trusts): {}", clip(&v.to_string(), 300)),
            ));
        }
        for key in ["/policies/Extensions/Install", "/policies/Proxy"] {
            if let Some(v) = data.pointer(key) {
                found.push((
                    Severity::Medium,
                    format!(
                        "{}: {}",
                        &key[10..],
                        clip(&crate::modules::common::without_credentials(&v.to_string()), 300)
                    ),
                ));
            }
        }
        report_settings(col, &path, found);
    }
    // Debian's Chromium reads start options from /etc/chromium.d
    for name in ctx.sys.dir_names("/etc/chromium.d") {
        let path = format!("/etc/chromium.d/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let found: Vec<(Severity, String)> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .flat_map(|l| browser_options(l).into_iter().map(move |(s, why)| (s, format!("{why}: {}", clip(l, 200)))))
            .collect();
        report_settings(col, &path, found);
    }
}

pub(crate) fn check_browsers(ctx: &ScanCtx, col: &mut Collector, homes: &[String]) {
    // an empty list is a result too: the first add-on is then new
    col.inventory.addons.get_or_insert_with(Vec::new);
    for home in homes {
        check_chromium(ctx, col, home);
        check_firefox(ctx, col, home);
        check_launchers(ctx, col, home);
    }
    check_policies(ctx, col);
    check_firefox_defaults(ctx, col);
    check_native_messaging(ctx, col, homes);
}
