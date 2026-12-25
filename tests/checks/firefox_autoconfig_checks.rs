//! Firefox's own default settings and the autoconfig script they can name: the script runs with the
//! browser's full rights at every start. Unchanged files of a package are quiet. Made-up files in a
//! temporary folder.

use scanner::baseline::newly_tracked;
use scanner::config::Config;
use scanner::modules::browsers::pref_values;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &[u8]) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5(text: &[u8]) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text).iter().map(|b| format!("{b:02x}")).collect()
}

/// A package that ships these files exactly as given.
fn package(root: &Path, name: &str, files: &[(&str, &[u8])]) {
    let list: String = files.iter().map(|(p, _)| format!("{p}\n")).collect();
    let sums: String = files.iter().map(|(p, c)| format!("{}  {}\n", md5(c), p.trim_start_matches('/'))).collect();
    write(root, &format!("/var/lib/dpkg/info/{name}.list"), list.as_bytes());
    write(root, &format!("/var/lib/dpkg/info/{name}.md5sums"), sums.as_bytes());
}

fn scan(root: &Path, modules: &[ModuleId]) -> Report {
    let opts = ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn settings(report: &Report) -> Vec<(String, Severity, String)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "FS-BROWSER-SETTING")
        .map(|f| (f.title.clone(), f.severity, f.evidence.clone()))
        .collect()
}

const AUTOCONFIG: &str =
    "pref(\"general.config.filename\", \"mozilla.cfg\");\npref(\"general.config.obscure_value\", 0);\n";
const SCRIPT: &str = "// first line\nlockPref(\"browser.startup.homepage\", \"https://intranet.example\");\n";
const DEBIAN_JS: &str =
    "pref(\"extensions.update.enabled\", true);\npref(\"browser.newtabpage.enhanced\", false, sticky);\n";

fn debian(root: &Path) {
    write(root, "/etc/passwd", b"root:x:0:0::/root:/bin/bash\n");
    write(root, "/etc/firefox-esr/firefox-esr.js", DEBIAN_JS.as_bytes());
    write(root, "/usr/lib/firefox-esr/defaults/pref/channel-prefs.js", b"pref(\"app.update.channel\", \"esr\");\n");
    package(
        root,
        "firefox-esr",
        &[
            ("/etc/firefox-esr/firefox-esr.js", DEBIAN_JS.as_bytes()),
            ("/usr/lib/firefox-esr/defaults/pref/channel-prefs.js", b"pref(\"app.update.channel\", \"esr\");\n"),
        ],
    );
}

#[test]
fn preference_lines_of_every_kind_are_read() {
    let prefs = pref_values(
        "pref(\"a\", 1);\nlockPref(\"b\", \"x\");\ndefaultPref( \"c\", false);\npref(\"d\", true, locked);\nsticky_pref(\"e\", 2);\n  user_pref(\"f\", \"y\");\n// pref(\"g\", 1);\n",
    );
    let got: Vec<(&str, &str)> = prefs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(got, [("a", "1"), ("b", "x"), ("c", "false"), ("d", "true"), ("e", "2"), ("f", "y")]);
}

#[test]
fn debian_firefox_untouched_is_quiet_and_its_files_are_recorded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    let report = scan(root, &[ModuleId::FsPerms, ModuleId::Persistence]);
    assert!(settings(&report).is_empty(), "{:?}", settings(&report));
    for file in ["/etc/firefox-esr/firefox-esr.js", "/usr/lib/firefox-esr/defaults/pref/channel-prefs.js"] {
        assert!(report.inventory.persistence_files.contains_key(file), "{file}");
        assert!(newly_tracked(file), "{file}");
    }
}

#[test]
fn an_autoconfig_script_is_told_and_one_that_starts_programs_or_leaves_its_sandbox_is_high() {
    let cases: [(&str, &str, &str, Severity); 5] = [
        ("/usr/lib/firefox-esr/defaults/pref/autoconfig.js", AUTOCONFIG, SCRIPT, Severity::Medium),
        (
            "/etc/firefox-esr/local.js",
            "pref(\"general.config.filename\", \"mozilla.cfg\");\npref(\"general.config.obscure_value\", 0);\npref(\"general.config.sandbox_enabled\", false);\n",
            SCRIPT,
            Severity::High,
        ),
        (
            "/usr/lib/firefox-esr/defaults/pref/autoconfig.js",
            AUTOCONFIG,
            "//\nvar p = Components.classes[\"@mozilla.org/process/util;1\"].createInstance(Components.interfaces.nsIProcess);\n",
            Severity::High,
        ),
        (
            "/usr/lib/firefox-esr/defaults/pref/autoconfig.js",
            AUTOCONFIG,
            "//\nlockPref(\"devtools.debugger.remote-enabled\", true);\nlockPref(\"devtools.debugger.prompt-connection\", false);\n",
            Severity::High,
        ),
        // the package's own file changed
        ("/etc/firefox-esr/firefox-esr.js", AUTOCONFIG, SCRIPT, Severity::Medium),
    ];
    for (file, prefs, script, level) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        debian(root);
        write(root, file, prefs.as_bytes());
        write(root, "/usr/lib/firefox-esr/mozilla.cfg", script.as_bytes());
        let report = scan(root, &[ModuleId::FsPerms, ModuleId::Persistence]);
        let found = settings(&report);
        assert_eq!(found.iter().map(|(_, s, _)| *s).collect::<Vec<_>>(), vec![level], "{file}: {found:?}");
        assert!(found[0].2.contains("/usr/lib/firefox-esr/mozilla.cfg"), "{found:?}");
        assert!(report.inventory.persistence_files.contains_key("/usr/lib/firefox-esr/mozilla.cfg"));
    }
}

#[test]
fn a_hidden_script_is_decoded_before_it_is_judged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    write(root, "/usr/lib/firefox-esr/defaults/pref/autoconfig.js", b"pref(\"general.config.filename\", \"x.cfg\");\n");
    let plain = b"//\nSubprocess.call({command: \"/bin/sh\"});\n";
    let hidden: Vec<u8> = plain.iter().map(|b| b.wrapping_add(13)).collect();
    write(root, "/usr/lib/firefox-esr/x.cfg", &hidden);
    let found = settings(&scan(root, &[ModuleId::FsPerms]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].1, Severity::High);
    assert!(found[0].2.contains("starts programs") && found[0].2.contains("hidden"), "{found:?}");
}

#[test]
fn an_unchanged_autoconfig_script_of_a_package_is_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    let files: [(&str, &[u8]); 2] = [
        ("/usr/lib/firefox-esr/defaults/pref/site.js", AUTOCONFIG.as_bytes()),
        ("/usr/lib/firefox-esr/mozilla.cfg", SCRIPT.as_bytes()),
    ];
    for (path, text) in files {
        write(root, path, text);
    }
    package(root, "site-firefox-settings", &files);
    assert!(settings(&scan(root, &[ModuleId::FsPerms])).is_empty());
}

#[test]
fn the_settings_of_all_default_files_count_together() {
    // obscure_value and sandbox_enabled in another file than filename: Firefox reads all its
    // default files before it reads the script (0.40.65 read them file by file)
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    write(
        root,
        "/usr/lib/firefox-esr/defaults/pref/autoconfig.js",
        b"pref(\"general.config.filename\", \"mozilla.cfg\");\n",
    );
    write(
        root,
        "/usr/lib/firefox-esr/defaults/pref/zz-local.js",
        b"pref(\"general.config.obscure_value\", 0);\npref(\"general.config.sandbox_enabled\", false);\n",
    );
    write(root, "/usr/lib/firefox-esr/mozilla.cfg", b"//\nvar p = Components.interfaces.nsIProcess;\n");
    let found = settings(&scan(root, &[ModuleId::FsPerms]));
    let worst = found.iter().map(|(_, s, _)| *s).max();
    assert_eq!(worst, Some(Severity::High), "{found:?}");
    let all: String = found.iter().map(|(_, _, e)| e.as_str()).collect();
    assert!(
        all.contains("starts programs") && all.contains("outside its sandbox") && !all.contains("hidden"),
        "{found:?}"
    );
}

#[test]
fn preference_calls_are_read_as_firefoxs_parser_reads_them() {
    // Firefox's preference parser (modules/libpref/parser) takes calls anywhere and over lines,
    // blanks before `(`, single quotes and comments of three kinds; 0.40.65 read one call per line
    for text in [
        "pref('general.config.filename', 'x.cfg');",
        "pref(\"a\", 1); pref(\"general.config.filename\", \"x.cfg\");",
        "pref (\"general.config.filename\", \"x.cfg\");",
        "/* c */ pref(\"general.config.filename\", \"x.cfg\");",
        "pref(\"general.config.filename\", \"x.cfg\"); // hej",
        "pref(\n  \"general.config.filename\",\n  \"x.cfg\"\n);",
        "pref(\"general.config.filename\", \"x\\x2ecfg\");",
        "# c\npref(\"general.config.filename\", \"x.cfg\", locked);",
    ] {
        let prefs = pref_values(text);
        assert_eq!(prefs.get("general.config.filename").map(String::as_str), Some("x.cfg"), "{text:?}: {prefs:?}");
    }
    // a call in a comment or a string sets nothing
    for text in [
        "// pref(\"general.config.filename\", \"x.cfg\");",
        "/* pref(\"general.config.filename\", \"x.cfg\"); */",
        "pref(\"a\", \"pref('general.config.filename', 'x.cfg')\");",
    ] {
        assert!(!pref_values(text).contains_key("general.config.filename"), "{text:?}");
    }
}
