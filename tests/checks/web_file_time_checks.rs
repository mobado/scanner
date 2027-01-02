//! One file in a web folder must not keep the others from being read: following what a visitor
//! sends takes time in proportion to the file's size (files are read up to 1 MiB), a file that
//! still takes too long is left out and named, and the plain forms of web shells are looked for in
//! every file first. 0.40.77 took minutes for a file of repeated `$x=`, `system(` or `function a(`.

use crate::cpu::{grows_linearly, least_of};
use scanner::config::Config;
use scanner::modules::services::check_web_roots_with;
use scanner::modules::webcode::{known_words, php_taints, python_taints};
use scanner::modules::{Collector, ScanCtx};
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Patterns a file may repeat, each a trap for a search that starts over at every place.
const PHP_PATTERNS: [&str; 10] =
    ["f(", "$x=", "function a(", "system(", "$a[", "foreach(", "$a=trim(", "global $a,", "function()use(", "global "];

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// `unit` repeated to `size` bytes after `start`.
fn repeated(start: &str, unit: &str, size: usize) -> String {
    format!("{start}{}", unit.repeat(size.saturating_sub(start.len()) / unit.len()))
}

/// Half a mebibyte and a whole one take about as much more time as they are longer, and little.
fn in_proportion(what: &str, make: &dyn Fn(usize) -> String, work: &dyn Fn(&str)) -> Option<String> {
    let (half, full) = (make(512 * 1024), make(1024 * 1024));
    let (small, large) = least_of(|| work(&half), || work(&full));
    eprintln!("{what}: 512 KiB {small:?}, 1 MiB {large:?}");
    (large > Duration::from_secs(15) || !grows_linearly(small, large))
        .then(|| format!("{what}: {large:?} for 1 MiB, {small:?} for half"))
}

#[test]
fn following_a_php_file_takes_time_in_proportion_to_its_size() {
    let mut slow = Vec::new();
    for unit in PHP_PATTERNS {
        slow.extend(in_proportion(unit, &|size| repeated("<?php\n", unit, size), &|code| {
            php_taints(code);
        }));
    }
    // calls of a function of the file, whose parameters are followed
    let start = "<?php function f($c) { system($c); }\n";
    slow.extend(in_proportion("f( of the file", &|size| repeated(start, "f(", size), &|code| {
        php_taints(code);
    }));
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

#[test]
fn following_a_python_script_takes_time_in_proportion_to_its_size() {
    let names = |size: usize| {
        let mut text = String::from("import cgi, os\nform = cgi.FieldStorage()\n");
        let mut n = 0;
        while text.len() < size {
            text.push_str(&format!("a{n} = form.getvalue('x')\nos.system(a{n})\n"));
            n += 1;
        }
        text
    };
    let mut slow: Vec<String> = in_proportion("names", &names, &|text| {
        python_taints(text);
    })
    .into_iter()
    .collect();
    slow.extend(in_proportion("os.system(", &|size| repeated("", "os.system(", size), &|text| {
        python_taints(text);
    }));
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

fn scan(root: &Path) -> scanner::report::Report {
    let opts = ScanOptions { modules: vec![ModuleId::Services], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn many_settings_files_take_time_in_proportion_to_their_number() {
    let time = |count: usize| {
        let dir = tempfile::tempdir().expect("tempdir");
        for n in 0..count {
            write(dir.path(), &format!("/var/www/html/u{n}/.htaccess"), "AddType application/x-httpd-php .jpg\n");
            write(dir.path(), &format!("/var/www/html/u{n}/a.jpg"), "plain picture");
        }
        let (took, report) = crate::cpu::cpu_of(|| scan(dir.path()));
        assert_eq!(report.findings.iter().filter(|f| f.rule == "SVC-PHP-SETTING").count(), count);
        took
    };
    time(50);
    let (small, large) = (time(1000), time(2000));
    eprintln!("settings files: 1000 {small:?}, 2000 {large:?}");
    assert!(large < Duration::from_secs(30) && large < small * 3 + Duration::from_millis(300), "{small:?}, {large:?}");
}

#[test]
fn a_shell_beside_a_file_made_to_be_slow_is_found() {
    for unit in PHP_PATTERNS {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/var/www/html/big.php", &repeated("<?php\n", unit, 1024 * 1024 - 1));
        write(root, "/var/www/html/s.php", "<?php $c = $_GET['c'];\nsystem($c);\n");
        let (took, report) = crate::cpu::cpu_of(|| scan(root));
        assert!(
            report.findings.iter().any(|f| f.rule == "SVC-WEBSHELL" && f.title.ends_with("/var/www/html/s.php")),
            "{unit}: {:?}",
            report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(took < Duration::from_secs(60), "{unit}: {took:?}");
    }
}

#[test]
fn a_file_that_takes_too_long_is_left_out_and_named_and_the_others_are_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/www/html/big.php", &repeated("<?php\n", "$x=", 1024 * 1024 - 1));
    // one found by its plain form, one only by following the visitor's value
    write(root, "/var/www/html/plain.php", "<?php eval($_POST['x']);");
    write(root, "/var/www/html/followed.php", "<?php $c = $_GET['c'];\nsystem($c);\n");
    let sys = SysRoot::new(root);
    let cfg = Config::default();
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: Vec::new(),
    };
    let mut col = Collector::default();
    check_web_roots_with(&ctx, &mut col, Duration::from_millis(1));
    let found: Vec<&str> = col.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(found.iter().any(|t| t.ends_with("plain.php")), "{found:?}");
    assert!(found.iter().any(|t| t.ends_with("followed.php")), "{found:?}");
    assert!(
        col.gaps.iter().any(|g| g.contains("took longer than") && g.contains("/var/www/html/big.php")),
        "{:?}",
        col.gaps
    );
}

/// Each word the analysis knows, as a file repeats it: alone, as a call, with a variable after it,
/// after a variable, and each sign of PHP alone.
fn units() -> Vec<String> {
    let mut units = Vec::new();
    for word in known_words() {
        units.extend([
            format!("{word} "),
            format!("{word}("),
            format!("{word} $a,"),
            format!("$a={word}("),
            format!("{word}["),
        ]);
    }
    let signs = "()[]{};,=.?>:<$\"'`#/*\\-!&|@%^~+\n";
    units.extend(signs.chars().map(|c| c.to_string()));
    units.extend(["<<<A\n", "<<<'A'\n", "(int)", "->", "::", "?>", "<?php ", "=>", "??=", ".="].map(String::from));
    units
}

#[test]
fn every_word_and_sign_the_analysis_knows_takes_time_in_proportion() {
    let mut slow = Vec::new();
    for unit in units() {
        let time = |size: usize| {
            let code = repeated("<?php\n", &unit, size);
            crate::cpu::cpu_of(|| {
                php_taints(&code);
            })
            .0
        };
        let (small, large) = (time(512 * 1024), time(1024 * 1024));
        // measured once; again the least of three when it looks slow, as one slow run is no slow step
        if large > Duration::from_secs(15) || !grows_linearly(small, large) {
            let least = |size: usize| (0..3).map(|_| time(size)).min().unwrap_or_default();
            let (small, large) = (least(512 * 1024), least(1024 * 1024));
            eprintln!("{unit:?}: 512 KiB {small:?}, 1 MiB {large:?}");
            if large > Duration::from_secs(15) || !grows_linearly(small, large) {
                slow.push(format!("{unit:?}: {large:?} for 1 MiB, {small:?} for half"));
            }
        }
    }
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

#[test]
fn three_slow_files_of_1_mib_leave_the_module_time_for_the_shell_beside_them() {
    let name = "web_file_time_checks::three_slow_files_of_1_mib_leave_the_module_time_for_the_shell_beside_them";
    if !crate::cpu::in_a_process_of_its_own(name) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for (n, unit) in ["global $a,", "function()use(", "$x="].iter().enumerate() {
        write(root, &format!("/var/www/html/big{n}.php"), &repeated("<?php\n", unit, 1024 * 1024 - 1));
    }
    write(root, "/var/www/html/s.php", "<?php $c=$_GET[\"c\"]; system($c);\n");
    let opts = ScanOptions {
        modules: vec![ModuleId::Services],
        module_program: Some(std::path::PathBuf::from(env!("CARGO_BIN_EXE_scanner"))),
        ..ScanOptions::default()
    };
    // the module runs in a process of its own: what that process took, not this thread
    let before = crate::cpu::children_cpu();
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let took = crate::cpu::children_cpu().saturating_sub(before);
    assert!(
        report.findings.iter().any(|f| f.rule == "SVC-WEBSHELL" && f.title.ends_with("/var/www/html/s.php")),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(took < Duration::from_secs(120), "{took:?}");
}
