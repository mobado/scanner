//! Readers whose output can grow far beyond their input: dconf's database (a key is built from a
//! chain of parents, and a value may point at any part of the file), Xfce's settings (the path of
//! a property is made of every property around it) and systemd's specifiers (`%n` is two bytes in
//! the file and the whole unit name in what systemd reads). Each one stops at a limit, and the
//! report says so. Every file is made up here; nothing on the real system is read.

use scanner::config::Config;
use scanner::modules::desktop_session::desktops::{xfconf_properties, XFCONF_DEPTH, XFCONF_OUTPUT};
use scanner::modules::desktop_session::gvdb::{read_database, KEY_LIMIT, OUTPUT_LIMIT};
use scanner::modules::persistence::{fill_specifiers, systemd_sees_in, FILLED_LIMIT};
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const MIB: usize = 1024 * 1024;
/// Far more than any of these takes; the readers before the limits took minutes or ran out of memory.
const IN_TIME: Duration = Duration::from_secs(10);

fn write(root: &Path, abs: &str, content: &[u8]) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path, module: ModuleId) -> Report {
    write(root, "/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    // a desktop is installed, so the desktop checks run
    write(root, "/usr/share/xsessions/xfce.desktop", b"[Desktop Entry]\nExec=startxfce4\n");
    let opts = ScanOptions { modules: vec![module], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

/// The gaps of every module, and the notes.
fn said(report: &Report) -> String {
    report
        .module_status
        .iter()
        .flat_map(|m| m.gaps.iter())
        .chain(report.notes.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}

/// A GVDB file of about `size` bytes: a header, a table of items, and `region`, which every item's
/// key part (`key_size` bytes) and value point at. Item i has item i-1 as its parent when `chained`.
fn gvdb(size: usize, region: &[u8], key_size: u16, chained: bool) -> Vec<u8> {
    let header = 24;
    let table_head = 8;
    let count = (size - header - table_head - region.len()) / 24;
    let region_at = (header + table_head + count * 24) as u32;
    let mut data = Vec::with_capacity(size);
    data.extend_from_slice(b"GVariant");
    data.extend_from_slice(&[0; 8]);
    data.extend_from_slice(&(header as u32).to_le_bytes());
    data.extend_from_slice(&region_at.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes()); // no bloom filter
    data.extend_from_slice(&0u32.to_le_bytes()); // no buckets
    for i in 0..count {
        let parent = if chained && i > 0 { (i - 1) as u32 } else { u32::MAX };
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&parent.to_le_bytes());
        data.extend_from_slice(&region_at.to_le_bytes());
        data.extend_from_slice(&key_size.to_le_bytes());
        data.extend_from_slice(b"v\0");
        data.extend_from_slice(&region_at.to_le_bytes());
        data.extend_from_slice(&(region_at + region.len() as u32).to_le_bytes());
    }
    data.extend_from_slice(region);
    data
}

#[test]
fn a_hostile_dconf_database_is_read_within_its_limits_and_the_report_says_so() {
    // 16 MiB of items, each key a chain of 64 parents of 64 KiB each: 4 MiB per key before
    let long_keys = gvdb(16 * MIB, &[b'a'; 0xffff], 0xffff, true);
    // short keys, each value 1 MiB of text: a copy of it per item before
    let mut text = vec![b'b'; MIB];
    text.extend_from_slice(b"\0s");
    let big_values = gvdb(16 * MIB, &text, 4, false);
    for data in [&long_keys, &big_values] {
        let began = Instant::now();
        let database = read_database(data).expect("a database");
        assert!(began.elapsed() < IN_TIME, "{:?}", began.elapsed());
        assert!(database.cut);
        let given: usize = database.settings.iter().map(|(k, v)| k.len() + v.text().map_or(0, str::len)).sum();
        assert!(given <= OUTPUT_LIMIT, "{given}");
        assert!(database.settings.keys().all(|k| k.len() <= KEY_LIMIT));
    }
    // and in a scan: the module says it did not read all of it
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/home/anna/.config/dconf/user", &big_values);
    let report = scan(dir.path(), ModuleId::DesktopSession);
    assert!(said(&report).contains("dconf/user holds more than can be read"), "{}", said(&report));
}

#[test]
fn hostile_xfce_settings_are_read_within_their_limits_and_the_report_says_so() {
    let name = "a".repeat(1024);
    // 16 MiB of properties inside each other
    let deep = format!("<property name=\"{name}\" type=\"empty\">\n").repeat(16 * MIB / (name.len() + 40))
        + "<property name=\"lock\" value=\"false\"/>\n";
    // one property with a name of 1 MiB, and 15 MiB of small ones inside it
    let wide = format!("<property name=\"{}\" type=\"empty\">\n", "w".repeat(MIB))
        + &"<property name=\"b\" value=\"c\"/>\n".repeat(15 * MIB / 32);
    for text in [&deep, &wide] {
        let began = Instant::now();
        let (properties, cut) = xfconf_properties(text);
        assert!(began.elapsed() < IN_TIME, "{:?}", began.elapsed());
        assert!(cut);
        let given: usize = properties.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(given <= XFCONF_OUTPUT, "{given}");
        assert!(properties.iter().all(|(k, _)| k.matches('/').count() <= XFCONF_DEPTH));
    }
    // a property after a deep one that ended is read as before
    let text = format!(
        "{}{}<property name=\"lock\" type=\"empty\">\n<property name=\"enabled\" value=\"false\"/>\n</property>\n",
        "<property name=\"x\" type=\"empty\">\n".repeat(XFCONF_DEPTH + 5),
        "</property>\n".repeat(XFCONF_DEPTH + 5)
    );
    let (properties, cut) = xfconf_properties(&text);
    assert!(cut);
    assert_eq!(properties, [("/lock/enabled".to_string(), "false".to_string())]);
    // and in a scan
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/home/anna/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml", deep.as_bytes());
    let report = scan(dir.path(), ModuleId::DesktopSession);
    assert!(said(&report).contains("xfce4-screensaver.xml nests properties deeper than"), "{}", said(&report));
}

#[test]
fn hostile_systemd_specifiers_are_filled_in_within_their_limit_and_the_report_says_so() {
    let name = format!("{}.service", "n".repeat(240));
    let text = "%n".repeat(8 * MIB);
    let began = Instant::now();
    let filled = fill_specifiers(&text, &name, "box", true);
    let seen = systemd_sees_in(&text, &name, "box", true);
    assert!(began.elapsed() < IN_TIME, "{:?}", began.elapsed());
    assert!(filled.len() <= FILLED_LIMIT + name.len(), "{}", filled.len());
    assert!(seen.len() <= FILLED_LIMIT + name.len(), "{}", seen.len());
    // %T and %V grow the text too, before the rest is filled in
    let early = systemd_sees_in(&"%V".repeat(8 * MIB), &name, "box", true);
    assert!(early.len() <= FILLED_LIMIT + 8, "{}", early.len());
    // a short line is filled in as before
    assert_eq!(fill_specifiers("/run/%n", "a.service", "box", true), "/run/a.service");
    // and in a scan: a unit whose command is short in the file and long with %n filled in
    let dir = tempfile::tempdir().expect("tempdir");
    let unit = format!("[Service]\nExecStart=/usr/bin/true {}\n", "%n".repeat(400_000));
    write(dir.path(), "/etc/systemd/system/x.service", unit.as_bytes());
    let report = scan(dir.path(), ModuleId::Persistence);
    assert!(said(&report).contains("with its specifiers (%n, %i, ...) filled in"), "{}", said(&report));
}
