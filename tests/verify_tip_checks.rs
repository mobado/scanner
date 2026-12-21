//! A command a finding offers must be one the computer has. Debian 13 does not install `last`,
//! `lastlog` or `lastb` (login records moved to wtmpdb).

use std::fs;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read").flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_finding_offers_a_command_that_debian_13_does_not_have() {
    let mut files = Vec::new();
    sources(Path::new("src"), &mut files);
    let mut wrong = Vec::new();
    for path in files {
        for line in fs::read_to_string(&path).expect("source").lines() {
            let code = line.trim_start();
            let Some(command) =
                [".verify(\"", "Verify::cmd(\""].iter().find_map(|start| code.split_once(start).map(|(_, c)| c))
            else {
                continue;
            };
            let command = command.strip_prefix("sudo ").unwrap_or(command);
            let program = command.split([' ', '"']).next().unwrap_or("");
            if ["last", "lastlog", "lastb"].contains(&program) {
                wrong.push(format!("{}: {code}", path.display()));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn placeholders_in_commands_are_english() {
    let cron = fs::read_to_string("src/modules/persistence/cron.rs").expect("source");
    assert!(cron.contains(".verify(\"at -c <job-number>\")"));
}
