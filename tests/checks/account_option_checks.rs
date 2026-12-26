//! useradd's and usermod's options as getopt reads them: short options written together, with the
//! value in the same word or the next. `useradd -ou 0 evil` makes a second root account and gave
//! nothing in 0.40.64 and 0.40.65.

use scanner::config::Config;
use scanner::modules::common::analyze_command;
use scanner::Severity;

fn worst(line: &str) -> Option<Severity> {
    analyze_command(line, &Config::default()).iter().map(|i| i.severity).max()
}

#[test]
fn options_written_together_make_a_root_account_or_add_a_root_group() {
    for line in [
        "useradd -ou 0 evil",
        "useradd -ou0 evil",
        "useradd -mou 0 -g 0 evil",
        "usermod -ou 0 anna",
        "useradd -u 0 -o evil",
        "useradd --uid=0 --non-unique evil",
        "useradd --uid 00 evil",
        "usermod -aGsudo anna",
        "usermod -maG sudo anna",
        "useradd -m -G adm,sudo evil",
    ] {
        assert!(worst(line) >= Some(Severity::High), "{line}: {:?}", worst(line));
    }
}

#[test]
fn letters_of_a_value_are_no_options() {
    for line in [
        "useradd -c -ou -m anna",
        "useradd -d /srv/ou0 anna",
        "usermod -s /bin/zsh -c 'Group sudo' anna",
        "useradd -u 1001 -m anna",
        "usermod -c x-Gsudo anna",
    ] {
        assert!(worst(line) < Some(Severity::High), "{line}: {:?}", analyze_command(line, &Config::default()));
    }
}

/// Each program's own options (0.40.67): `-l` takes a value in usermod (a new name) and none in
/// useradd, `-b` one in useradd (a folder) and none in usermod; long options may be shortened as
/// long as they fit one option. Each line was run with Debian 13's useradd and usermod.
#[test]
fn each_program_reads_its_own_options_and_shortened_long_ones() {
    for line in [
        "useradd -lou 0 evil",
        "useradd -l -G sudo evil",
        "usermod -b -aG sudo anna",
        "usermod --append --group sudo anna",
        "useradd --non-uniq --ui 0 evil",
        "usermod -l newname -ou 0 anna",
        "useradd -b /home -ou 0 evil",
        "useradd --no-log -G sudo evil",
    ] {
        assert!(worst(line) >= Some(Severity::High), "{line}: {:?}", worst(line));
    }
    // a value is no option, in each program's own way
    for line in ["usermod -l -ou anna", "useradd -b -ou evil", "useradd --base=-ou evil"] {
        assert!(worst(line) < Some(Severity::High), "{line}: {:?}", analyze_command(line, &Config::default()));
    }
}

/// The short options of each program (`--help` of Debian 13's useradd and usermod, and useradd's
/// `-l`, which its manual names), each put before `-ou 0` and before the option that adds a group,
/// with a value when it takes one: none of them hides what follows.
#[test]
fn every_short_option_before_a_root_account_or_a_group_keeps_it_found() {
    let programs = [
        ("useradd", "bcdefgGkKpRPsuZ", "DFhlmMNorU", "-G sudo"),
        ("usermod", "cdefgGlpPRsuvVwWZ", "abhLmorU", "-aG sudo"),
    ];
    for (program, valued, plain, group) in programs {
        for option in valued.chars().map(|c| format!("-{c} x")).chain(plain.chars().map(|c| format!("-{c}"))) {
            for tail in ["-ou 0", group] {
                let line = format!("{program} {option} {tail} evil");
                assert!(worst(&line) >= Some(Severity::High), "{line}: {:?}", worst(&line));
            }
        }
    }
}
