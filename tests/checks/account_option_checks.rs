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
