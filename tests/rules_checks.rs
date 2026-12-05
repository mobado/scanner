//! The rule registry (src/rules.rs): the rule tables of docs/CHECKS.md, built into the program.

use scanner::rules::{self, Rule, UNHIDEABLE};

#[test]
fn ids_suffixes_and_prefixes_of_a_table_are_registered() {
    let table = "\
| `NET-REVSHELL` | **Critical** | a shell on a connection |
| `PERS-SSH-COMMAND` / `-ENV` | High/Medium | ssh settings |
| `KERN-EBPF` / `-PINNED` | Low | eBPF |
| `PERS-SSHD-*` | Medium | sshd settings |
| not a rule row |
";
    let ids: Vec<String> = rules::parse(table).into_iter().map(|r| r.id).collect();
    assert_eq!(
        ids,
        [
            "NET-REVSHELL",
            "PERS-SSH-COMMAND",
            "PERS-SSH-COMMAND-ENV",
            "PERS-SSH-ENV",
            "KERN-EBPF",
            "KERN-EBPF-PINNED",
            "KERN-PINNED",
            "PERS-SSHD-*"
        ]
    );
    let first = &rules::parse(table)[0];
    assert_eq!(first, &Rule { id: "NET-REVSHELL".into(), levels: "**Critical**".into(), serious: true });
    assert!(!rules::parse(table).iter().find(|r| r.id == "KERN-EBPF").expect("rule").serious);
}

#[test]
fn the_built_in_registry_answers_for_every_rule() {
    assert!(rules::all().len() > 200, "{}", rules::all().len());
    assert!(rules::known("NET-REVSHELL") && rules::known("PERS-SSHD-ROOT-LOGIN"));
    assert!(!rules::known("NO-SUCH-RULE"));
    assert!(rules::can_be_serious("NET-REVSHELL") && !rules::can_be_serious("INT-CLOCK"));
    // the rules that report changes to the whitelist are rules, and cannot be hidden
    for id in UNHIDEABLE {
        assert!(rules::known(id) && !rules::can_be_hidden(id), "{id}");
    }
    assert!(rules::can_be_hidden("INT-CLOCK"));
}
