//! An established connection that `ss` shows and `/proc/net/tcp` does not.

use scanner::modules::net_proc::{
    connections_missing_from_proc, parse_proc_net, parse_ss_established, stays_hidden, Proto,
};
use std::time::Duration;

const SS: &str = "ESTAB 0 0 192.168.1.5:41000 203.0.113.9:4444 ino:7001 sk:1\n\
ESTAB 0 0 [2001:db8::5]:41002 [2001:db8::9]:443 ino:7002 sk:2\n\
ESTAB 0 0 192.168.1.5:41003 203.0.113.9:80 sk:3\n\
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* ino:1\n";

fn proc_tcp(inodes: &[u64]) -> Vec<scanner::modules::net_proc::SocketEntry> {
    let rows: String = inodes
        .iter()
        .enumerate()
        .map(|(n, i)| {
            format!("   {n}: 0501A8C0:A028 090071CB:115C 01 00000000:00000000 00:00000000 00000000  1000 0 {i} 1 0 100 0 0 10 0\n")
        })
        .collect();
    parse_proc_net(&format!("header\n{rows}"), Proto::Tcp).0
}

#[test]
fn a_connection_ss_shows_and_proc_does_not_is_found() {
    let ss = parse_ss_established(SS);
    assert_eq!(ss.len(), 2, "no inode, no match; a listener is not a connection: {ss:?}");
    let visible = proc_tcp(&[7001]);
    assert_eq!(visible.len(), 1, "fixture");
    let missing = connections_missing_from_proc(&ss, &visible);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing.iter().next().map(|c| c.inode), Some(7002));
    assert!(connections_missing_from_proc(&ss, &proc_tcp(&[7001, 7002])).is_empty());
}

#[test]
fn the_state_word_may_follow_the_protocol_column() {
    let ss = parse_ss_established("tcp ESTAB 0 0 10.0.0.2:1 10.0.0.3:2 ino:9 sk:1\n");
    assert_eq!(ss.len(), 1);
}

#[test]
fn a_connection_that_comes_and_goes_is_not_reported() {
    let ss = parse_ss_established(SS);
    let mut looks = vec![Some(ss.clone()), Some(Default::default()), Some(ss)].into_iter();
    let (hidden, passing) = stays_hidden(Duration::ZERO, || looks.next().flatten()).expect("looks");
    assert!(hidden.is_empty());
    assert_eq!(passing, 2);
}
