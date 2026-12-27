//! Sockets without an owner are confirmed before they are reported: on the running system the
//! processes are read before the socket tables, and a socket opened in between looked as if no
//! process held it (a High finding at the first look in 0.40.69). The looks compare what a socket is
//! (protocol, address, port), not only its inode.

use scanner::modules::net_proc::orphans::{by_identity, confirm, Confirmed, LOOKS};
use std::collections::BTreeMap;
use std::time::Duration;

type Key = (&'static str, &'static str, u16);
const SSH: Key = ("tcp", "0.0.0.0", 22);
const HIDDEN: Key = ("tcp", "0.0.0.0", 4444);

/// The looks a test gives, one map per look after the scan's own.
fn looks(maps: Vec<Vec<(Key, Option<u32>)>>) -> impl FnMut() -> Option<BTreeMap<Key, Option<u32>>> {
    let mut maps = maps.into_iter();
    move || maps.next().map(by_identity)
}

#[test]
fn an_owner_that_turns_up_in_a_later_look_is_judged_with_it() {
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![(SSH, Some(812))]]));
    assert_eq!(got, Confirmed { unowned: vec![], owned: vec![(SSH, 812)], gone: 0 });
    // also only in the last look
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![(SSH, None)], vec![(SSH, Some(812))]]));
    assert_eq!(got.owned, vec![(SSH, 812)]);
}

#[test]
fn a_socket_closed_in_the_meantime_is_left_out() {
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![]]));
    assert_eq!(got, Confirmed { unowned: vec![], owned: vec![], gone: 1 });
}

#[test]
fn a_socket_without_an_owner_in_every_look_is_reported() {
    assert_eq!(LOOKS, 3);
    let calls = std::cell::Cell::new(0);
    let got = confirm(vec![HIDDEN], Duration::ZERO, || {
        calls.set(calls.get() + 1);
        Some(by_identity([(HIDDEN, None::<u32>), (SSH, Some(812))]))
    });
    assert_eq!(got.unowned, vec![HIDDEN]);
    assert_eq!(calls.get(), LOOKS - 1, "the scan's own reading is the first look");
}

#[test]
fn a_port_whose_socket_is_replaced_stays_without_an_owner() {
    // the hidden process closes its socket and opens another on the same port: another inode, the
    // same protocol, address and port; and one owned socket beside it does not hide it
    let mut inode = 100u64;
    let got = confirm(vec![HIDDEN], Duration::ZERO, || {
        inode += 1;
        let sockets = [((HIDDEN, inode), None), ((HIDDEN, inode + 1000), Some(900u32))];
        Some(by_identity(sockets.into_iter().map(|((key, _), owner)| (key, owner))))
    });
    assert_eq!(got.unowned, vec![HIDDEN]);
    assert!(got.owned.is_empty());
}

#[test]
fn a_look_that_fails_leaves_the_socket_reported_as_before() {
    let got = confirm(vec![HIDDEN], Duration::ZERO, || None::<BTreeMap<Key, Option<u32>>>);
    assert_eq!(got.unowned, vec![HIDDEN]);
}
