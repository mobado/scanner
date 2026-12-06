//! Which addresses are "the internet": private, shared, reserved and carrier ranges are not, and an
//! address that carries an IPv4 one is as public as that one. The ranges for documentation count as
//! public on purpose (the tests and the offline lab use them as the internet).

use scanner::modules::net_proc::exposure;
use scanner::modules::netwatch::is_public;
use std::net::IpAddr;

fn public(address: &str) -> bool {
    is_public(&address.parse::<IpAddr>().unwrap_or_else(|e| panic!("{address}: {e}")))
}

#[test]
fn ipv4_ranges_that_are_not_the_internet() {
    for address in [
        // this network, loopback, private, link-local
        "0.0.0.0",
        "0.1.2.3",
        "0.255.255.255",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "169.254.0.1",
        "169.254.169.254",
        // carrier-grade NAT (Tailscale and others), protocol assignments (DS-Lite), benchmarking (fake-ip proxies)
        "100.64.0.1",
        "100.127.255.255",
        "192.0.0.1",
        "192.0.0.255",
        "198.18.0.1",
        "198.19.255.255",
        // multicast, reserved, broadcast
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.254",
        "255.255.255.255",
    ] {
        assert!(!public(address), "{address} is not the internet");
    }
}

#[test]
fn ipv4_ranges_next_to_them_are_the_internet() {
    for address in [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "126.255.255.255",
        "128.0.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "191.255.255.255",
        "192.0.1.1",
        "192.167.255.255",
        "192.169.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "223.255.255.255",
        // documentation ranges: public here, on purpose
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.9",
    ] {
        assert!(public(address), "{address} is the internet");
    }
}

#[test]
fn ipv6_ranges_that_are_not_the_internet() {
    for address in [
        "::",
        "::1",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "feff::1",
        "fc00::1",
        "fd12:3456::1",
        "fdff::1",
        "ff02::1",
        "ff05::2",
        // an IPv4 address inside: mapped, compatible, NAT64 and 6to4 of a private address
        "::ffff:192.168.1.1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::192.168.1.1",
        "64:ff9b::c0a8:101",
        "64:ff9b::a00:1",
        "2002:c0a8:101::1",
        "2002:a00:1::1",
    ] {
        assert!(!public(address), "{address} is not the internet");
    }
}

#[test]
fn ipv6_ranges_next_to_them_are_the_internet() {
    for address in [
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "2a00:1450:4001::200e",
        "fe00::1",
        "fbff::1",
        "fe7f::1",
        "100::1",
        // an IPv4 address inside, public
        "::ffff:8.8.8.8",
        "::8.8.8.8",
        "64:ff9b::808:808",
        "2002:808:808::1",
        // documentation: public here, on purpose
        "2001:db8::1",
    ] {
        assert!(public(address), "{address} is the internet");
    }
}

#[test]
fn how_far_a_listening_socket_reaches_follows_the_same_ranges() {
    let at = |address: &str| exposure(&address.parse().expect("ip"));
    assert_eq!(at("0.0.0.0"), "every network this computer is on");
    assert_eq!(at("::"), "every network this computer is on");
    assert_eq!(at("127.0.0.1"), "only this computer");
    assert_eq!(at("::1"), "only this computer");
    assert_eq!(at("::ffff:127.0.0.1"), "only this computer");
    for address in ["192.168.1.5", "10.1.2.3", "100.64.0.9", "198.18.0.2", "fe80::1", "fd00::5", "::ffff:192.168.1.5"] {
        assert_eq!(at(address), "the network of that address", "{address}");
    }
    for address in ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
        assert_eq!(at(address), "the internet, through that address", "{address}");
    }
}
