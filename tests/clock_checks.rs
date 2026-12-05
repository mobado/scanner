//! Times are parsed and formatted the way the logs, the reports and the nightly summary use them.
//!
//! A single test only: the time zone is looked up once per process, so it is set before that.

use scanner::clock::{self, earliest, latest, parse_iso, parse_stamp, parse_wall, system_time};
use scanner::nightly::Summary;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn times_are_read_and_written_in_the_local_time_zone() {
    // Central European Time spelled out, so that no time zone files are needed
    std::env::set_var("TZ", "CET-1CEST,M3.5.0,M10.5.0/3");

    // as reports, marks and baselines write them, in winter and summer
    assert_eq!(clock::stamp(at(1_795_942_800)), "2026-11-29 10:00:00 +0100");
    assert_eq!(clock::stamp(at(1_782_864_000)), "2026-07-01 02:00:00 +0200");
    assert_eq!(parse_stamp("2026-11-29 10:00:00 +0100").and_then(system_time), Some(at(1_795_942_800)));
    assert_eq!(parse_stamp("2026-11-29 10:00:00"), None);
    // a file's time stamp can be set outside the supported range
    assert_eq!(clock::stamp(at(1_000_000_000_000)), "at an unknown time");

    // as logs write them: the instant, and the local time shown there
    for (text, moment, shown) in [
        ("2026-11-29T10:00:00+01:00", 1_795_942_800, "2026-11-29T10:00:00"),
        ("2026-11-29T10:00:00.123456+0100", 1_795_942_800, "2026-11-29T10:00:00.123456"),
        ("2026-11-29T09:00:00Z", 1_795_942_800, "2026-11-29T09:00:00"),
        ("2026-11-29T03:30:00-05:30", 1_795_942_800, "2026-11-29T03:30:00"),
    ] {
        let (time, wall) = parse_iso(text).expect(text);
        assert_eq!((time.as_second(), wall.to_string().as_str()), (moment, shown), "{text}");
    }
    for text in ["2026-11-29", "2026-11-29T10:00:00", "Nov 29 10:00:00", "2026-13-01T10:00:00+01:00", "?", ""] {
        assert!(parse_iso(text).is_none(), "{text}");
    }

    // a local time without an offset: occurs once, twice (DST ends) or never (DST begins)
    let wall = |text| parse_wall(text).expect(text);
    let once = wall("2026-11-29 10:00:00");
    assert_eq!((earliest(once), latest(once)), (Some(at(1_795_942_800)), Some(at(1_795_942_800))));
    let twice = wall("2026-10-25 02:30:00");
    assert_eq!((earliest(twice), latest(twice)), (Some(at(1_792_888_200)), Some(at(1_792_891_800))));
    let never = wall("2026-03-29 02:30:00");
    assert_eq!((earliest(never), latest(never)), (None, None));

    // the nightly summary, also one written by an earlier version
    let summary = Summary { time: "2026-11-29T03:12:00.123456789+01:00".into(), ..Summary::default() };
    assert_eq!(summary.when(), "29 Nov 03:12");
    let first_week = Summary { time: "2026-12-05T23:05:00+01:00".into(), ..Summary::default() };
    assert_eq!(first_week.when(), "5 Dec 23:05");
    assert_eq!(Summary { time: "yesterday".into(), ..Summary::default() }.when(), "at an unknown time");
    // stale after three whole days, not before
    let later = |hours: u64| {
        parse_iso("2026-11-29T03:12:00+01:00").expect("time").0 + jiff::SignedDuration::from_hours(hours as i64)
    };
    let summary = Summary { time: "2026-11-29T03:12:00+01:00".into(), ..Summary::default() };
    assert!(!summary.is_stale(later(71)) && summary.is_stale(later(72)));
    let iso = clock::local(later(0), clock::ISO);
    assert_eq!(iso, "2026-11-29T03:12:00+01:00");
}
