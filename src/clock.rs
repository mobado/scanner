//! Time stamps: parsing the times in logs and formatting the times in reports, in the local
//! time zone (`TZ`, `/etc/localtime`).

use jiff::civil::DateTime;
use jiff::fmt::temporal::Pieces;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::Timestamp;
use std::sync::OnceLock;
use std::time::SystemTime;

/// Format of time stamps in reports, nightly marks and baselines: "2026-11-29 03:12:00 +0100".
pub const STAMP: &str = "%Y-%m-%d %H:%M:%S %z";

/// Format of time stamps in the nightly summary: "2026-11-29T03:12:00.5+01:00".
pub const ISO: &str = "%Y-%m-%dT%H:%M:%S%.f%:z";

/// Format of local times without an offset, as dpkg and apt write them.
const WALL: &str = "%Y-%m-%d %H:%M:%S";

/// The local time zone, looked up once. An invalid `TZ` falls back to the system's zone.
fn zone() -> TimeZone {
    static ZONE: OnceLock<TimeZone> = OnceLock::new();
    ZONE.get_or_init(|| {
        let machine = || TimeZone::tzif("localtime", &std::fs::read("/etc/localtime").ok()?).ok();
        TimeZone::try_system().ok().or_else(machine).unwrap_or(TimeZone::UTC)
    })
    .clone()
}

pub fn now() -> Timestamp {
    Timestamp::now()
}

/// `time` as local civil time.
pub fn wall(time: Timestamp) -> DateTime {
    time.to_zoned_datetime(zone()).datetime()
}

/// `time` in the local time zone, formatted with `format` (strftime syntax).
pub fn local(time: Timestamp, format: &str) -> String {
    time.to_zoned_datetime(zone()).strftime(format).to_string()
}

/// A file or process time formatted as [`STAMP`].
pub fn stamp(time: SystemTime) -> String {
    // a file's time stamp can be set outside the range jiff accepts
    Timestamp::try_from(time).map(|t| local(t, STAMP)).unwrap_or_else(|_| "at an unknown time".into())
}

/// `time` as a `SystemTime`, the type used for file and process times.
pub fn system_time(time: Timestamp) -> Option<SystemTime> {
    SystemTime::try_from(time).ok()
}

/// Parse a time formatted as [`STAMP`].
pub fn parse_stamp(text: &str) -> Option<Timestamp> {
    Timestamp::strptime(STAMP, text).ok()
}

/// Parse an ISO 8601 time with an offset, such as "2026-11-29T03:12:00.5+01:00" (also "+0100"
/// and "Z"). Returns the instant and the local civil time it was written in.
pub fn parse_iso(text: &str) -> Option<(Timestamp, DateTime)> {
    let pieces = Pieces::parse(text).ok()?;
    let wall = pieces.date().to_datetime(pieces.time()?);
    Some((pieces.to_numeric_offset()?.to_timestamp(wall).ok()?, wall))
}

/// Parse a local time without an offset, such as "2026-11-29 03:12:00".
pub fn parse_wall(text: &str) -> Option<DateTime> {
    DateTime::strptime(WALL, text).ok()
}

/// The first instant at which the local clock showed `wall`; `None` for a time skipped by a DST change.
pub fn earliest(wall: DateTime) -> Option<SystemTime> {
    moment(wall, false)
}

/// The last such instant. The two differ during the hour that repeats when DST ends.
pub fn latest(wall: DateTime) -> Option<SystemTime> {
    moment(wall, true)
}

fn moment(wall: DateTime, last: bool) -> Option<SystemTime> {
    let found = zone().to_ambiguous_timestamp(wall);
    if matches!(found.offset(), AmbiguousOffset::Gap { .. }) {
        return None;
    }
    let time = if last { found.later() } else { found.earlier() };
    time.ok().and_then(system_time)
}
