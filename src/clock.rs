//! Clock times: those the logs hold and those the reports write, in the machine's own time
//! zone (`TZ`, `/etc/localtime`).

use jiff::civil::DateTime;
use jiff::fmt::temporal::Pieces;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::Timestamp;
use std::sync::OnceLock;
use std::time::SystemTime;

/// "2026-11-29 03:12:00 +0100", as reports, nightly marks and baselines write a time.
pub const STAMP: &str = "%Y-%m-%d %H:%M:%S %z";

/// "2026-11-29T03:12:00.5+01:00", as the nightly summary does.
pub const ISO: &str = "%Y-%m-%dT%H:%M:%S%.f%:z";

/// The same without the offset, as dpkg and apt write a time.
const WALL: &str = "%Y-%m-%d %H:%M:%S";

/// The local time zone, looked up once. A `TZ` that means nothing leaves the machine's own.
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

/// What the clock on the wall showed at `time`.
pub fn wall(time: Timestamp) -> DateTime {
    time.to_zoned_datetime(zone()).datetime()
}

/// `time` in the local time zone, written as `format` says (strftime).
pub fn local(time: Timestamp, format: &str) -> String {
    time.to_zoned_datetime(zone()).strftime(format).to_string()
}

/// A file's or a process's time as a [`STAMP`].
pub fn stamp(time: SystemTime) -> String {
    // a file can be given a time outside the calendar
    Timestamp::try_from(time).map(|t| local(t, STAMP)).unwrap_or_else(|_| "at an unknown time".into())
}

/// The same moment as files and processes count it.
pub fn system_time(time: Timestamp) -> Option<SystemTime> {
    SystemTime::try_from(time).ok()
}

/// Read a [`STAMP`].
pub fn parse_stamp(text: &str) -> Option<Timestamp> {
    Timestamp::strptime(STAMP, text).ok()
}

/// An ISO time that says its offset, such as "2026-11-29T03:12:00.5+01:00" (also "+0100" and
/// "Z"): the moment, and what the clock showed where it was written.
pub fn parse_iso(text: &str) -> Option<(Timestamp, DateTime)> {
    let pieces = Pieces::parse(text).ok()?;
    let wall = pieces.date().to_datetime(pieces.time()?);
    Some((pieces.to_numeric_offset()?.to_timestamp(wall).ok()?, wall))
}

/// "2026-11-29 03:12:00", a clock time that does not say its offset.
pub fn parse_wall(text: &str) -> Option<DateTime> {
    DateTime::strptime(WALL, text).ok()
}

/// The first moment the local clock showed `wall`. None for a time it skipped.
pub fn earliest(wall: DateTime) -> Option<SystemTime> {
    moment(wall, false)
}

/// The last one: the two differ in the hour that is repeated when summer time ends.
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
