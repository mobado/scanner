//! The nightly run keeps a mark while it scans and removes it once the report is written. A mark
//! that is still there at the next run means that one did not finish: it was stopped by its time
//! limit, crashed, or the computer went down.

use crate::sys::SysRoot;
use std::io;
use std::path::Path;

/// Leave this run's mark at `mark`. Gives when the earlier run started, if its mark was there.
pub fn begin(mark: &Path) -> io::Result<Option<String>> {
    let mark = std::path::absolute(mark)?;
    let earlier = match SysRoot::live().read_string(&mark) {
        Ok(text) => Some(text.lines().next().unwrap_or("").chars().take(80).collect()),
        Err(e) if e.is_not_found() => None,
        // a mark that cannot be read is still a mark
        Err(_) if mark.exists() => Some("at an unknown time".to_string()),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S %z");
    crate::saving::save(&mark, format!("{now}\n").as_bytes())?;
    Ok(earlier)
}

/// The report is written: remove this run's mark.
pub fn finish(mark: &Path) -> io::Result<()> {
    match std::fs::remove_file(mark) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
