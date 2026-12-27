//! Names and paths that several layers share: module names, rule ids, status words and files.
//! They live in the core so that the core never has to name the module that also uses them, and
//! each layer keeps its own name for them (`baseline::MODULE`, `scan::STOPPED`...).

/// The module name of the comparison with the baseline (`baseline::MODULE`).
pub const BASELINE: &str = "baseline";
/// The module name of the desktop checks (`modules::desktop_session::MODULE`).
pub const DESKTOP_SESSION: &str = "desktop_session";
/// The module name of the integrity checks (`modules::integrity::MODULE`).
pub const INTEGRITY: &str = "integrity";
/// The rule of findings that point to the same program (`modules::correlate::SAME_PROGRAM`).
pub const SAME_PROGRAM: &str = "CORR-SAME-PROGRAM";
/// How the baseline list marks a Debian package that the sources no longer carry
/// (`modules::persistence::packages::RETIRED`).
pub const RETIRED: &str = " (retired by Debian)";
/// Root's own alarm program (`nightly::ALERT_PROGRAM`).
pub const ALERT_PROGRAM: &str = "/etc/scanner/alert";
/// The automatic baseline (`autobaseline::DEFAULT_PATH`).
pub const AUTOMATIC_BASELINE: &str = "/var/lib/scanner/baseline.json";
/// How the reason of a module whose own process ended without a result begins (`scan::worker`).
pub const LOST: &str = "its process ended without a result";
/// How the reason of a module whose own process sent back too much begins (`scan::worker`).
pub const TOO_MUCH: &str = "sent back more than";
/// The outcome of a module that stopped with an error: a crash, its memory or output limit.
pub const FAILED: &str = "failed";
/// The outcome of a module stopped at its time limit (`scan::STOPPED`).
pub const STOPPED: &str = "stopped";
/// The outcome of a module that did not run or did not end (`scan::NOT_CHECKED`).
pub const NOT_CHECKED: &str = "not checked";
