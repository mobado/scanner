//! What a check needs to run: the system it looks at, the settings, and what was read once for all.

use crate::config::Config;
use crate::procinfo::{Account, ProcInfo};
use crate::sys::SysRoot;

/// What a module needs to run.
pub struct ScanCtx<'a> {
    pub sys: &'a SysRoot,
    pub cfg: &'a Config,
    /// Walk the whole PID range to find hidden processes (slower).
    pub deep_pid_scan: bool,
    /// How long to listen for requests to the password wallet (0 = not at all).
    pub wallet_watch_secs: u64,
    /// Is the scanner running as root (or against a test root, where everything is readable)?
    pub privileged: bool,
    /// Processes read once and shared between the modules.
    pub processes: &'a [ProcInfo],
    /// The accounts of /etc/passwd, read once.
    pub accounts: Vec<Account>,
}
