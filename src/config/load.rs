//! Where the whitelist is, whether it can be trusted, and reading it.

use super::*;

/// The system-wide whitelist, also used by the nightly timer.
pub const SYSTEM_WHITELIST: &str = "/etc/scanner/whitelist.toml";

/// The personal whitelist: `~/.config/scanner/whitelist.toml` of the user who started the program
/// (also through sudo, found via `SUDO_USER`).
pub fn user_whitelist_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("SUDO_USER")
        .ok()
        .and_then(|u| {
            crate::procinfo::read_accounts(&crate::sys::SysRoot::live())
                .into_iter()
                .find(|a| a.name == u)
                .map(|a| a.home)
        })
        .or_else(|| std::env::var("HOME").ok())?;
    Some(std::path::Path::new(&home).join(".config/scanner/whitelist.toml"))
}

/// Why someone other than root can change a whitelist file. Root must not use such a file: it
/// decides which findings are hidden.
pub fn untrusted(path: &Path) -> Option<String> {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let why = crate::trust::follow(&full).err()?;
    let advice = if full == Path::new(SYSTEM_WHITELIST) {
        format!("Check what it says, then give it back to root: sudo chown root:root {SYSTEM_WHITELIST} && sudo chmod 0644 {SYSTEM_WHITELIST}")
    } else {
        format!(
            "To use it as root, check what it says, then install it: sudo install -m 0644 {} {SYSTEM_WHITELIST}",
            crate::modules::common::shq(&full.display().to_string())
        )
    };
    Some(format!(
        "The whitelist {} was not used, because {why} and another program could use it to hide findings. {advice}",
        full.display()
    ))
}

/// Why this process must not use a whitelist. Who can change it only matters when running as root.
pub fn distrust(path: &Path) -> Option<String> {
    if crate::sys::is_root() {
        untrusted(path)
    } else {
        None
    }
}

/// Load a whitelist for a scan; as root, only one that nobody but root can change.
pub fn load_whitelist(path: &Path) -> Result<Config, ScanError> {
    load_whitelist_checked(path).map(|(cfg, _)| cfg)
}

/// [`load_whitelist`], with the warnings about the file (see [`Config::load_checked`]).
pub fn load_whitelist_checked(path: &Path) -> Result<(Config, Vec<String>), ScanError> {
    match distrust(path) {
        Some(why) => Err(ScanError::Config(why)),
        None => Config::load_checked(path),
    }
}

/// The whitelist to use when none is given: the system one, otherwise the personal one.
pub fn default_whitelist_path() -> Option<std::path::PathBuf> {
    let sys = std::path::PathBuf::from(SYSTEM_WHITELIST);
    if sys.exists() {
        return Some(sys);
    }
    // checked without touching a file system the user mounted over their folder
    user_whitelist_path().filter(|p| crate::sys::SysRoot::live().exists(p))
}
