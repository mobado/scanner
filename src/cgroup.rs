//! Which service this process runs in, as its control group says.

/// Does this control-group listing (`/proc/self/cgroup`) say that the process is in the transient
/// service of the helper's sandbox (`scanner-helper-<pid>.service`)? Only a service of the
/// system manager counts, that is, the path is exactly `/system.slice/scanner-helper-<pid>.service`:
/// only root can start a service there. Anyone can start a service of their own in their user
/// manager (`systemd-run --user --unit=scanner-helper-1 ...`, which lives under
/// `/user.slice/user-1000.slice/user@1000.service/...`), name it like ours, and start `pkexec` from
/// it; such a path must not make the helper believe that it is already sandboxed. An environment
/// variable, which anyone who starts the helper by other means can set, says nothing either.
pub fn cgroup_is_sandbox(listing: &str) -> bool {
    listing.lines().any(|line| {
        let path = line.rsplit(':').next().unwrap_or("");
        path.strip_prefix("/system.slice/scanner-helper-")
            .and_then(|rest| rest.strip_suffix(".service"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Is this process inside the helper's sandbox?
pub fn in_sandbox() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|text| cgroup_is_sandbox(&text))
}
