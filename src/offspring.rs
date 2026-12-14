//! Every process a tool started, wherever it went. A process can leave its tool's process group
//! (`setsid`, `setpgid`; coreutils' `timeout` does) and lose its parent. The scanner therefore
//! adopts such orphans (`PR_SET_CHILD_SUBREAPER`: they become its children instead of init's), so
//! that at a tool's time limit it can find and stop all of them. They are signalled through a
//! pidfd, which stays bound to one process: a process id can be reused as soon as its process has
//! exited, and the scanner runs as root.

use rustix::process::{
    getpgrp, getpid, pidfd_open, pidfd_send_signal, set_child_subreaper, waitpid, Pid, PidfdFlags, Signal, WaitOptions,
};
use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, Once};

/// The environment variable that marks which run of a tool a process belongs to.
const RUN_MARK: &str = "SCANNER_TOOL_RUN";

/// The tools running now; their owners reap them.
static RUNNING: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

fn running() -> MutexGuard<'static, BTreeSet<u32>> {
    RUNNING.lock().unwrap_or_else(|broken| broken.into_inner())
}

/// One run of a tool.
pub struct Run {
    pid: u32,
    mark: String,
}

/// Start a tool in its own process group (which the caller has requested), marked so that the
/// processes it starts can be recognised.
pub fn start(command: &mut Command) -> std::io::Result<(Child, Run)> {
    static ADOPT: Once = Once::new();
    static COUNT: AtomicU64 = AtomicU64::new(0);
    ADOPT.call_once(|| {
        // without it, orphans go to init; the group and the mark still find most of them
        let _ = set_child_subreaper(Some(getpid()));
    });
    let mark = format!("{}.{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    command.env(RUN_MARK, &mark);
    // held while starting, so the new tool is not mistaken for an orphan
    let mut running = running();
    let child = command.spawn()?;
    running.insert(child.id());
    let pid = child.id();
    Ok((child, Run { pid, mark }))
}

#[derive(Clone, Copy)]
struct Process {
    pid: u32,
    parent: u32,
    group: u32,
    zombie: bool,
    /// Start time in clock ticks since boot: together with the process id, it identifies the process.
    start: u64,
}

fn process(pid: u32) -> Option<Process> {
    // proc-unchecked: the scanner's own children, found by their parent id, not listed processes
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // "pid (name) state parent group ... start ...", where the name may contain anything
    let mut rest = stat.get(stat.rfind(')')? + 1..)?.split_whitespace();
    let state = rest.next()?;
    let (parent, group) = (rest.next()?.parse().ok()?, rest.next()?.parse().ok()?);
    // the 22nd field; the group was the 5th
    let start = rest.nth(16)?.parse().ok()?;
    Some(Process { pid, parent, group, zombie: state == "Z", start })
}

fn processes() -> Vec<Process> {
    // proc-unchecked: the list of ids only; each child is read by the functions above
    let Ok(listing) = std::fs::read_dir("/proc") else { return Vec::new() };
    listing.filter_map(|e| process(e.ok()?.file_name().to_str()?.parse().ok()?)).collect()
}

/// Is this process one the scanner started, or a descendant of one, right now?
fn descends(mut pid: u32) -> bool {
    let me = std::process::id();
    for _ in 0..64 {
        let Some(parent) = process(pid).map(|p| p.parent) else { return false };
        if parent == me {
            return true;
        }
        if parent <= 1 {
            return false;
        }
        pid = parent;
    }
    false
}

fn mark_of(pid: u32) -> Option<String> {
    // proc-unchecked: the scanner's own children, found by their parent id, not listed processes
    let environment = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    environment
        .split(|b| *b == 0)
        .find_map(|v| String::from_utf8_lossy(v).strip_prefix(RUN_MARK)?.strip_prefix('=').map(str::to_string))
}

/// Is `p` an orphan the scanner adopted? Its own children share its process group (a tool, which
/// has its own group, is listed as running); an orphan that left a tool's group does not.
fn adopted(p: &Process, tools: &BTreeSet<u32>) -> bool {
    let me = getpid().as_raw_nonzero().get() as u32;
    let my_group = getpgrp().as_raw_nonzero().get() as u32;
    p.parent == me && p.group != my_group && !tools.contains(&p.pid)
}

impl Run {
    /// The living processes of this run: the tool and its descendants, its process group, anything
    /// carrying its mark, and orphans without another run's mark.
    fn alive(&self) -> Vec<Process> {
        let tools = running();
        let all = processes();
        let me = std::process::id();
        let mut found: BTreeSet<u32> = all
            .iter()
            .filter(|p| p.pid != me && p.pid > 1)
            .filter(|p| {
                p.pid == self.pid
                    || p.group == self.pid
                    || match mark_of(p.pid) {
                        Some(mark) => mark == self.mark,
                        // a process that discarded its environment
                        None => adopted(p, &tools),
                    }
            })
            .map(|p| p.pid)
            .collect();
        loop {
            let more: Vec<u32> = all
                .iter()
                .filter(|p| p.pid != me && found.contains(&p.parent) && !found.contains(&p.pid))
                .map(|p| p.pid)
                .collect();
            if more.is_empty() {
                break;
            }
            found.extend(more);
        }
        all.into_iter().filter(|p| !p.zombie && found.contains(&p.pid)).collect()
    }

    /// A pidfd on the process `seen`, if it is still that process and still belongs to this run:
    /// the process id may have been reused meanwhile.
    fn hold(&self, seen: &Process) -> Option<OwnedFd> {
        let handle = pidfd_open(Pid::from_raw(i32::try_from(seen.pid).ok()?)?, PidfdFlags::empty()).ok()?;
        // read after the pidfd was opened: the same start time means the pidfd is on the process seen
        let now = process(seen.pid)?;
        if now.start != seen.start || now.zombie {
            return None;
        }
        // ours by its mark, or by descending from the scanner (a reused group id is neither)
        (mark_of(seen.pid).is_some_and(|mark| mark == self.mark) || descends(seen.pid)).then_some(handle)
    }

    /// Stop every process of this run.
    pub fn stop(&self) {
        // repeated, for processes started while the others were being stopped
        for _ in 0..5 {
            let alive: Vec<OwnedFd> = self.alive().iter().filter_map(|p| self.hold(p)).collect();
            if alive.is_empty() {
                return;
            }
            // first freeze all of them, so none starts another process meanwhile
            for process in &alive {
                let _ = pidfd_send_signal(process, Signal::STOP);
            }
            for process in &alive {
                let _ = pidfd_send_signal(process, Signal::KILL);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Stop every tool that is running now, and everything they started (the helper's time is up, or
/// the window that asked has gone).
pub fn stop_all() {
    let pids: Vec<u32> = running().iter().copied().collect();
    for pid in pids {
        if let Some(mark) = mark_of(pid) {
            Run { pid, mark }.stop();
        }
    }
}

impl Drop for Run {
    /// The tool is finished: reap the orphans that have exited.
    fn drop(&mut self) {
        let mut tools = running();
        tools.remove(&self.pid);
        for p in processes().iter().filter(|p| p.zombie && adopted(p, &tools)) {
            if let Some(pid) = i32::try_from(p.pid).ok().and_then(Pid::from_raw) {
                let _ = waitpid(Some(pid), WaitOptions::NOHANG);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_very_process_that_was_seen_is_held() {
        #[allow(clippy::disallowed_methods)] // a test starts a child of its own
        let mut command = Command::new("sleep");
        command.arg("60");
        let (mut child, run) = start(&mut command).expect("start");
        let seen = process(child.id()).expect("stat");
        assert!(seen.start > 0 && seen.parent == std::process::id());
        assert!(run.hold(&seen).is_some());
        // the same process id, but not the process seen: a later process that reused it
        assert!(run.hold(&Process { start: seen.start - 1, ..seen }).is_none());
        // a process unrelated to the run, whatever a list said about it
        let first = process(1).expect("init");
        assert!(run.hold(&first).is_none());
        run.stop();
        assert!(!child.wait().expect("wait").success(), "stopped");
        assert!(run.hold(&seen).is_none(), "gone");
    }
}
