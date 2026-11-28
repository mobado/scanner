//! Everything a tool started, wherever it went. A process can leave its tool's process group
//! (`setsid`, `setpgid`; coreutils' `timeout` does) and lose its parent. The scanner therefore
//! takes in such orphans (`PR_SET_CHILD_SUBREAPER`: they become its children instead of init's),
//! so that at a tool's time limit it can find and stop every one of them.

use rustix::process::{getpgrp, getpid, kill_process, set_child_subreaper, waitpid, Pid, Signal, WaitOptions};
use std::collections::BTreeSet;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, Once};

/// The environment variable that says which run of a tool a process belongs to.
const RUN_MARK: &str = "SCANNER_TOOL_RUN";

/// The tools running now: their owners collect them.
static RUNNING: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

fn running() -> MutexGuard<'static, BTreeSet<u32>> {
    RUNNING.lock().unwrap_or_else(|broken| broken.into_inner())
}

/// One run of a tool.
pub struct Run {
    pid: u32,
    mark: String,
}

/// Start a tool in a process group of its own (which the caller has asked for), marked so that
/// what it starts can be known.
pub fn start(command: &mut Command) -> std::io::Result<(Child, Run)> {
    static ADOPT: Once = Once::new();
    static COUNT: AtomicU64 = AtomicU64::new(0);
    ADOPT.call_once(|| {
        // without it, orphans go to init: the group and the mark still find most
        let _ = set_child_subreaper(Some(getpid()));
    });
    let mark = format!("{}.{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    command.env(RUN_MARK, &mark);
    // held while starting, so nobody takes the new tool for an orphan
    let mut running = running();
    let child = command.spawn()?;
    running.insert(child.id());
    let pid = child.id();
    Ok((child, Run { pid, mark }))
}

struct Process {
    pid: u32,
    parent: u32,
    group: u32,
    zombie: bool,
}

fn processes() -> Vec<Process> {
    let Ok(listing) = std::fs::read_dir("/proc") else { return Vec::new() };
    listing
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // "pid (name) state parent group …", where the name may hold anything
            let mut rest = stat.get(stat.rfind(')')? + 1..)?.split_whitespace();
            let state = rest.next()?;
            Some(Process { pid, parent: rest.next()?.parse().ok()?, group: rest.next()?.parse().ok()?, zombie: state == "Z" })
        })
        .collect()
}

fn mark_of(pid: u32) -> Option<String> {
    let environment = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    environment.split(|b| *b == 0).find_map(|v| String::from_utf8_lossy(v).strip_prefix(RUN_MARK)?.strip_prefix('=').map(str::to_string))
}

/// Is `p` an orphan the scanner took in? Its own children share its process group (a tool,
/// which has its own, is listed as running); an orphan that left a tool's group does not.
fn adopted(p: &Process, tools: &BTreeSet<u32>) -> bool {
    let me = getpid().as_raw_nonzero().get() as u32;
    let my_group = getpgrp().as_raw_nonzero().get() as u32;
    p.parent == me && p.group != my_group && !tools.contains(&p.pid)
}

impl Run {
    /// The processes of this run that are alive: the tool and what descends from it, its process
    /// group, whatever carries its mark, and orphans without another run's mark.
    fn alive(&self) -> BTreeSet<u32> {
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
                        // one that threw its environment away
                        None => adopted(p, &tools),
                    }
            })
            .map(|p| p.pid)
            .collect();
        loop {
            let more: Vec<u32> = all.iter().filter(|p| p.pid != me && found.contains(&p.parent) && !found.contains(&p.pid)).map(|p| p.pid).collect();
            if more.is_empty() {
                break;
            }
            found.extend(more);
        }
        found.retain(|pid| all.iter().any(|p| p.pid == *pid && !p.zombie));
        found
    }

    /// Stop every process of this run.
    pub fn stop(&self) {
        // again, for what was started while the others were stopped
        for _ in 0..5 {
            let alive: Vec<Pid> = self.alive().into_iter().filter_map(|pid| Pid::from_raw(i32::try_from(pid).ok()?)).collect();
            if alive.is_empty() {
                return;
            }
            // first all held still, so none starts another meanwhile
            for pid in &alive {
                let _ = kill_process(*pid, Signal::STOP);
            }
            for pid in &alive {
                let _ = kill_process(*pid, Signal::KILL);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

impl Drop for Run {
    /// The tool is done with: collect the orphans that have ended.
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
