//! The time the module that runs on this thread has left (see `scan::run_scan`). Heavy work asks
//! [`passed`] and stops early when the time is up: folder walks, the lines of what is read, the loops
//! over processes and the programs a module starts. The deadline is the thread's own, so the
//! external tools (debsums, Lynis), which run beside the modules in a thread of their own with their
//! own limits, are not stopped by it.

use std::cell::Cell;
use std::time::{Duration, Instant};

thread_local! {
    static UNTIL: Cell<Option<Instant>> = const { Cell::new(None) };
    static REACHED: Cell<bool> = const { Cell::new(false) };
}

/// Set the deadline of the work on this thread (`None`: no limit), and forget whether the last one
/// was reached.
pub fn set(until: Option<Instant>) {
    UNTIL.set(until);
    REACHED.set(false);
}

/// Is the time up? Remembered, so that [`reached`] can say afterwards that work was cut short.
pub fn passed() -> bool {
    let passed = UNTIL.get().is_some_and(|until| Instant::now() >= until);
    if passed {
        REACHED.set(true);
    }
    passed
}

/// The time left, if there is a deadline.
pub fn left() -> Option<Duration> {
    UNTIL.get().map(|until| until.saturating_duration_since(Instant::now()))
}

/// Did some work on this thread stop because the deadline had passed, since it was set?
pub fn reached() -> bool {
    REACHED.get()
}
