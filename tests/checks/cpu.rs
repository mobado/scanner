//! The processor time of the thread a test runs on. A test of how long a piece of work takes
//! measures this, not the clock on the wall: the wall clock also counts the time other programs had
//! the processor (the other tests, a build, the lab's machines), and a test that compares it with a
//! limit fails on a busy computer. The modules of a scan in these tests run on the test's thread.

use std::time::Duration;

/// The processor time this thread has used so far.
pub fn thread_cpu() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Duration::new(t.tv_sec.unsigned_abs(), t.tv_nsec.unsigned_abs() as u32)
}

/// The processor time of every process this one has started and waited for, theirs included. Of the
/// whole process: a test that uses it runs [`in_a_process_of_its_own`].
pub fn children_cpu() -> Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("/proc/self/stat");
    // after the name in parentheses; cutime and cstime are the 16th and 17th field of the line
    let after = stat.rsplit_once(')').expect("a name").1;
    let ticks: u64 = after.split_whitespace().skip(13).take(2).map(|n| n.parse::<u64>().expect("ticks")).sum();
    // Linux counts them in hundredths of a second, whatever the kernel's own clock
    Duration::from_millis(ticks * 10)
}

/// What `work` costs in processor time of this thread, and what it gives back.
pub fn cpu_of<T>(work: impl FnOnce() -> T) -> (Duration, T) {
    let before = thread_cpu();
    let out = work();
    (thread_cpu().saturating_sub(before), out)
}

/// The least processor time `work` takes in three runs: one run may be slowed by what happens
/// around it (another thread's memory, the processor's clock), the least of three hardly.
pub fn best_of_three<T>(work: impl Fn() -> T) -> Duration {
    (0..3).map(|_| cpu_of(&work).0).min().unwrap_or_default()
}

/// Whether work that took `small` for some size and `large` for twice that size grows about as the
/// size does: twice as much is about twice the time for a piece of work in linear time, four times
/// for one in square time. False when it more than triples. Times under 50 ms for the larger size
/// are too small to tell apart, and count as linear.
pub fn grows_linearly(small: Duration, large: Duration) -> bool {
    large < Duration::from_millis(50) || large < small * 3
}

/// The processor time of `half` and of `whole` (the same work, twice as much of it), each the least of
/// three runs; measured again as [`by_turns`] says when it seems to grow too fast.
pub fn least_of<T>(half: impl Fn() -> T, whole: impl Fn() -> T) -> (Duration, Duration) {
    by_turns((best_of_three(&half), best_of_three(&whole)), || cpu_of(&half).0, || cpu_of(&whole).0)
}

/// The times of half the work and of all of it. When they look like more than in proportion, both are
/// measured six times more, one right after the other, and the pair with the median growth counts: a
/// busy computer slows a thread's own time too (shared memory and cache, a lower clock), for seconds
/// at a time, and so mostly both of a pair. Work in square time is at four times in most pairs, too.
pub fn by_turns(
    first: (Duration, Duration),
    mut half: impl FnMut() -> Duration,
    mut whole: impl FnMut() -> Duration,
) -> (Duration, Duration) {
    if grows_linearly(first.0, first.1) {
        return first;
    }
    let mut pairs = vec![first];
    pairs.extend((0..6).map(|_| (half(), whole())));
    let growth = |(small, large): &(Duration, Duration)| large.as_secs_f64() / small.as_secs_f64().max(1e-9);
    pairs.sort_by(|a, b| growth(a).total_cmp(&growth(b)));
    pairs[pairs.len() / 2]
}

/// A computer that slows down for some of the measurements, and work in square time on the same one.
#[test]
fn a_slow_moment_is_no_square_time_and_square_time_is_found_in_slow_moments() {
    let judged = |growth: f64| {
        let speeds = [1.0, 1.0, 1.0, 1.9, 1.9, 1.9, 1.9, 1.0, 1.0, 1.0, 1.7, 1.7];
        let turn = std::cell::Cell::new(0);
        let run = |work: f64| {
            turn.set(turn.get() + 1);
            Duration::from_secs_f64(work * speeds[turn.get() - 1])
        };
        let first = (Duration::from_secs(1), Duration::from_secs_f64(growth * 1.9));
        let (small, large) = by_turns(first, || run(1.0), || run(growth));
        grows_linearly(small, large)
    };
    assert!(judged(2.0), "in proportion, measured in slow moments");
    assert!(!judged(4.0), "square time, measured in slow moments");
}

/// Run the test named `test` in a process of its own and say whether this is that process. A
/// test that measures the most memory the process has held (`VmHWM`) measures every test that
/// runs beside it in the same process; alone in a process it measures itself. In the first
/// process this runs the test binary again with only that test, and fails if it fails there.
#[allow(clippy::disallowed_methods)] // the test binary itself, started again
pub fn in_a_process_of_its_own(test: &str) -> bool {
    const ALONE: &str = "SCANNER_TEST_ALONE";
    if std::env::var(ALONE).is_ok_and(|t| t == test) {
        return true;
    }
    let done = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--test-threads=1"])
        .env(ALONE, test)
        .output()
        .expect("run the test alone");
    assert!(
        done.status.success() && String::from_utf8_lossy(&done.stdout).contains("1 passed"),
        "{test} alone:\n{}\n{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    false
}
