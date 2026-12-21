//! Notes of the external tools about what they did not finish, kept for the scan that runs on this
//! thread. A tool is started from places that have neither a collector nor a system to hand
//! (`external_tools::run`), so these few notes are kept by thread, as the notes of programs that were
//! not run are (`external_tools::note_changeable`): the scan takes them out where the tools ran
//! (`scan::run_scan`, which runs the tools in a thread of its own and takes them there). The notes
//! of searches that stopped at their limit are not kept here: they belong to the system that is
//! scanned (`SysRoot::note_cut_short`).

use std::cell::RefCell;
use std::collections::BTreeSet;

thread_local! {
    /// Searches in the running scan that stopped at their limit.
    static CUT_SHORT: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

/// Add a note for the report from code that has no collector at hand.
pub fn note_later(note: String) {
    CUT_SHORT.with(|s| s.borrow_mut().insert(note));
}

/// The notes about searches that stopped early, since the last call.
pub fn take_cut_short() -> Vec<String> {
    CUT_SHORT.with(|s| std::mem::take(&mut *s.borrow_mut())).into_iter().collect()
}
