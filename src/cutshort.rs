//! Searches that stopped at their limit, kept for the running scan so that an incomplete scan does
//! not look clean. Lower layers that have no collector at hand add a note here
//! ([`note_later`]); the scan takes them out ([`take_cut_short`]) and puts them in the report.

use std::cell::RefCell;
use std::collections::BTreeSet;

thread_local! {
    /// Searches in the running scan that stopped at their limit.
    pub(crate) static CUT_SHORT: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    /// The same searches as (what, limit), for the finding about a folder a user controls.
    pub(crate) static CUT_PLACES: RefCell<BTreeSet<(String, usize)>> = const { RefCell::new(BTreeSet::new()) };
}

/// The searches that stopped at their limit in a folder that a user controls (a home folder, the
/// autostart and menu folders in it), since the last call: `(what, limit)`. A person, or a
/// program running as that person, can fill such a folder so that what is hidden among the files
/// is never reached, so it is more than a note.
pub fn take_cut_user_places() -> Vec<(String, usize)> {
    CUT_PLACES
        .with(|s| std::mem::take(&mut *s.borrow_mut()))
        .into_iter()
        .filter(|(what, _)| {
            let folder = what.split(" for ").next().unwrap_or(what);
            ["/home/", "/root/"].iter().any(|d| folder.starts_with(d))
                || ["/autostart", "/share/applications", "/.config/", "/.local/"].iter().any(|d| folder.contains(d))
        })
        .collect()
}

/// Add a note for the report from code that has no collector at hand.
pub fn note_later(note: String) {
    CUT_SHORT.with(|s| s.borrow_mut().insert(note));
}

/// The notes about searches that stopped early, since the last call.
pub fn take_cut_short() -> Vec<String> {
    CUT_SHORT.with(|s| std::mem::take(&mut *s.borrow_mut())).into_iter().collect()
}
