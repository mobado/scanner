//! Sockets without an owner, confirmed before they are reported. The processes are read first and
//! the socket tables later; a socket opened in between looks as if no process held it. On the
//! running system a socket without an owner is reported only when it is still without one in
//! several looks in a row, each of which reads the socket table and every process's descriptors
//! once. A socket is known by what it is (protocol, address, port), not by its inode: a hidden
//! process that closes its socket and opens another on the same port stays without an owner. One
//! whose owner turns up is judged with that owner, as any other; one that is gone is left out.

use std::collections::BTreeMap;
use std::time::Duration;

/// How many looks in all, the first included (the scan's own reading is the first).
pub const LOOKS: usize = 3;
/// The pause between two looks.
pub const PAUSE: Duration = Duration::from_secs(1);

/// What the looks gave for the sockets that had no owner in the scan's own reading.
#[derive(Debug, PartialEq, Eq)]
pub struct Confirmed<K, O> {
    /// Without an owner in every look: reported as before.
    pub unowned: Vec<K>,
    /// An owner turned up in a later look: judged with it.
    pub owned: Vec<(K, O)>,
    /// Gone in a later look: a socket that was closed in the meantime.
    pub gone: usize,
}

/// Look again at `candidates` up to [`LOOKS`] - 1 times, `pause` apart. Each `look` gives the
/// sockets there are now, by what they are, with the owner of each (`None`: no process holds it;
/// where several sockets are the same, one without an owner is enough for `None`). A look that
/// fails (`None`) ends the looking: what is left counts as without an owner, as before.
pub fn confirm<K: Ord + Clone, O: Clone>(
    candidates: Vec<K>,
    pause: Duration,
    mut look: impl FnMut() -> Option<BTreeMap<K, Option<O>>>,
) -> Confirmed<K, O> {
    let mut left = candidates;
    let (mut owned, mut gone) = (Vec::new(), 0);
    for _ in 1..LOOKS {
        if left.is_empty() {
            break;
        }
        std::thread::sleep(pause);
        let Some(now) = look() else { break };
        let mut still = Vec::new();
        for key in left {
            match now.get(&key) {
                None => gone += 1,
                Some(None) => still.push(key),
                Some(Some(owner)) => owned.push((key, owner.clone())),
            }
        }
        left = still;
    }
    Confirmed { unowned: left, owned, gone }
}

/// The sockets of one look, by what they are: `None` for one that no process holds, which wins
/// over an owned one that is the same.
pub fn by_identity<K: Ord, O>(sockets: impl IntoIterator<Item = (K, Option<O>)>) -> BTreeMap<K, Option<O>> {
    let mut out: BTreeMap<K, Option<O>> = BTreeMap::new();
    for (key, owner) in sockets {
        match (out.get(&key), owner) {
            (Some(None), _) => {}
            (_, None) => {
                out.insert(key, None);
            }
            (Some(Some(_)), Some(_)) => {}
            (None, Some(owner)) => {
                out.insert(key, Some(owner));
            }
        }
    }
    out
}
