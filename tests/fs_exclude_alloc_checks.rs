//! The file system walk asks `is_fs_excluded` for every file it meets, hundreds of thousands of
//! times: the question is answered without making a new string each time, with the same answers.
//! (One test in this file: the allocation counter is for the whole program.)

use scanner::config::Config;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[test]
fn a_walk_asks_whether_a_path_is_excluded_without_making_strings() {
    let cfg = Config {
        fs_exclude_paths: vec!["/proc".into(), "/srv/data".into(), "/home/*/.cache".into(), "".into()],
        ..Config::default()
    };
    let expected = [
        ("/proc", true),
        ("/proc/1/maps", true),
        ("/procx/1", false),
        ("/srv/data/a", true),
        ("/srv/database", false),
        ("/home/anna/.cache", true),
        ("/home/anna/.cache/x", false),
        ("relative/path", false),
    ];
    // an empty entry excludes every absolute path, as it always did
    for (path, excluded) in expected {
        assert_eq!(cfg.is_fs_excluded(path), excluded || path.starts_with('/'), "{path}");
    }
    let cfg = Config { fs_exclude_paths: cfg.fs_exclude_paths[..3].to_vec(), ..Config::default() };
    for (path, excluded) in expected {
        assert_eq!(cfg.is_fs_excluded(path), excluded, "{path}");
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..10_000 {
        for (path, _) in expected {
            std::hint::black_box(cfg.is_fs_excluded(std::hint::black_box(path)));
        }
    }
    let made = ALLOCATIONS.load(Ordering::Relaxed) - before;
    assert_eq!(made, 0, "{made} allocations for 80,000 questions");
}
