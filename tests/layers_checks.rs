//! The layers of the source: what the scanner's core reads files and judges modes with must not
//! depend on the detection modules built on it. Keeps the dependencies pointing one way (see
//! docs/module-map.md, "Layers").

use std::fs;

/// The lowest layer: files, paths, modes, text and trust. None of it knows what a module is.
const LOWEST: [&str; 18] = [
    "src/names.rs",
    "src/baseline_terms.rs",
    "src/clock.rs",
    "src/redact.rs",
    "src/display.rs",
    "src/error.rs",
    "src/exceptions.rs",
    "src/mapped.rs",
    "src/perms.rs",
    "src/saving.rs",
    "src/sys/mod.rs",
    "src/sys/access.rs",
    "src/trust.rs",
    "src/verify.rs",
    "src/sys/walk.rs",
    "src/config_update.rs",
    "src/rules/mod.rs",
    "src/rules/table.rs",
];

/// The core above it: reading processes, running tools, comparing files with their package, apt's
/// history, the dpkg records and what a check is handed. These are what the modules are built on,
/// so they do not name a module (a cycle such as sys -> dpkg_index -> debianfs -> sys is the way
/// that goes wrong).
const CORE: [&str; 17] = [
    "src/whitelist_file.rs",
    "src/claims.rs",
    "src/cgroup.rs",
    "src/getent.rs",
    "src/apt_history.rs",
    "src/cutshort.rs",
    "src/sys/dpkg_index.rs",
    "src/external_tools.rs",
    "src/sys/mounttable.rs",
    "src/notes.rs",
    "src/pkgverify.rs",
    "src/procinfo.rs",
    "src/scanctx.rs",
    "src/second_look.rs",
    "src/content.rs",
    "src/programs.rs",
    "src/offspring.rs",
];

/// What the lowest layer may not name: the modules, the scan that runs them, the report built from
/// them and the window.
const ABOVE: [&str; 5] = ["crate::modules", "super::modules", "crate::scan::", "crate::report::", "crate::gui"];

fn code_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("source")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_lowest_layer_names_nothing_above_it() {
    let mut wrong = Vec::new();
    for path in LOWEST.iter().chain(&CORE) {
        for line in code_lines(path) {
            if let Some(name) = ABOVE.iter().find(|above| line.contains(*above)) {
                wrong.push(format!("{path} uses {name}: {}", line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "the lowest layer depends on what is built on it:\n{}", wrong.join("\n"));
}

#[test]
fn modes_are_judged_in_one_place() {
    // a permission mask written out in a check says one thing and may mean another (`0o022` for
    // `0o002`); the questions are asked of src/perms.rs
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(std::path::Path::new("src/modules"), &mut all);
    let asked = ["& 0o111", "& 0o002", "& 0o022", "& 0o020", "& 0o7777", "& 0o1000", "& 0o4000", "& 0o2000"];
    let mut wrong = Vec::new();
    for path in all {
        for line in fs::read_to_string(&path).expect("read").lines() {
            if let Some(mask) = asked.iter().find(|mask| line.contains(*mask)) {
                wrong.push(format!("{}: {}", path.display(), line.trim()));
                let _ = mask;
            }
        }
    }
    assert!(wrong.is_empty(), "ask src/perms.rs instead of writing the mask out:\n{}", wrong.join("\n"));
}

/// Every `.rs` file below a folder.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Where a process is read by its id outside ProcInfo, a line must say why that is safe: a comment
/// `// proc-unchecked: <why>` on the line or the one above. Everything else goes through ProcInfo.
const MARK: &str = "proc-unchecked:";

#[test]
fn a_process_is_read_through_the_checks_that_it_is_still_the_same_one() {
    // The process list is read when a scan begins and the modules read more of each process seconds
    // or minutes later, when its pid may belong to another. A file of a listed process is read
    // through ProcInfo (`read_file`, `read_file_bytes`, `fd_links`...), which checks the start time
    // after reading. Any path built as `/proc/{...}/...` (whatever the variable is called, whatever
    // the function that reads it, however many lines the call takes) must be one of those, or carry
    // a marked reason. Only procinfo.rs, the window and the self-test's fixture build such paths freely.
    let mut files = Vec::new();
    rust_files(std::path::Path::new("src"), &mut files);
    let mut wrong = Vec::new();
    for path in files {
        let name = path.to_string_lossy().replace('\\', "/");
        if name == "src/procinfo.rs" || name == "src/sandbox.rs" || name.starts_with("src/gui") {
            continue;
        }
        let lines: Vec<String> = fs::read_to_string(&name).expect("source").lines().map(str::to_string).collect();
        for (i, line) in lines.iter().enumerate() {
            let code = line.trim_start();
            let builds_a_path = !code.starts_with("//")
                && (line.contains("/proc/{")
                    || line.contains("\"/proc\")")
                    || line.contains("\"/proc\".")
                    || line.contains("join(\"/proc"));
            // the scanner's own, a command shown to the person, or a comment
            let harmless = line.contains("/proc/self") || line.contains("Verify::") || line.contains(".verify(");
            let marked = line.contains(MARK) || (i > 0 && lines[i - 1].contains(MARK));
            if builds_a_path && !harmless && !marked {
                wrong.push(format!("{name}:{}: {}", i + 1, code));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "read a process through ProcInfo (read_file, fd_links...), or say why this is safe with `// {MARK} <why>`:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn the_module_name_pkgverify_reports_under_is_the_persistence_module() {
    assert_eq!(scanner::pkgverify::PERSISTENCE, scanner::modules::persistence::MODULE);
}

#[test]
fn every_file_and_folder_that_the_architecture_page_names_exists() {
    fn find(dir: &std::path::Path, name: &str, folder: bool, found: &mut bool) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.file_name().is_some_and(|n| n == name) && path.is_dir() == folder {
                *found = true;
            }
            if path.is_dir() {
                find(&path, name, folder, found);
            }
        }
    }
    let text = fs::read_to_string("docs/architecture.md").expect("page");
    // the tree is the first code block
    let tree = text.split("```").nth(1).expect("tree");
    let mut missing = Vec::new();
    for line in tree.lines().filter(|l| l.starts_with(['├', '│', '└'])) {
        // "├── name   what it is": the name is the first word after the drawing characters
        let Some(word) = line.trim_start_matches(|c: char| "│├└─ ".contains(c)).split_whitespace().next()
        else {
            continue;
        };
        let (name, folder) = match word.strip_suffix('/') {
            Some(name) => (name, true),
            None if word.ends_with(".rs") => (word, false),
            None => continue,
        };
        // the tree's own root folder and the top-level folders outside src
        if name == "src" || ["tests", "packaging", "scripts"].contains(&name) {
            continue;
        }
        let mut found = false;
        find(std::path::Path::new("src"), name, folder, &mut found);
        if !found {
            missing.push(word.to_string());
        }
    }
    assert!(missing.is_empty(), "docs/architecture.md names what is not in src/: {missing:?}");
}

/// The name a file of `src` is known by: `src/sys/access.rs` belongs to `sys`.
fn module_of(path: &str) -> String {
    let inside = path.trim_start_matches("src/");
    inside.split(['/', '.']).next().unwrap_or(inside).to_string()
}

/// Which modules of the core a file names: `crate::x`, also in `use crate::{x, y::z}`. Test modules at
/// the end of a file are not the file's dependencies.
fn named(path: &str) -> std::collections::BTreeSet<String> {
    let code = code_lines(path).join("\n");
    let code = code.split("#[cfg(test)]").next().unwrap_or("");
    let mut found = std::collections::BTreeSet::new();
    for (at, _) in code.match_indices("crate::") {
        let rest = &code[at + "crate::".len()..];
        let word = |s: &str| s.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>();
        match rest.strip_prefix('{') {
            None => {
                found.insert(word(rest));
            }
            Some(group) => {
                let mut depth = 0;
                let mut start = true;
                for (i, c) in group.char_indices() {
                    if start && !c.is_whitespace() {
                        found.insert(word(&group[i..]));
                        start = false;
                    }
                    match c {
                        '{' => depth += 1,
                        '}' if depth == 0 => break,
                        '}' => depth -= 1,
                        ',' if depth == 0 => start = true,
                        _ => {}
                    }
                }
            }
        }
    }
    found
}

#[test]
fn the_files_of_the_core_do_not_depend_on_each_other_in_a_circle() {
    use std::collections::{BTreeMap, BTreeSet};
    let mut uses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in LOWEST.iter().chain(&CORE) {
        uses.entry(module_of(path)).or_default().extend(named(path));
    }
    let core: BTreeSet<String> = uses.keys().cloned().collect();
    // the helper is above the core: nothing below may name it
    let below_helper: Vec<&String> = uses.iter().filter(|(_, u)| u.contains("helper")).map(|(m, _)| m).collect();
    assert!(below_helper.is_empty(), "the core names the helper: {below_helper:?}");
    for (module, named) in &mut uses {
        named.retain(|n| n != module && core.contains(n));
    }
    fn visit<'a>(
        module: &'a str,
        uses: &'a BTreeMap<String, BTreeSet<String>>,
        path: &mut Vec<&'a str>,
        done: &mut BTreeSet<&'a str>,
        circles: &mut Vec<String>,
    ) {
        if let Some(at) = path.iter().position(|m| *m == module) {
            circles.push(format!("{} -> {module}", path[at..].join(" -> ")));
            return;
        }
        if done.contains(module) {
            return;
        }
        path.push(module);
        for next in &uses[module] {
            visit(next, uses, path, done, circles);
        }
        path.pop();
        done.insert(module);
    }
    let (mut done, mut circles) = (BTreeSet::new(), Vec::new());
    for module in uses.keys() {
        visit(module, &uses, &mut Vec::new(), &mut done, &mut circles);
    }
    assert!(circles.is_empty(), "the core depends on itself in circles:\n{}", circles.join("\n"));
}

/// Cycles between the top modules of `src` that are meant to stay, each with why: the two names
/// and the reason.
const ALLOWED_CYCLES: [(&str, &str, &str); 1] = [(
    "config",
    "config_update",
    "one thing in two files: loading a whitelist applies the defaults a newer version recorded \
     (`config_update::merge`), and `config_update` reads, merges and writes that `Config`",
)];

#[test]
fn the_top_modules_do_not_depend_on_each_other_in_a_circle() {
    use std::collections::{BTreeMap, BTreeSet};
    // every file of src, by the top module it belongs to (`src/modules/x/y.rs` is `modules`)
    let mut files = Vec::new();
    rust_files(std::path::Path::new("src"), &mut files);
    let mut uses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in &files {
        let name = path.to_string_lossy().replace('\\', "/");
        if name == "src/main.rs" || name == "src/lib.rs" {
            continue;
        }
        uses.entry(module_of(&name)).or_default().extend(named(&name));
    }
    let tops: BTreeSet<String> = uses.keys().cloned().collect();
    for (module, named) in &mut uses {
        named.retain(|n| n != module && tops.contains(n));
    }
    // the strongly connected groups (Tarjan): a group of more than one module is a cycle
    struct Search<'a> {
        uses: &'a BTreeMap<String, BTreeSet<String>>,
        index: BTreeMap<&'a str, usize>,
        low: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        groups: Vec<BTreeSet<&'a str>>,
    }
    impl<'a> Search<'a> {
        fn visit(&mut self, v: &'a str) {
            let n = self.index.len();
            self.index.insert(v, n);
            self.low.insert(v, n);
            self.stack.push(v);
            for w in &self.uses[v] {
                let w = w.as_str();
                if !self.index.contains_key(w) {
                    self.visit(w);
                    let low = self.low[v].min(self.low[w]);
                    self.low.insert(v, low);
                } else if self.stack.contains(&w) {
                    let low = self.low[v].min(self.index[w]);
                    self.low.insert(v, low);
                }
            }
            if self.low[v] == self.index[v] {
                let mut group = BTreeSet::new();
                while let Some(w) = self.stack.pop() {
                    group.insert(w);
                    if w == v {
                        break;
                    }
                }
                if group.len() > 1 {
                    self.groups.push(group);
                }
            }
        }
    }
    let mut search =
        Search { uses: &uses, index: BTreeMap::new(), low: BTreeMap::new(), stack: Vec::new(), groups: Vec::new() };
    for module in uses.keys() {
        if !search.index.contains_key(module.as_str()) {
            search.visit(module);
        }
    }
    let allowed: Vec<BTreeSet<&str>> = ALLOWED_CYCLES.iter().map(|(a, b, _)| BTreeSet::from([*a, *b])).collect();
    let wrong: Vec<String> = search
        .groups
        .iter()
        .filter(|group| !allowed.contains(group))
        .map(|group| {
            group
                .iter()
                .map(|m| {
                    format!("{m} -> {:?}", uses[*m].iter().filter(|n| group.contains(n.as_str())).collect::<Vec<_>>())
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .collect();
    assert!(wrong.is_empty(), "top modules that depend on each other in a circle:\n{}", wrong.join("\n"));
    // and every cycle that is allowed still exists, or its entry is to be taken away
    for (a, b, _) in ALLOWED_CYCLES {
        assert!(search.groups.iter().any(|g| g.contains(a) && g.contains(b)), "{a} and {b} no longer form a cycle");
    }
}

#[test]
fn the_documents_do_not_count_the_test_files() {
    // a count goes stale with the next test file (it said 88 when there were 111): `ls tests` counts
    for doc in ["docs/architecture.md", "docs/module-map.md", "README.md"] {
        let text = fs::read_to_string(doc).expect("document");
        let words: Vec<&str> = text.split_whitespace().collect();
        for pair in words.windows(3) {
            let counted =
                pair[0].chars().all(|c| c.is_ascii_digit()) && pair[1] == "test" && pair[2].starts_with("file");
            assert!(!counted, "{doc} counts the test files: {}", pair.join(" "));
        }
    }
}
