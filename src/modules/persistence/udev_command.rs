//! The command of a udev rule: how udev splits it into words, and which programs it really runs,
//! when the first word only starts another (`env`, `nohup`, `timeout`, `flock` ...) or is an
//! interpreter that is given a script (`sh x.sh`, `python3 -W ignore x.py`).

/// How udev splits a command into words: at spaces, with single and double quotes keeping spaces in
/// a word and `\` taking the next character as it is (also in double quotes, never in single ones).
/// A rule's value is already inside double quotes, so a command with a space in a name is written
/// with single quotes: `RUN+="/bin/sh '/opt/my scripts/run.sh'"`.
pub fn split_udev_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                started = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    current.push(q);
                }
            }
            '"' => {
                started = true;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => break,
                        '\\' => current.extend(chars.next()),
                        q => current.push(q),
                    }
                }
            }
            '\\' => {
                started = true;
                current.extend(chars.next());
            }
            c if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                started = true;
                current.push(c);
            }
        }
    }
    if started {
        words.push(current);
    }
    words
}

/// What a program does with the words after it.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Starts the next word that is not an option as a program of its own.
    Wrapper,
    /// Reads the next word that is not an option as a script.
    Interpreter,
    /// An interpreter whose short options may be run together (`sh -ec '...'`): a `c` among them
    /// makes the rest a command.
    Shell,
    /// `busybox`: the next word names the program it acts as.
    Applet,
}

/// How a program reads its words: the options that take a value, the ones after which the rest is
/// text (a command, a module or an expression, judged as a command or not at all), and the words it
/// takes before the program it starts.
struct Spec {
    kind: Kind,
    with_value: &'static [&'static str],
    text: &'static [&'static str],
    positional: usize,
    /// `NAME=value` words come before the program (`env`).
    assignments: bool,
}

const fn spec(kind: Kind, with_value: &'static [&'static str], text: &'static [&'static str]) -> Spec {
    Spec { kind, with_value, text, positional: 0, assignments: false }
}

/// The table of programs that run something else, by name without a version (`python3.13` is
/// `python`).
fn spec_of(name: &str) -> Option<Spec> {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    Some(match base {
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" => {
            spec(Kind::Shell, &["-o", "-O", "+O", "--rcfile", "--init-file"], &["-c"])
        }
        "python" | "pypy" => spec(Kind::Interpreter, &["-W", "-X"], &["-c", "-m"]),
        "perl" => spec(Kind::Interpreter, &["-I"], &["-e", "-E"]),
        "ruby" => spec(Kind::Interpreter, &["-I", "-r", "-C"], &["-e"]),
        "node" | "nodejs" => spec(
            Kind::Interpreter,
            &["-r", "--require", "--import", "--loader", "--experimental-loader"],
            &["-e", "-p", "--eval", "--print"],
        ),
        "php" => spec(Kind::Interpreter, &[], &["-r"]),
        "lua" => spec(Kind::Interpreter, &["-l"], &["-e"]),
        "env" => Spec {
            assignments: true,
            ..spec(Kind::Wrapper, &["-u", "--unset", "-C", "--chdir", "-a", "--argv0"], &["-S", "--split-string"])
        },
        "nohup" | "setsid" => spec(Kind::Wrapper, &[], &[]),
        "timeout" => Spec { positional: 1, ..spec(Kind::Wrapper, &["-s", "--signal", "-k", "--kill-after"], &[]) },
        "nice" => spec(Kind::Wrapper, &["-n", "--adjustment"], &[]),
        "ionice" => spec(
            Kind::Wrapper,
            &["-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"],
            &[],
        ),
        "stdbuf" => spec(Kind::Wrapper, &["-i", "-o", "-e", "--input", "--output", "--error"], &[]),
        "flock" => Spec {
            positional: 1,
            ..spec(Kind::Wrapper, &["-w", "--timeout", "-E", "--conflict-exit-code"], &["-c", "--command"])
        },
        "runuser" => spec(
            Kind::Wrapper,
            &["-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell", "-w", "-T"],
            &["-c", "--command"],
        ),
        "systemd-run" => spec(
            Kind::Wrapper,
            &[
                "-p",
                "--property",
                "-u",
                "--unit",
                "--slice",
                "-E",
                "--setenv",
                "--uid",
                "--gid",
                "-M",
                "--machine",
                "--working-directory",
                "--description",
                "--nice",
                "--service-type",
                "-H",
                "--host",
                "--on-active",
                "--on-boot",
                "--on-startup",
                "--on-unit-active",
                "--on-unit-inactive",
                "--on-calendar",
                "--timer-property",
            ],
            &[],
        ),
        "busybox" => spec(Kind::Applet, &[], &[]),
        _ => return None,
    })
}

/// The programs a udev command runs, in order: the first word, then what it starts or reads. For
/// `RUN+="/usr/bin/nohup /usr/bin/env python3 -W ignore /opt/x.py"` that is `nohup`, `env`,
/// `python3` and `/opt/x.py`; for `sh -ec '...'` only `sh`, since the text after `-c` is a command
/// that is judged as one. A command that is a udev substitution (`$env{...}`) names no file.
pub fn run_programs(command: &str) -> Vec<String> {
    let words = split_udev_words(command);
    let mut out = Vec::new();
    let mut at = 0;
    // after busybox: the word is the applet's name, not a file
    let mut applet = false;
    while let Some(word) = words.get(at) {
        // `$env{REMOVE_CMD}`, `%c`: a value udev fills in when it runs, set by another rule, which
        // is judged where it is set
        if word.starts_with('$') || word.starts_with('%') {
            break;
        }
        if !applet {
            out.push(word.clone());
        }
        let Some(spec) = spec_of(word.rsplit('/').next().unwrap_or(word)) else { break };
        let mut next = at + 1;
        while let Some(w) = words.get(next) {
            if w == "--" {
                next += 1;
                break;
            }
            let option = w.starts_with('-') && w.len() > 1 || spec.kind == Kind::Shell && w.starts_with('+');
            if !option {
                break;
            }
            if spec.text.contains(&w.as_str())
                || spec.kind == Kind::Shell && !w.starts_with("--") && w[1..].contains('c')
            {
                return out;
            }
            next += if spec.with_value.contains(&w.as_str()) { 2 } else { 1 };
        }
        if spec.assignments {
            while words.get(next).is_some_and(|w| w.contains('=') && !w.starts_with('/')) {
                next += 1;
            }
        }
        next += spec.positional;
        match spec.kind {
            Kind::Wrapper | Kind::Applet => {
                if words.get(next).is_some_and(|w| spec.text.contains(&w.as_str())) {
                    return out;
                }
                applet = spec.kind == Kind::Applet;
                at = next;
            }
            Kind::Interpreter | Kind::Shell => {
                // the script; `-` is the standard input
                out.extend(words.get(next).filter(|w| *w != "-").cloned());
                break;
            }
        }
    }
    out
}

/// The names of the variables a command takes its value from: `$env{NAME}` and `%E{NAME}`.
pub fn env_names_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for marker in ["$env{", "%E{"] {
        let mut rest = text;
        while let Some(at) = rest.find(marker) {
            rest = &rest[at + marker.len()..];
            if let Some(end) = rest.find('}') {
                out.push(rest[..end].to_string());
                rest = &rest[end..];
            }
        }
    }
    out
}
