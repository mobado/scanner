//! Cron, anacron, at and rc.local.

use super::*;

/// A cron command split as cron runs it: what comes before the first `%` that has no `\` before
/// it is the command, the rest is given to it as its input, each further `%` a new line; `\%` is a
/// `%` (crontab(5)).
pub fn cron_command_and_input(cmd: &str) -> (String, String) {
    let (mut command, mut input) = (String::new(), String::new());
    let mut in_input = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        let out = if in_input { &mut input } else { &mut command };
        match c {
            '\\' if chars.peek() == Some(&'%') => {
                out.push('%');
                chars.next();
            }
            '%' if in_input => input.push('\n'),
            '%' => in_input = true,
            c => out.push(c),
        }
    }
    (command, input)
}

/// What a cron command looks like, with its input judged as the code it is when the command is a
/// shell (each line a command) or an interpreter (as its inline code).
fn cron_command_issues(cmd: &str, system: bool, cfg: &crate::config::Config) -> Vec<CmdIssue> {
    let judge = |text: &str| if system { analyze_command(text, cfg) } else { analyze_user_command(text, cfg) };
    let (command, input) = cron_command_and_input(cmd);
    let mut issues = judge(&command);
    if input.trim().is_empty() {
        return issues;
    }
    // the program past what only starts it (`env`, `sudo`, `nohup`, `nice -n 10`, `timeout 60` …)
    let words = crate::modules::common::split_quoted(&command);
    let program = crate::modules::common::program_and_arguments(&words).map_or("", |(name, _)| name);
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let flag = match base {
        "python" => Some("-c"),
        "perl" | "ruby" | "node" | "nodejs" | "lua" => Some("-e"),
        "php" => Some("-r"),
        _ => None,
    };
    let more: Vec<CmdIssue> = match flag {
        Some(flag) => judge(&format!("{command} {flag} '{}'", input.replace('\n', ";"))),
        None if ["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox"].contains(&base) => {
            input.lines().flat_map(judge).collect()
        }
        None => Vec::new(),
    };
    for issue in more {
        if !issues.contains(&issue) {
            issues.push(issue);
        }
    }
    issues
}

/// Split a cron line into (schedule, user, command). `None` for comments and variables.
pub fn parse_cron_line(line: &str, has_user: bool) -> Option<(String, Option<String>, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    if cron_variable(t).is_some() {
        return None; // MAILTO=root, SHELL=/bin/sh, "SHELL"=/bin/sh
    }
    let first = t.split_whitespace().next()?;
    let n_sched = if first.starts_with('@') { 1 } else { 5 };
    let n = n_sched + usize::from(has_user);
    let mut rest = t;
    let mut fields = Vec::new();
    for _ in 0..n {
        rest = rest.trim_start();
        let end = rest.find(char::is_whitespace)?;
        fields.push(&rest[..end]);
        rest = &rest[end..];
    }
    let cmd = rest.trim().to_string();
    if cmd.is_empty() {
        return None;
    }
    let sched = fields[..n_sched].join(" ");
    let user = has_user.then(|| fields[n_sched].to_string());
    Some((sched, user, cmd))
}

/// How much of a cron line a finding shows, and how many of a file's jobs it lists.
const SHOWN_LINE: usize = 300;
const SHOWN_ENTRIES: usize = 200;

/// `/etc/anacrontab`: `period delay job-id command` lines run as root by anacron, with the same
/// variables as a crontab.
pub(crate) fn check_anacrontab(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/anacrontab";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    check_perms(ctx, col, path, "PERS-CRON-PERMS", "Anacron file");
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(variable) = anacron_variable(t) {
            variable_finding(ctx.cfg, col, path, line, false, variable);
            continue;
        }
        // period, delay, job name and command, with any number of blanks between them
        let mut rest = t;
        for _ in 0..3 {
            rest = rest.trim_start().split_once(char::is_whitespace).map_or("", |(_, r)| r);
        }
        let command = rest.trim();
        if command.is_empty() {
            continue;
        }
        let issues = analyze_command(command, ctx.cfg);
        if let Some(f) = issue_finding(
            "PERS-CRON-CMD",
            format!("Suspicious job in {path}"),
            &issues,
            format!("{path}: {t}"),
            "anacron runs the job as root, at boot or when a period has passed.",
        ) {
            col.push(f.about([format!("{path}: {t}")]).verify(Verify::cmd("cat").arg(path)));
        } else if !is_debians_anacron_job(command) {
            // Debian's file has four jobs, each running its own folder; any other runs as root
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-CRON-UNKNOWN", format!("Unknown job in {path}"))
                    .path(path)
.evidence(format!("{path}: {t}"))
                    .about([format!("{path}: {t}")])
                    .description("anacron runs the job as root. Debian's file only runs run-parts over /etc/cron.daily, /etc/cron.weekly, /etc/cron.monthly and /etc/cron.yearly.")
                    .verify(Verify::cmd("cat").arg(path)),
            );
        }
    }
}

/// `run-parts --report /etc/cron.daily` (or weekly, monthly, yearly): what Debian's own anacrontab runs.
pub(crate) fn is_debians_anacron_job(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    matches!(words.as_slice(), ["run-parts", "--report", dir] if ["/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.yearly"].contains(dir))
}

/// An `at` job's file split into the lines `at` writes to set up the environment, and the commands.
/// The whole file is run by `/bin/sh`, so every line that is not exactly one of at's own is a command:
/// the job's own text between the line `${SHELL:-/bin/sh} << 'marcinDELIMITER…'` and the delimiter,
/// that line itself, and anything before or after. The delimiter is the exact one named on that line
/// (`at` adds a random ending), and only a line equal to it ends the text, as the shell reads it: a
/// line that merely begins the same way, which anyone can write in their own job, ends nothing.
pub(crate) fn at_parts(text: &str) -> (Vec<&str>, Vec<&str>) {
    let mut environment = Vec::new();
    let mut commands = Vec::new();
    let mut lines = text.split('\n');
    let mut delimiter = None;
    for line in lines.by_ref() {
        if line.starts_with("${SHELL:-/bin/sh} <<") {
            delimiter = line.split("<<").nth(1).map(|d| d.trim().trim_matches(|c| c == '\'' || c == '"'));
            commands.push(line);
            break;
        }
        if is_ats_own_line(line) {
            environment.push(line);
        } else {
            commands.push(line);
        }
    }
    // the job's text, then whatever follows the delimiter: both are run
    commands.extend(lines.filter(|line| Some(*line) != delimiter));
    (environment, commands)
}

/// Is the line one `at` itself writes before the job: a comment, `umask`, `NAME=value; export NAME`,
/// or the lines that change to the job's folder? A value or a folder holds no unescaped shell
/// character (`at` escapes them), so a command cannot hide in one.
pub(crate) fn is_ats_own_line(line: &str) -> bool {
    let t = line.trim();
    let plain = |text: &str| {
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                chars.next();
            } else if c.is_whitespace() || ";|&<>`$()'\"".contains(c) {
                return false;
            }
        }
        true
    };
    t.is_empty()
        || t.starts_with('#')
        || t == "}"
        || t == "exit 1"
        || t == "echo 'Execution directory inaccessible' >&2"
        || t.strip_prefix("umask ").is_some_and(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
        || t.strip_prefix("cd ").and_then(|rest| rest.strip_suffix(" || {")).is_some_and(plain)
        || t.rsplit_once("; export ").is_some_and(|(assignment, name)| {
            assignment.split_once('=').is_some_and(|(set, value)| {
                set == name
                    && !set.is_empty()
                    && set.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && plain(value)
            })
        })
}

/// A crontab line that sets a variable: (name, value), read as Debian's cron reads it (`load_env`).
/// The name and the value may each stand in `'` or `"`; blanks around the `=` are skipped, and
/// so are blanks after an unquoted value. A quoted name that holds `=`, or text after a quoted
/// value, makes the line no variable (cron then reads it as a job).
pub fn cron_variable(line: &str) -> Option<(String, String)> {
    let t = line.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let mut chars = t.chars().peekable();
    let quoted = |chars: &mut std::iter::Peekable<std::str::Chars>| chars.next_if(|c| *c == '\'' || *c == '"');
    // the name
    let mut name = String::new();
    match quoted(&mut chars) {
        Some(q) => loop {
            match chars.next()? {
                c if c == q => break,
                '=' => return None,
                c => name.push(c),
            }
        },
        None => {
            while let Some(c) = chars.next_if(|c| *c != '=' && !c.is_whitespace()) {
                name.push(c);
            }
        }
    }
    // blanks, the '=' and blanks
    while chars.next_if(|c| c.is_whitespace()).is_some() {}
    chars.next_if_eq(&'=')?;
    while chars.next_if(|c| c.is_whitespace()).is_some() {}
    // the value
    let value = match quoted(&mut chars) {
        Some(q) => {
            let mut value = String::new();
            loop {
                match chars.next()? {
                    c if c == q => break,
                    c => value.push(c),
                }
            }
            if chars.any(|c| !c.is_whitespace()) {
                return None;
            }
            value
        }
        None => chars.collect::<String>().trim_end().to_string(),
    };
    Some((name, value))
}

/// An anacrontab line that sets a variable, as anacron reads it: a name of anything but blanks
/// and `=`, blanks, `=` and the rest. Quotes are part of the name; around the value they are
/// dropped here, so that the value is judged.
pub fn anacron_variable(line: &str) -> Option<(String, String)> {
    let t = line.trim_start();
    let end = t.find(|c: char| c == '=' || c.is_whitespace())?;
    let (name, rest) = t.split_at(end);
    let value = rest.trim_start().strip_prefix('=')?;
    (!name.is_empty() && !name.starts_with('#'))
        .then(|| (name.to_string(), value.trim().trim_matches(|c| c == '"' || c == '\'').to_string()))
}

/// What a crontab variable does to every job after it, when it is one that can run something: the
/// shell the jobs go through, the folders their commands are looked for in, and the files a shell or
/// the loader runs first. Debian's own values (`SHELL=/bin/sh`, `PATH=/usr/local/sbin:...`) are fine.
pub fn judge_cron_variable(name: &str, value: &str) -> Option<(Severity, String)> {
    let standard_shells = ["/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"];
    match name {
        "SHELL" if !standard_shells.contains(&value) => {
            Some((Severity::High, format!("every job of the file runs through {value}, not an ordinary shell")))
        }
        "PATH" => {
            let bad: Vec<&str> = value
                .split(':')
                .filter(|dir| {
                    !dir.starts_with('/')
                        || ["/tmp", "/var/tmp", "/dev/shm", "/home", "/run/user", "/var/lib", "/opt"]
                            .iter()
                            .any(|d| *dir == *d || dir.starts_with(&format!("{d}/")))
                })
                .collect();
            (!bad.is_empty()).then(|| {
                (
                    Severity::High,
                    format!(
                        "jobs look for their commands in {}, where a program can be put in place of a system one",
                        bad.iter()
                            .map(|d| if d.is_empty() { "(an empty entry)" } else { *d })
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })
        }
        "BASH_ENV" | "ENV" if !value.is_empty() => {
            Some((Severity::High, format!("a shell started by a job runs {value} first")))
        }
        n if n.starts_with("LD_") && !value.is_empty() => {
            Some((Severity::Critical, format!("{n}={value} loads code into every job")))
        }
        _ => None,
    }
}

/// A finding for a crontab variable that can run something.
pub(crate) fn cron_variable_finding(cfg: &Config, col: &mut Collector, path: &str, line: &str, own: bool) {
    if let Some(variable) = cron_variable(line) {
        variable_finding(cfg, col, path, line, own, variable);
    }
}

/// The finding for a variable that a cron or anacron line sets, if it is one that can run something.
fn variable_finding(
    cfg: &Config,
    col: &mut Collector,
    path: &str,
    line: &str,
    own: bool,
    (name, value): (String, String),
) {
    // cron's own rules (the shell, PATH ...), then what any environment is judged by
    let Some((severity, what)) =
        judge_cron_variable(&name, &value).or_else(|| super::super::secrets::judge_variable(cfg, &name, &value))
    else {
        return;
    };
    // a person's own crontab or job runs as that person: another shell or folder in PATH is
    // ordinary there, and only code loaded into every job is worth more than a look
    let severity = match (own, name.as_str()) {
        (true, "SHELL" | "PATH") => Severity::Low,
        (true, _) => severity.min(Severity::Medium),
        _ => severity,
    };
    col.push(
        Finding::new(severity, MODULE, "PERS-CRON-ENV", format!("{name} is set in {path}"))
            .path(path)
.evidence(format!("{path}: {}", line.trim()))
            .about([format!("{path}: {}", line.trim())])
            .description(format!("Cron sets {name} for the jobs of the file: {what}. Jobs run as the user of the file, root for the system files."))
            .verify(Verify::cmd("cat").arg(path)),
    );
}

pub(crate) fn check_cron(ctx: &ScanCtx, col: &mut Collector) {
    // (path, has a user field, system file)
    let mut files: Vec<(String, bool, bool)> = vec![("/etc/crontab".into(), true, true)];
    for n in listed(ctx, col, "/etc/cron.d") {
        files.push((format!("/etc/cron.d/{n}"), true, true));
    }
    let spool = ctx.sys.dir_names("/var/spool/cron/crontabs");
    if spool.is_empty() && ctx.sys.exists("/var/spool/cron/crontabs") && !ctx.privileged {
        col.gap("/var/spool/cron/crontabs could not be read (needs root)");
    }
    for n in spool {
        files.push((format!("/var/spool/cron/crontabs/{n}"), false, false));
    }

    // a built-in name in /etc/cron.d is known only when a package owns the file as it is, as the
    // scripts of cron.daily and the others are below; a name a person added to their whitelist
    // counts by itself
    let builtin = crate::config::Config::default().allowed_cron_files;
    let named: Vec<String> = files
        .iter()
        .filter(|(path, _, system)| *system && path.starts_with("/etc/cron.d/"))
        .filter(|(path, _, _)| builtin.iter().any(|b| path.rsplit('/').next() == Some(b.as_str())))
        .map(|(path, _, _)| path.clone())
        .collect();
    let owned_named = (!named.is_empty() && ctx.sys.exists("/var/lib/dpkg/status"))
        .then(|| crate::pkgverify::owned_paths(ctx.sys, &named));
    for (path, has_user, system) in files {
        let text = match ctx.sys.read_string(&path) {
            Ok(t) => t,
            Err(e) => {
                if !e.is_not_found() {
                    col.note(e.to_string());
                }
                continue;
            }
        };
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-CRON-PERMS", "Cron file");
        let fname = path.rsplit('/').next().unwrap_or("").to_string();
        let allowed = ctx
            .cfg
            .allowed_cron_files
            .iter()
            .any(|a| (system && *a == fname) || (!system && *a == format!("crontabs/{fname}")))
            && !(named.contains(&path) && owned_named.as_ref().is_some_and(|owned| !owned.contains(&path)));
        let mut entries = Vec::new();
        let mut more = 0usize;
        for line in text.lines() {
            cron_variable_finding(ctx.cfg, col, &path, line, !system);
            let Some((sched, user, cmd)) = parse_cron_line(line, has_user) else { continue };
            // a line is shown up to SHOWN_LINE bytes, and at most SHOWN_ENTRIES of them are listed:
            // the file is the user's, and can be as large as the scanner reads
            let shown = clip(line.trim(), SHOWN_LINE);
            if entries.len() < SHOWN_ENTRIES {
                entries.push(shown.clone());
            } else {
                more += 1;
            }
            let issues = cron_command_issues(&cmd, system, ctx.cfg);
            let who = user.clone().unwrap_or_else(|| fname.clone());
            if let Some(f) = issue_finding(
                "PERS-CRON-CMD",
                format!("Suspicious cron job in {path}"),
                &issues,
                format!("{path}: {shown}\n(runs as {who}, schedule {})", clip(&sched, SHOWN_LINE)),
                "The cron job looks like it starts a backdoor or a downloaded script.",
            ) {
                col.push(
                    f.about([format!("{path}: {shown}")])
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("crontab -l -u").arg(&who)),
                );
            } else if sched == "@reboot" && !allowed {
                col.push(
                    Finding::new(
                        Severity::Medium,
                        MODULE,
                        "PERS-CRON-REBOOT",
                        format!("Cron job that runs at every boot ({path})"),
                    )
                    .path(&path)
                    .evidence(format!("{path}: {shown}"))
                    .about([format!("{path}: {shown}")])
                    .description(
                        "@reboot jobs start automatically at every reboot and are an easy way to keep a foothold.",
                    )
                    .verify(Verify::cmd("cat").arg(&path)),
                );
            }
        }
        let mut about: Vec<String> = entries.iter().map(|e| format!("{path}: {e}")).collect();
        if more > 0 {
            about.push(format!("{path}: … and {more} more jobs not listed"));
        }
        if !system && !entries.is_empty() && !allowed {
            col.push(
                // root's jobs change what runs as root; a user's own jobs are worth a look. What a
                // job runs is judged separately (and a program of no package raises this)
                Finding::new(if fname == "root" { Severity::Medium } else { Severity::Low }, MODULE, "PERS-CRON-USER", format!("User crontab for {fname}"))
                    .path(&path)
.evidence(format!("{path}\n{}", clip(&entries.join("\n"), 800)))
                    .about(&about)
                    .description("The user has their own scheduled jobs. Check that they are known and otherwise add \"crontabs/<user>\" to allowed_cron_files.")
                    .verify(Verify::cmd("crontab -l -u").arg(&fname)),
            );
        } else if system && path != "/etc/crontab" && !allowed {
            col.push(
                Finding::new(
                    Severity::Low,
                    MODULE,
                    "PERS-CRON-UNKNOWN",
                    format!("Unknown file in /etc/cron.d: {fname}"),
                )
                .path(&path)
                .evidence(format!("{path}\n{}", clip(&entries.join("\n"), 800)))
                .about([&path])
                .about(&about)
                .description("The file is not among the known Debian default files. Check which package it belongs to.")
                .verify(Verify::cmd("dpkg -S").arg(&path))
                .verify(Verify::cmd("cat").arg(&path)),
            );
        }
    }

    // a script is known by its name only when a package owns the file as it is: a script that no
    // package installed, or one a package installed and someone changed, only has its name
    let mut periodic: Vec<String> = Vec::new();
    for period in ["hourly", "daily", "weekly", "monthly", "yearly"] {
        let dir = format!("/etc/cron.{period}");
        periodic.extend(listed(ctx, col, &dir).into_iter().map(|name| format!("{dir}/{name}")));
    }
    let owned = ctx.sys.exists("/var/lib/dpkg/status").then(|| crate::pkgverify::owned_paths(ctx.sys, &periodic));
    check_anacrontab(ctx, col);

    for period in ["hourly", "daily", "weekly", "monthly", "yearly"] {
        let dir = format!("/etc/cron.{period}");
        for name in listed(ctx, col, &dir) {
            let path = format!("{dir}/{name}");
            record(ctx, col, &path);
            check_perms(ctx, col, &path, "PERS-CRON-PERMS", "Cron script");
            let text = ctx.sys.read_string(&path).unwrap_or_default();
            let mut issues: Vec<CmdIssue> = Vec::new();
            let mut lines = Vec::new();
            let judged = without_key_installation(&text);
            for line in judged.lines().filter(|l| !l.trim_start().starts_with('#')) {
                let found = analyze_command(line, ctx.cfg);
                if !found.is_empty() {
                    lines.push(line.trim().to_string());
                }
                merge_issues(&mut issues, found);
            }
            // Debian's own scripts sometimes download with curl or wget: require at least High for known files
            let known =
                ctx.cfg.allowed_cron_files.contains(&name) && owned.as_ref().is_none_or(|owned| owned.contains(&path));
            if known {
                issues.retain(|i| i.severity >= Severity::High);
            }
            if let Some(f) = issue_finding(
                "PERS-CRON-CMD",
                format!("Suspicious content in cron script: {path}"),
                &issues,
                format!("{path}\n{}", clip(&lines.join("\n"), 800)),
                "The script runs automatically from cron/anacron.",
            ) {
                col.push(
                    f.about(lines.iter().map(|l| format!("{path}: {l}")))
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("dpkg -S").arg(&path)),
                );
            } else if !known {
                col.push(
                    Finding::new(Severity::Low, MODULE, "PERS-CRON-UNKNOWN", format!("Unknown cron script: {path}"))
                        .evidence(path.clone())
                        .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                        .description("The script runs regularly but is not among the known Debian default scripts.")
                        .verify(Verify::cmd("dpkg -S").arg(&path))
                        .verify(Verify::cmd("cat").arg(&path)),
                );
            }
        }
    }

    let jobs: Vec<String> =
        listed(ctx, col, "/var/spool/cron/atjobs").into_iter().filter(|n| !n.starts_with('.')).collect();
    // what each job runs: after the environment `at` saves, the commands the person typed
    for job in &jobs {
        let path = format!("/var/spool/cron/atjobs/{job}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut lines = Vec::new();
        // `at` writes the environment it saved, then the job's commands: at's own lines are judged
        // only as the variables they set, every other line of the file as a command
        let (environment, commands) = at_parts(&text);
        for line in environment {
            cron_variable_finding(ctx.cfg, col, &path, line.split(';').next().unwrap_or(""), true);
        }
        for line in commands.iter().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let found = analyze_command(line, ctx.cfg);
            if !found.is_empty() {
                lines.push(line.to_string());
            }
            merge_issues(&mut issues, found);
        }
        if let Some(f) = issue_finding(
            "PERS-CRON-CMD",
            format!("Suspicious at job: {job}"),
            &issues,
            format!("{path}\n{}", clip(&lines.join("\n"), 800)),
            "An at job runs once, as the user who made it, at the time it names.",
        ) {
            col.push(
                f.about(lines.iter().map(|l| format!("{path}: {l}")))
                    .verify(Verify::cmd("at -c").arg(job))
                    .verify(Verify::cmd("cat").arg(&path)),
            );
        }
    }
    let at_jobs = jobs.len();
    if at_jobs > 0 {
        col.push(
            Finding::new(Severity::Medium, MODULE, "PERS-AT-JOBS", format!("{at_jobs} pending at job(s)"))
                .evidence("/var/spool/cron/atjobs")
                .about(jobs.iter().map(|job| format!("/var/spool/cron/atjobs/{job}")))
                .description("at jobs run once at a given time and can be used to restart a backdoor.")
                .verify("atq")
                .verify("at -c <job-number>"),
        );
    }
}

// ---------------------------------------------------------------- rc.local / ld.so.preload

pub(crate) fn check_rc_local(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/rc.local";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    let active: Vec<&str> =
        text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "exit 0").collect();
    if active.is_empty() {
        return;
    }
    let mut issues: Vec<CmdIssue> = Vec::new();
    for l in &active {
        merge_issues(&mut issues, analyze_command(l, ctx.cfg));
    }
    let executable = ctx.sys.metadata(path).map(|m| crate::perms::executable(m.mode())).unwrap_or(false);
    let sev = max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium);
    col.push(
        Finding::new(sev, MODULE, "PERS-RC-LOCAL", "/etc/rc.local contains commands")
            .evidence(format!(
                "{path} ({})\n{}",
                if executable { "executable – started by systemd at boot" } else { "not executable" },
                clip(&active.join("\n"), 800)
            ))
            .about(&active)
            .description(if issues.is_empty() {
                "rc.local is rarely used in Debian 13. Commands here run as root at every boot if the file is executable.".to_string()
            } else {
                format!("rc.local runs as root at boot. Suspicious: {}.", reasons(&issues))
            })
            .verify(Verify::cmd("cat").arg(path))
            .verify("systemctl status rc-local.service"),
    );
}
