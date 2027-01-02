//! Secret values do not reach a report. Command lines, crontabs, units, shell histories and variables
//! are quoted as evidence, and passwords and tokens are typed into all of them.
//!
//! [`text`] hides what it recognizes: `NAME=value` with a name that says it is secret (`DB_PWD`,
//! `PRIVATE_KEY`; not `PWD`, and not a key given as the file that holds it), also among several
//! pairs (`?user=1&token=x`), the value of an option that names a secret (`--password x`,
//! `--key=x`, `-u user:password`, `mysql -px`, `7z -px`, `smbclient -U user%password`,
//! `sshpass -p x`, `redis-cli -a x`, `docker login -p x`, `ldapsearch -w x`), an `Authorization`,
//! `Proxy-Authorization`, `Api-Key`, `Private-Token` or `X-...-Key`/`-Token` header, a `Cookie`
//! header (in quotes that begin with it to their end, else its `name=value` pairs, the next one only
//! after a `;`, and never an address), curl's `-b`/`--cookie`/`-bVALUE`/`-sb` when its value has a `=` (not a cookie file), the
//! login part of a URL (it ends where the host does, at `/`, `\`, `?` or `#`), the id and token of
//! a Discord or Slack webhook and a Telegram bot's token in their addresses (the host stays), a
//! GitHub or Slack token standing by itself (`ghp_...`, `github_pat_...`, `xoxb-...`), and a secret
//! in JSON. A scan passes every finding, note and gap through it once, after everything has been
//! judged on the original text
//! (see `scan::run_scan`).
//!
//! A hidden value is shown as `<hidden>`, during a scan followed by `#` and eight digits made from the
//! value and the computer's `machine-id`. So two commands that differ only in a password are still
//! two commands (an approval of one does not cover the other), the same command reads the same in the
//! next scan, and a report alone does not let the value be guessed.

use sha2::{Digest, Sha256};
use std::cell::RefCell;

thread_local! {
    static KEY: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

const HIDDEN: &str = "<hidden>";

/// Parts of a name that say its value is secret.
const SECRET_NAMES: [&str; 8] = ["pass", "token", "secret", "apikey", "api_key", "api-key", "_auth", "pwd"];
/// Names with "pwd" in them that are no secret: the working folder.
const FOLDERS: [&str; 2] = ["pwd", "oldpwd"];
/// The last part of a name that is a key (`PRIVATE_KEY`, `--access-key`, `ACCESSKEY`).
const KEYS: [&str; 6] = ["key", "privatekey", "accesskey", "secretkey", "signingkey", "masterkey"];
/// What before `key` makes it no secret: a public key, or the key of a keyboard or a key server.
const NOT_SECRET_KEYS: [&str; 7] = ["public", "pub", "recv", "hot", "shortcut", "default", "trusted"];
/// Programs whose `-a` is a password (`redis-cli -a x`).
const PASSWORD_A: [&str; 2] = ["redis-cli", "keydb-cli"];
/// Programs whose `login -p` is a password (`docker login -p x`); their `run -p` is a port.
const LOGIN_P: [&str; 3] = ["docker", "podman", "nerdctl"];
/// Headers whose value is a credential, besides `X-...` headers with a secret name.
const HEADERS: [&str; 5] = ["authorization", "proxy-authorization", "api-key", "apikey", "private-token"];
/// The header whose value is a session: `Cookie: session=x`, hidden to the end of the header.
const COOKIE: &str = "cookie";
/// OpenLDAP's programs: `-w PASSWORD`, `-wPASSWORD` is the password to bind with.
const LDAP: [&str; 9] = [
    "ldapsearch",
    "ldapmodify",
    "ldapadd",
    "ldapdelete",
    "ldapmodrdn",
    "ldapcompare",
    "ldapwhoami",
    "ldappasswd",
    "ldapexop",
];
/// Prefixes of tokens that stand for themselves (GitHub's and Slack's), hidden wherever they stand
/// as a word of their own or after a sign, when at least [`TOKEN_LEAST`] characters follow.
const TOKEN_PREFIXES: [&str; 13] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xoxe-",
    "xapp-",
];
const TOKEN_LEAST: usize = 16;
/// Discord's hosts: `https://discord.com/api/webhooks/ID/TOKEN`.
const DISCORD: [&str; 4] = ["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"];
const SCHEMES: [&str; 3] = ["bearer", "basic", "token"];
const MYSQL: [&str; 7] =
    ["mysql", "mysqldump", "mysqladmin", "mysqlimport", "mariadb", "mariadb-dump", "mariadb-admin"];
/// 7-Zip: `-pPASSWORD`, the password right after the flag.
const SEVEN_ZIP: [&str; 4] = ["7z", "7za", "7zr", "7zz"];
/// Samba's programs: `-U user%password`, `-Uuser%password`, `--user=user%password`.
const SAMBA: [&str; 5] = ["smbclient", "rpcclient", "smbcacls", "smbget", "smbtree"];

/// The key of the digits after `<hidden>`, for this thread (the scan's `machine-id`); `None` shows no
/// digits.
pub fn set_key(key: Option<Vec<u8>>) {
    KEY.with(|k| *k.borrow_mut() = key);
}

/// The key this thread has (see [`set_key`]), to hand to another thread or process of the scan.
pub fn key() -> Option<Vec<u8>> {
    KEY.with(|k| k.borrow().clone())
}

fn marker(value: &str) -> String {
    KEY.with(|k| match k.borrow().as_deref() {
        Some(key) => {
            let digest = Sha256::new().chain_update(key).chain_update([0]).chain_update(value.as_bytes()).finalize();
            let digits: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
            format!("{HIDDEN}#{digits}")
        }
        None => HIDDEN.to_string(),
    })
}

/// The text with its secret values hidden. Nothing else of it changes.
pub fn text(s: &str) -> String {
    s.split_inclusive('\n').map(|line| tokens(&services(&words(&json(line), 0)))).collect()
}

/// [`text`] without the digits that tell two hidden values apart: the same in every process, whether
/// it has the key of the scan or not.
pub fn text_alike(s: &str) -> String {
    let own = key();
    set_key(None);
    let hidden = text(s);
    set_key(own);
    hidden
}

/// The tokens of [`TOKEN_PREFIXES`] in a line put in their hidden form. The line is searched once
/// for each prefix.
fn tokens(line: &str) -> String {
    let token_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for prefix in TOKEN_PREFIXES {
        for (at, _) in line.match_indices(prefix) {
            if line[..at].chars().next_back().is_some_and(token_char) {
                continue;
            }
            let tail = &line[at + prefix.len()..];
            let length = tail.find(|c: char| !token_char(c)).unwrap_or(tail.len());
            if length >= TOKEN_LEAST {
                ranges.push((at, at + prefix.len() + length));
            }
        }
    }
    if ranges.is_empty() {
        return line.to_string();
    }
    ranges.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    for (a, b) in ranges {
        if a >= copied {
            out.push_str(&line[copied..a]);
            out.push_str(&marker(&line[a..b]));
            copied = b;
        }
    }
    out.push_str(&line[copied..]);
    out
}

/// [`text`] in place; says whether anything was hidden.
pub fn hide(s: &mut String) -> bool {
    let new = text(s);
    let changed = new != *s;
    if changed {
        *s = new;
    }
    changed
}

fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let bare = name.trim_start_matches(['-', '$']);
    // `SSH_ASKPASS` names a program and `--password-file` a file: both are what a finding is about
    !["askpass", "_file", "-file", "_path", "nopasswd"].iter().any(|not| name.ends_with(not))
        && !name.starts_with("--no-")
        && (SECRET_NAMES.iter().any(|part| name.contains(part)) && !FOLDERS.contains(&bare) || key_name(&name))
}

/// Does the name say that its value is a key: `--key`, `PRIVATE_KEY`, `--access-key`? Not a bare
/// `key` (`"key": "ctrl+s"`), a public key, or the key of a keyboard or a key server.
fn key_name(name: &str) -> bool {
    let bare = name.trim_start_matches(['-', '$']);
    if bare == "key" {
        return name.starts_with("--");
    }
    let parts: Vec<&str> = bare.split(['_', '-', '.']).filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [.., before, "key"] => !NOT_SECRET_KEYS.contains(before) && !parts.contains(&"public"),
        [.., last] => KEYS[1..].contains(last),
        [] => false,
    }
}

/// Is the value of a key a file that holds it (a path or a `.pem` file)? That name is what a finding
/// is about, and it is no secret itself.
fn key_file(value: &str) -> bool {
    let value = value.trim_matches(['"', '\'']);
    ["/", "./", "../", "~/", "$HOME", "${HOME}"].iter().any(|p| value.starts_with(p))
        || [".pem", ".key", ".crt", ".der", ".p12", ".pfx"].iter().any(|e| value.ends_with(e))
}

/// Is `value` of the name `name` a secret to hide?
fn secret_value(name: &str, value: &str) -> bool {
    secret_name(name) && !(key_name(&name.to_ascii_lowercase()) && key_file(value))
}

fn header_name(name: &str) -> bool {
    let name = name.trim_start_matches(['"', '\'']).to_ascii_lowercase();
    HEADERS.contains(&name.as_str())
        || name.starts_with("x-") && ["key", "token", "auth", "secret"].iter().any(|part| name.contains(part))
}

/// The values of secret keys in JSON (`"password": "x"`, also with escaped quotes). The output is
/// built in one pass over the line: what lies between the hidden values is copied once, instead of
/// the rest of the line being moved at every value (which took time by the square of its length).
fn json(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    // the part of the line before `copied` is in `out` already
    let mut copied = 0;
    let mut from = 0;
    while let Some(colon) = line[from..].find(':').map(|at| from + at) {
        from = colon + 1;
        let before = line[..colon].trim_end();
        let Some(quote) = ["\\\"", "\""].into_iter().find(|q| before.ends_with(q)) else { continue };
        let inner = &before[..before.len() - quote.len()];
        let Some(open) = inner.rfind(quote) else { continue };
        if !secret_name(&inner[open + quote.len()..]) && &inner[open + quote.len()..] != "auth" {
            continue;
        }
        let after = &line[colon + 1..];
        let value = after.trim_start();
        if !value.starts_with(quote) {
            continue;
        }
        let start = colon + 1 + (after.len() - value.len()) + quote.len();
        let end = closing(&line[start..], quote).map_or(line.trim_end().len().max(start), |n| start + n);
        if end > start && !line[start..].starts_with(HIDDEN) {
            out.push_str(&line[copied..start]);
            out.push_str(&marker(&line[start..end]));
            copied = end;
            from = end;
        }
    }
    out.push_str(&line[copied..]);
    out
}

/// Where the quote that closes a value is: the first one that no backslash escapes.
fn closing(text: &str, quote: &str) -> Option<usize> {
    text.match_indices(quote).map(|(at, _)| at).find(|&at| {
        let slashes = text[..at].chars().rev().take_while(|&c| c == '\\').count();
        slashes % 2 == 0
    })
}

/// The places of the quotes `quote` in `line` that no backslash escapes, in order: what
/// [`closing`] finds, for every place of the line at once (looked up instead of searched again
/// from each opening quote, which took time by the square of the line's length).
fn unescaped(line: &str, quote: u8) -> Vec<usize> {
    let mut slashes = 0usize;
    let mut out = Vec::new();
    for (at, &b) in line.as_bytes().iter().enumerate() {
        if b == quote && slashes.is_multiple_of(2) {
            out.push(at);
        }
        slashes = if b == b'\\' { slashes + 1 } else { 0 };
    }
    out
}

/// The words of a line, as byte ranges. A quoted part belongs to its word.
fn split(line: &str) -> Vec<(usize, usize)> {
    let (doubles, singles) = (unescaped(line, b'"'), unescaped(line, b'\''));
    // the first unescaped quote at or after `from` (an opening quote is never a backslash, so a run of
    // them before the closing one starts after it, as `closing` counts them)
    let next = |quotes: &[usize], from: usize| quotes.get(quotes.partition_point(|&q| q < from)).copied();
    let mut out = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut end = start;
        let mut previous = None;
        while let Some(&(at, c)) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            chars.next();
            end = at + c.len_utf8();
            // an apostrophe inside a word ("user's") opens nothing
            let opens = matches!(c, '"' | '\'')
                && (matches!(previous, None | Some('=' | ':')) || line[start..].starts_with('-'));
            if opens {
                let value_of_name = previous == Some('=');
                match next(if c == '"' { &doubles } else { &singles }, end) {
                    Some(at) => {
                        let stop = at + 1;
                        while chars.peek().is_some_and(|&(i, _)| i < stop) {
                            chars.next();
                        }
                        end = stop;
                    }
                    // a value that was cut off is hidden to the end of the line
                    None if value_of_name => {
                        while chars.next().is_some() {}
                        end = line.trim_end().len();
                    }
                    None => {}
                }
            }
            previous = Some(c);
        }
        out.push((start, end));
    }
    out
}

/// A word without the quotes around it, and where that is in the word.
fn unquoted(word: &str) -> (usize, usize) {
    let start = usize::from(word.starts_with(['"', '\'']));
    let end = if word.len() > start && word.ends_with(['"', '\'']) { word.len() - 1 } else { word.len() };
    (start, end)
}

/// The values of secret names in a word of several `name=value` pairs, with the credentials of an
/// address in it, put in their hidden form; `None` when no pair has a secret name. The pairs are
/// split at `,`, `&`, `;` and `?` (`username=bob,password=x`, `?user=1&token=x`, `host=h;password=x`),
/// and the name is read again after each `=` (`Environment=API_TOKEN=x`, `--env=DB_PASSWORD=x`,
/// `--set=db.password=x`). The value of a name written as an environment variable's is the rest of
/// the word (`Environment=DB_PASSWORD=ab,cd`). One pass over the word.
fn hidden_pairs(core: &str) -> Option<String> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    loop {
        let end = core[start..].find([',', '&', ';', '?']).map_or(core.len(), |at| start + at);
        let part = &core[start..end];
        let mut name_from = 0;
        for (eq, _) in part.match_indices('=') {
            let value = &part[eq + 1..];
            let name = &part[name_from..eq];
            if !value.is_empty() && !value.starts_with(HIDDEN) && secret_value(name, value) {
                // systemd and docker hand a variable everything after its `=`, commas and all (to
                // the quote that began it, `Environment="DB_PASSWORD=a,b"`)
                let quote = name.chars().next().filter(|c| matches!(c, '"' | '\''));
                let to = match quote {
                    _ if !environment_name(name.trim_start_matches(['"', '\''])) => end,
                    Some(q) if core.len() > start + eq + 1 && core.ends_with(q) => core.len() - 1,
                    _ => core.len(),
                };
                ranges.push((start + eq + 1, to));
                break;
            }
            name_from = eq + 1;
        }
        if end == core.len() || ranges.last().is_some_and(|&(_, to)| to + 1 >= core.len()) {
            break;
        }
        start = end + 1;
    }
    if ranges.is_empty() {
        return None;
    }
    if let Some((a, b)) = url(core).filter(|&(_, b)| ranges.first().is_some_and(|&(first, _)| b <= first)) {
        ranges.insert(0, (a, b));
    }
    let mut out = String::with_capacity(core.len());
    let mut copied = 0;
    for (a, b) in ranges {
        out.push_str(&core[copied..a]);
        out.push_str(&marker(&core[a..b]));
        copied = b;
    }
    out.push_str(&core[copied..]);
    Some(out)
}

/// A name written as an environment variable's: capitals, digits and `_`, not beginning with a
/// digit (`DB_PASSWORD`, `API_TOKEN`).
fn environment_name(name: &str) -> bool {
    name.bytes().any(|b| b.is_ascii_uppercase())
        && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

fn words(line: &str, depth: usize) -> String {
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    // the next word is a secret; after a header or `Bearer`, the scheme word is passed first
    let mut next_is_secret = false;
    // the word after a key's option may be the file that holds it
    let mut next_may_be_file = false;
    // `docker login`: its `-p` is a password
    let mut login = false;
    // Samba's `-U`: the next word is `user%password`
    let mut samba_user = false;
    // curl's `-b`/`--cookie`: the next word is a cookie when it has a `=` (else it is a file)
    let mut cookie_next = false;
    let mut after_header = false;
    let mut program = "";
    let spans = split(line);
    for (i, &(start, end)) in spans.iter().enumerate() {
        if start < copied {
            // a pair of the cookie hidden before it
            continue;
        }
        let word = &line[start..end];
        let (from, to) = unquoted(word);
        let core = &word[from..to];
        // the part of the word to put in another form
        let mut change: Option<(usize, usize, String)> = None;
        let secret =
            |a: usize, b: usize| (b > a && !word[a..].starts_with(HIDDEN)).then(|| (a, b, marker(&word[a..b])));
        let lower = core.to_ascii_lowercase();
        if std::mem::take(&mut samba_user) {
            if let Some(at) = core.find('%') {
                change = secret(from + at + 1, to);
            }
        } else if std::mem::take(&mut cookie_next) {
            if core.contains('=') {
                change = secret(from, to);
            }
        } else if std::mem::take(&mut after_header) {
            if SCHEMES.contains(&lower.as_str()) {
                next_is_secret = true;
            } else {
                change = secret(from, to);
            }
        } else if std::mem::take(&mut next_is_secret) {
            if !(std::mem::take(&mut next_may_be_file) && key_file(core)) {
                change = secret(from, to);
            }
        } else if from > 0 && core.contains(char::is_whitespace) && depth < 3 {
            // a command line or a header of its own: `sh -c '...'`, `-H "X-Api-Key: ..."`
            change = Some((from, to, words(core, depth + 1)));
        } else if let Some(at) = cookie_value(line, &spans, i, start + from, &lower) {
            // a cookie header's value: in quotes that begin with the header (its own) to their end,
            // else its own pairs
            let own_quotes = depth > 0 && i == 0;
            let Some(end) = (if own_quotes { Some(line.trim_end().len()) } else { cookie_end(line, &spans, at) })
            else {
                continue;
            };
            out.push_str(&line[copied..at]);
            out.push_str(&marker(&line[at..end]));
            copied = end;
            if own_quotes {
                break;
            }
            continue;
        } else if let Some(Said::Hide(at)) = curl_short(program, core) {
            change = secret(from + at, to);
        } else if let Some((name, value)) = core.split_once('=') {
            let at = from + name.len() + 1;
            let (a, b) = unquoted(value);
            let user = ["-u", "--user"].contains(&name) && value.contains(':')
                || SAMBA.contains(&program) && name == "--user" && value.contains('%')
                || program == "curl" && name == "--cookie" && value.contains('=');
            if (secret_value(name, value) || user) && !value.is_empty() {
                change = secret(at + a, at + b);
            } else if a > 0 && value.contains(char::is_whitespace) && depth < 3 {
                change = Some((at + a, at + b, words(&value[a..b], depth + 1)));
            } else if let Some(new) = hidden_pairs(core) {
                change = Some((from, to, new));
            } else {
                change = url(core).map(|(a, b)| (from + a, from + b, marker(&core[a..b])));
            }
        } else if let Some((a, b)) = url(core) {
            change = secret(from + a, from + b);
        } else if lower.strip_suffix(':').is_some_and(header_name) {
            after_header = true;
        } else if let Some((name, value)) = core.split_once(':').filter(|(name, _)| header_name(name)) {
            if SCHEMES.contains(&value.to_ascii_lowercase().as_str()) {
                next_is_secret = true;
            } else {
                change = secret(from + name.len() + 1, to);
            }
        } else if lower == "bearer"
            || ["-u", "--user"].contains(&core) && spans.get(i + 1).is_some_and(|&(a, b)| line[a..b].contains(':'))
        {
            next_is_secret = true;
        } else if let Some(said) = program_option(program, core, login) {
            match said {
                Said::Hide(at) => change = secret(from + at, to),
                Said::Next => next_is_secret = true,
                Said::SambaUser => samba_user = true,
                Said::Cookie => cookie_next = true,
                Said::Login => login = true,
                Said::NoProgram => program = "",
            }
        } else if core.starts_with('-') && secret_name(core) {
            next_is_secret = true;
            next_may_be_file = key_name(&lower);
        }
        if let Some(known) = known_program(program_name(core.trim_end_matches(';'))) {
            program = known;
            login = false;
        } else if matches!(core, "|" | "||" | "&&" | ";" | "&") || core.ends_with(';') {
            program = "";
            login = false;
        }
        if let Some((a, b, new)) = change {
            out.push_str(&line[copied..start + a]);
            out.push_str(&new);
            copied = start + b;
        }
    }
    out.push_str(&line[copied..]);
    out
}

/// What an option of a program the words know says of the words after it.
enum Said {
    /// The rest of this word, from this place in it, is a secret.
    Hide(usize),
    /// The next word is a secret.
    Next,
    /// The next word is Samba's `user%password`.
    SambaUser,
    /// The next word is a cookie when it has a `=`.
    Cookie,
    /// `docker login`: its `-p` is a password from here on.
    Login,
    /// The word is no option of the program: the program's words have ended (`sshpass`).
    NoProgram,
}

/// What this word says as an option of the program the words are in; `None` when it says nothing
/// of its own, and is read as any other word.
fn program_option(program: &str, core: &str, login: bool) -> Option<Said> {
    let short = core.starts_with('-') && !core.starts_with("--");
    if program == "curl" && ["-b", "--cookie"].contains(&core) {
        Some(Said::Cookie)
    } else if program == "curl" && short {
        curl_short(program, core)
    } else if (MYSQL.contains(&program) || SEVEN_ZIP.contains(&program)) && core.starts_with("-p") {
        Some(Said::Hide(2))
    } else if LDAP.contains(&program) && core == "-w" {
        Some(Said::Next)
    } else if LDAP.contains(&program) && core.starts_with("-w") {
        Some(Said::Hide(2))
    } else if SAMBA.contains(&program) && core == "-U" {
        Some(Said::SambaUser)
    } else if SAMBA.contains(&program) && core.starts_with("-U") && core.contains('%') {
        core.find('%').map(|at| Said::Hide(at + 1))
    } else if program == "sshpass" {
        match core {
            "-p" => Some(Said::Next),
            _ if core.starts_with("-p") => Some(Said::Hide(2)),
            _ if !core.starts_with('-') => Some(Said::NoProgram),
            _ => None,
        }
    } else if PASSWORD_A.contains(&program) && core == "-a" || login && core == "-p" {
        Some(Said::Next)
    } else if LOGIN_P.contains(&program) && core == "login" {
        Some(Said::Login)
    } else if login && short && core.starts_with("-p") {
        Some(Said::Hide(2))
    } else {
        None
    }
}

/// curl's short options that take a login or a cookie, also after other letters: `-uname:password`,
/// `-sSuname:password`, `-bname=value`, `-sbname=value`, and `-sb` before the cookie's word.
fn curl_short(program: &str, core: &str) -> Option<Said> {
    if program != "curl" || !core.starts_with('-') || core.starts_with("--") {
        return None;
    }
    let letters = core[1..].find(|c: char| !c.is_ascii_alphabetic()).map_or(core.len(), |at| at + 1);
    let at = core[1..letters].find(['u', 'b'])? + 2;
    let rest = &core[at..];
    match core.as_bytes()[at - 1] {
        b'b' if rest.is_empty() => Some(Said::Cookie),
        b'b' => rest.contains('=').then_some(Said::Hide(at)),
        _ => rest.contains(':').then_some(Said::Hide(at)),
    }
}

/// The program of this name, when it is one whose options the words know.
fn known_program(name: &str) -> Option<&'static str> {
    MYSQL
        .iter()
        .chain(&["sshpass", "curl"])
        .chain(&PASSWORD_A)
        .chain(&LOGIN_P)
        .chain(&SEVEN_ZIP)
        .chain(&SAMBA)
        .chain(&LDAP)
        .find(|k| **k == name)
        .copied()
}

/// Where the value of a `Cookie` header begins in the line, when this word is its name
/// (`Cookie: a=b`, `Cookie:a=b`) and the value has a `=`.
fn cookie_value(line: &str, spans: &[(usize, usize)], i: usize, at: usize, lower: &str) -> Option<usize> {
    let rest = lower.strip_prefix(COOKIE)?.strip_prefix(':')?;
    let from = if rest.is_empty() { spans.get(i + 1)?.0 } else { at + COOKIE.len() + 1 };
    let end = line.trim_end().len();
    (from < end && line[from..end].contains('=') && !line[from..].starts_with(HIDDEN)).then_some(from)
}

/// Where the pairs of a cookie header that stands without quotes of its own end, its value beginning
/// at `at`: the word it begins in, then each next word with a `=` while the one before ended with
/// `;` (`Cookie: a=1; b=2 https://host/` keeps the address). A word with `://` is an address, never
/// a pair. `None` when its first word is no pair.
fn cookie_end(line: &str, spans: &[(usize, usize)], at: usize) -> Option<usize> {
    let pair = |word: &str| word.contains('=') && !word.contains("://");
    let mut j = spans.iter().position(|&(a, b)| a <= at && at < b)?;
    let end_of = |j: usize| spans[j].0 + unquoted(&line[spans[j].0..spans[j].1]).1;
    if !pair(&line[at..end_of(j)]) {
        return None;
    }
    while line[..end_of(j)].ends_with(';') && spans.get(j + 1).is_some_and(|&(a, b)| pair(&line[a..b])) {
        j += 1;
    }
    Some(end_of(j))
}

/// The file name of a program given by its path.
fn program_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Where the part of an address that names its host ends, as in `common::without_credentials`.
fn authority_end(rest: &str) -> usize {
    rest.find(|c: char| matches!(c, '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>') || c.is_whitespace())
        .unwrap_or(rest.len())
}

/// The credentials of a URL in this word: what stands between `://` and the `@` of the host.
fn url(word: &str) -> Option<(usize, usize)> {
    let start = word.find("://")? + 3;
    let authority = &word[start..start + authority_end(&word[start..])];
    Some((start, start + authority.rfind('@')?))
}

/// The secret in the path of a service's address: the id and token of a Discord or Slack webhook
/// (`https://discord.com/api/webhooks/ID/TOKEN`, `https://hooks.slack.com/services/T/B/TOKEN`) and a
/// Telegram bot's token (`https://api.telegram.org/botTOKEN/sendMessage`). The host stays.
fn service_secret(word: &str) -> Option<(usize, usize)> {
    let start = word.find("://")? + 3;
    let host_end = start + authority_end(&word[start..]);
    let authority = &word[start..host_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let rest = &word[host_end..];
    let path = &rest[..rest
        .find(|c: char| matches!(c, '?' | '#' | '"' | '\'' | '<' | '>' | ',') || c.is_whitespace())
        .unwrap_or(rest.len())];
    let (a, b) = if DISCORD.contains(&host.as_str()) && path.starts_with("/api/") {
        let at = path.find("/webhooks/")? + "/webhooks/".len();
        (at, path.len())
    } else if host == "hooks.slack.com" {
        (path.strip_prefix("/services/").map(|_| "/services/".len())?, path.len())
    } else if host == "api.telegram.org" {
        let at = ["/bot", "/file/bot"].iter().find(|p| path.starts_with(**p))?.len();
        (at, path[at..].find('/').map_or(path.len(), |n| at + n))
    } else {
        return None;
    };
    (b > a).then_some((host_end + a, host_end + b))
}

/// The line with the secret in each service's address ([`service_secret`]) hidden. It is looked
/// for in the whole line, after the words, so an address is read the same in every place it stands.
/// Each address is read only up to the next `://`, so the line is read once however many there are,
/// and where two secrets touch, they are hidden as one.
fn services(line: &str) -> String {
    let starts: Vec<usize> = line.match_indices("://").map(|(at, _)| at).collect();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (i, &at) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(line.len(), |&next| next);
        let Some((a, b)) = service_secret(&line[at..end]).map(|(a, b)| (at + a, at + b)) else { continue };
        if line[a..].starts_with(HIDDEN) {
            continue;
        }
        match ranges.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => ranges.push((a, b)),
        }
    }
    if ranges.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    for (a, b) in ranges {
        out.push_str(&line[copied..a]);
        out.push_str(&marker(&line[a..b]));
        copied = b;
    }
    out.push_str(&line[copied..]);
    out
}

/// The arguments of a process that are secrets and hold spaces, each with what stands before it in
/// the command line as it is quoted (arguments joined by spaces): `("--password ", "a b")`,
/// `("--password=", "a b")`, `("-p", "a b")` for mysql. In that quote nothing shows where such a
/// value ends, so [`text`] cannot find it; [`hide_known`] hides it where it follows what stands before
/// it, that is where this process's command line is quoted, and nowhere else.
pub fn spaced_arguments(args: &[String]) -> Vec<(String, String)> {
    let program = args.first().map(|a| program_name(a)).unwrap_or_default();
    let mut found = Vec::new();
    for (i, arg) in args.iter().enumerate().skip(1) {
        let before = args[i - 1].as_str();
        let login = LOGIN_P.contains(&program) && args.iter().any(|a| a == "login");
        let value = if before.starts_with('-') && !before.contains('=') && secret_value(before, arg)
            || before == "-p" && (program == "sshpass" || login)
            || before == "-a" && PASSWORD_A.contains(&program)
            || ["-u", "--user"].contains(&before) && arg.contains(':')
            || before == "-w" && LDAP.contains(&program)
        {
            Some((format!("{before} "), arg.as_str()))
        } else if MYSQL.contains(&program) {
            arg.strip_prefix("-p").map(|value| ("-p".to_string(), value))
        } else {
            arg.split_once('=')
                .filter(|(name, value)| secret_value(name, value))
                .map(|(name, value)| (format!("{name}="), value))
        };
        if let Some((before, value)) = value.filter(|(_, v)| v.contains(char::is_whitespace)) {
            found.push((before, value.to_string()));
        }
    }
    found
}

/// Hide each of these values (from [`spaced_arguments`]) where it follows what stood before it in its
/// command line. The text around it, and the same characters anywhere else, stay as they are.
pub fn hide_known(s: &mut String, values: &[(String, String)]) {
    for (before, value) in values {
        let quoted = format!("{before}{value}");
        if s.contains(&quoted) {
            *s = s.replace(&quoted, &format!("{before}{}", marker(value)));
        }
    }
}

/// The most secrets with spaces one process may add to [`Known`], and all processes together. Each
/// is searched for in every text of the report, so their number is what that costs; normally a
/// computer has none or a few.
pub const SPACED_PER_PROCESS: usize = 16;
pub const SPACED_IN_ALL: usize = 64;

/// The secrets with spaces of all processes ([`spaced_arguments`]), to hide in the report. When a
/// process has more than [`SPACED_PER_PROCESS`] of them, or all together more than
/// [`SPACED_IN_ALL`], they are not searched for one by one: everything after a secret's option is
/// hidden to the end of its line instead ([`Known::is_wide`]). More is hidden then, never less.
#[derive(Debug, Clone, Default)]
pub struct Known {
    values: Vec<(String, String)>,
    wide: bool,
}

impl Known {
    /// From the command lines of the processes.
    pub fn of<'a>(command_lines: impl IntoIterator<Item = &'a [String]>) -> Known {
        Known::of_secrets(command_lines.into_iter().map(spaced_arguments))
    }

    /// From what [`spaced_arguments`] found in each command line (for a command line that was cut,
    /// what it found before the cut: `ProcInfo::spaced_secrets`).
    pub fn of_secrets(each: impl IntoIterator<Item = Vec<(String, String)>>) -> Known {
        let mut values: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
        let mut wide = false;
        for mut found in each {
            found.sort();
            found.dedup();
            if found.len() > SPACED_PER_PROCESS {
                wide = true;
                break;
            }
            values.extend(found);
            if values.len() > SPACED_IN_ALL {
                wide = true;
                break;
            }
        }
        if wide {
            return Known { values: Vec::new(), wide };
        }
        Known { values: values.into_iter().collect(), wide }
    }

    /// Too many to search for one by one: everything after a secret's option is hidden.
    pub fn is_wide(&self) -> bool {
        self.wide
    }

    /// Hide them in `s` (as [`hide_known`] does, or, when wide, everything after a secret's option
    /// to the end of its line).
    pub fn hide(&self, s: &mut String) {
        if self.wide {
            let new: String = s.split_inclusive('\n').map(hide_after_secret_option).collect();
            if new != *s {
                *s = new;
            }
        } else {
            hide_known(s, &self.values);
        }
    }
}

/// The line with everything after its first secret option hidden, to the end of the line: a secret
/// value of `--password=`, of `--password ` and the like, of `-p`, `-a`, `-u` and `--user`, and of
/// mysql's `-pVALUE`, however many words it has. Every word of the line is looked at, also inside
/// quotes and after `name=` (`cmdline="tool --password a b"`), since a quoted command line is where
/// such values are.
fn hide_after_secret_option(line: &str) -> String {
    let body = line.trim_end_matches(['\n', '\r']);
    // the words of the line as they stand, with where each starts
    let words: Vec<(usize, &str)> =
        body.split_whitespace().map(|w| (w.as_ptr() as usize - body.as_ptr() as usize, w)).collect();
    for (i, &(start, word)) in words.iter().enumerate() {
        // the word, and what follows each `name=` or quote in it
        let mut candidates = vec![(start, word)];
        let mut rest = (start, word);
        loop {
            let trimmed = rest.1.trim_start_matches(['"', '\'']);
            let at = rest.0 + rest.1.len() - trimmed.len();
            if trimmed.len() != rest.1.len() {
                candidates.push((at, trimmed));
            }
            match trimmed.split_once('=') {
                Some((name, value)) if !secret_value(name, value) && !value.is_empty() => {
                    rest = (at + name.len() + 1, value);
                    candidates.push(rest);
                }
                _ => break,
            }
        }
        for (at, candidate) in candidates {
            let candidate = candidate.trim_end_matches(['"', '\'']);
            let value_from = match candidate.split_once('=') {
                Some((name, value)) if secret_value(name, value) && !value.is_empty() => Some(at + name.len() + 1),
                _ if candidate.starts_with('-')
                    && (secret_name(candidate) || ["-p", "-a", "-u", "--user"].contains(&candidate)) =>
                {
                    words.get(i + 1).map(|&(next, _)| next)
                }
                _ if candidate.len() > 2 && candidate.starts_with("-p") && !candidate.starts_with("--") => Some(at + 2),
                _ => None,
            };
            let Some(mut from) = value_from.filter(|from| *from < body.len()) else { continue };
            // a value a module already hid stays as it is, and what follows it is hidden too: it may
            // be the rest of the same value, or the next one
            if body[from..].starts_with(HIDDEN) {
                let marker_end = body[from..].find(char::is_whitespace).map_or(body.len(), |n| from + n);
                from = marker_end + body[marker_end..].len() - body[marker_end..].trim_start().len();
                if from >= body.len() {
                    continue;
                }
            }
            return format!("{}{}{}", &body[..from], marker(&body[from..]), &line[body.len()..]);
        }
    }
    line.to_string()
}

/// What a text is replaced by when hiding its secrets failed inside ([`hide_guarded`]): nothing of
/// the text is shown, since nobody can tell what in it was secret.
pub const UNCHECKED: &str = "<hidden: this text could not be checked for secrets>";

thread_local! {
    /// Is this thread hiding a text with [`hide_guarded`]? Then a crash prints nothing of it.
    static GUARDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`Known::hide`] and [`hide`] on `text`, and if that crashes, `text` replaced by [`UNCHECKED`].
/// True when it crashed. The message of such a crash is not printed: a panic's message may quote
/// the text it was given. `crash_on`: for tests, a text that makes it crash (see
/// `TimeLimits::test_redaction_crash`).
pub fn hide_guarded(text: &mut String, spaced: &Known, crash_on: Option<&str>) -> bool {
    static QUIET: std::sync::Once = std::sync::Once::new();
    QUIET.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if GUARDING.with(std::cell::Cell::get) {
                eprintln!("scanner: hiding the secrets of a text failed inside; the text is left out");
            } else {
                before(info);
            }
        }));
    });
    GUARDING.with(|g| g.set(true));
    let mut work = std::mem::take(text);
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if crash_on.is_some_and(|c| !c.is_empty() && work.contains(c)) {
            panic!("a crash for a test");
        }
        spaced.hide(&mut work);
        hide(&mut work);
        work
    }));
    GUARDING.with(|g| g.set(false));
    match ran {
        Ok(done) => {
            *text = done;
            false
        }
        Err(_) => {
            *text = UNCHECKED.to_string();
            true
        }
    }
}
