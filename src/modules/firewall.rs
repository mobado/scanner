//! The firewall (part of `net_proc`): whether anything blocks incoming connections at all, rules
//! that let internet addresses in, and every accept rule (for the baseline). Read from the loaded
//! rules (as root: nftables and the old iptables-legacy), otherwise from the settings of nftables,
//! ufw and firewalld.

use super::common::clip;
use super::net_proc::MODULE;
use super::netwatch::is_public;
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// What a rule set does with incoming traffic.
#[derive(Debug, Default, PartialEq)]
pub struct Ruleset {
    /// Something drops incoming traffic that no rule allows.
    pub protects: bool,
    /// Incoming rules that accept traffic from an internet address.
    pub public_allows: Vec<String>,
    /// Every accept rule without counters, as "incoming ..." or "other ...", and "redirect ..." for
    /// those of `public_redirects`.
    pub accepts: BTreeSet<String>,
    /// Rules that send what comes from a certain internet address to a port of this computer, as
    /// "table ..., chain ...: ...": a door for one address that no accept rule shows.
    pub public_redirects: BTreeSet<String>,
}

impl Ruleset {
    pub fn merge(&mut self, other: Ruleset) {
        self.protects |= other.protects;
        self.public_allows.extend(other.public_allows);
        self.accepts.extend(other.accepts);
        self.public_redirects.extend(other.public_redirects);
    }
}

/// One chain of a table, with its rules.
#[derive(Default)]
struct Chain {
    /// The chain the kernel runs for incoming packets, or one named after it.
    incoming: bool,
    rules: Vec<String>,
}

/// An accept rule in the form the baseline compares. Docker and libvirt write rules with each
/// container's address and interface; in their chains, private addresses and random interface names
/// are removed, so a new container is not a new kind of rule. `DOCKER-USER` holds rules users write
/// themselves and is compared as is.
pub fn comparable_rule(rule: &str) -> String {
    let Some((head, body)) = rule.split_once(": ") else { return rule.to_string() };
    let words: Vec<&str> = head.split_whitespace().collect();
    let Some((chain, table)) = words.split_last() else { return rule.to_string() };
    let theirs = (chain.starts_with("DOCKER") && *chain != "DOCKER-USER")
        || chain.starts_with("LIBVIRT_")
        || table.iter().any(|w| w.starts_with("libvirt") || w.starts_with("docker"));
    if !theirs {
        return rule.to_string();
    }
    let body: Vec<String> = body
        .split_whitespace()
        .map(|word| {
            let core = word.trim_matches(['"', ',', '{', '}']);
            let address = core.split('/').next().unwrap_or(core);
            let plain = if core.starts_with("veth") {
                "veth*"
            } else if core
                .strip_prefix("br-")
                .is_some_and(|id| id.len() >= 8 && id.chars().all(|c| c.is_ascii_hexdigit()))
            {
                "br-*"
            } else if address.parse::<IpAddr>().is_ok_and(|ip| !is_public(&ip) && !ip.is_unspecified()) {
                return word.replace(address, "<address>");
            } else {
                return word.to_string();
            };
            word.replace(core, plain)
        })
        .collect();
    format!("{head}: {}", body.join(" "))
}

/// Is this table or chain one that Docker, libvirt or another virtualisation tool manages? Each new
/// container or machine gives new rules there.
pub(crate) fn is_managed(name: &str) -> bool {
    const MANAGED: [&str; 5] = ["docker", "libvirt", "incus", "lxc", "netavark"];
    MANAGED.iter().any(|m| name.to_lowercase().contains(m))
}

/// Does a rule's "redirect to :22", "dnat to ..." or "dnat ip to ..." send traffic elsewhere (not
/// "icmp type redirect")?
pub(crate) fn redirects(rule: &str) -> bool {
    let words: Vec<&str> = rule.split_whitespace().collect();
    let redirect = words.iter().position(|w| *w == "redirect").is_some_and(|i| i == 0 || words[i - 1] != "type");
    (words.contains(&"dnat") || redirect) && !rule.starts_with("type ")
}

/// Does a rule that redirects send the traffic to this computer itself?
fn stays_here(rule: &str) -> bool {
    match rule.split_once(" dnat ") {
        Some((_, to)) => to.split_whitespace().any(|w| w.starts_with("127.") || w.starts_with("[::1]") || w == "::1"),
        None => !rule.starts_with("dnat "),
    }
}

/// A rule without its packet counter, rule number and remaining time.
pub(crate) fn without_counter(rule: &str) -> String {
    let rule = rule.split(" # handle ").next().unwrap_or(rule);
    let words: Vec<&str> = rule.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        match words[i] {
            "counter" => i += if words.get(i + 1) == Some(&"packets") { 5 } else { 1 },
            "expires" => i += 2,
            word => {
                out.push(word);
                i += 1;
            }
        }
    }
    out.join(" ")
}

/// The addresses of a list such as "1.2.3.4, 10.0.0.0/8, 192.0.2.1-192.0.2.9".
fn addresses(list: &str) -> impl Iterator<Item = IpAddr> + '_ {
    list.split(',').filter_map(|a| a.split_whitespace().next()?.split(['/', '-']).next()?.parse().ok())
}

/// The source addresses of an nftables rule ("ip saddr 1.2.3.4", "ip saddr { a, b }", or
/// "ip saddr @name" with the set's members).
fn sources(rule: &str, sets: &BTreeMap<String, String>) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for (_, rest) in ["ip saddr ", "ip6 saddr "].iter().filter_map(|key| rule.split_once(key)) {
        let list = if let Some(set) = rest.strip_prefix('{') {
            set.split('}').next().unwrap_or("")
        } else if let Some(name) = rest.strip_prefix('@') {
            sets.get(name.split_whitespace().next().unwrap_or("")).map(String::as_str).unwrap_or("")
        } else {
            rest.split_whitespace().next().unwrap_or("")
        };
        out.extend(addresses(list));
    }
    out
}

/// Chains that incoming packets reach: the incoming ones and those they jump to.
fn reached(chains: &BTreeMap<String, Chain>, targets: impl Fn(&str) -> Vec<String>) -> BTreeSet<String> {
    let mut found: BTreeSet<String> = chains.iter().filter(|(_, c)| c.incoming).map(|(n, _)| n.clone()).collect();
    let mut queue: Vec<String> = found.iter().cloned().collect();
    while let Some(name) = queue.pop() {
        for next in chains.get(&name).into_iter().flat_map(|c| &c.rules).flat_map(|r| targets(r)) {
            if chains.contains_key(&next) && found.insert(next.clone()) {
                queue.push(next);
            }
        }
    }
    found
}

/// A rule that only lets replies to this computer's own connections through.
fn replies_only(rule: &str) -> bool {
    let rule = rule.to_ascii_lowercase();
    ["ct state ", "--ctstate ", "--state "].iter().any(|key| {
        rule.split_once(key).is_some_and(|(_, rest)| {
            let states = if let Some(set) = rest.strip_prefix('{') {
                set.split('}').next().unwrap_or("")
            } else {
                rest.split_whitespace().next().unwrap_or("")
            };
            !states.contains("new") && !states.contains('!')
        })
    })
}

/// Evaluate one table's chains: which accept rules there are, and who they let in.
fn judge_table(table: &str, chains: &BTreeMap<String, Chain>, sets: &BTreeMap<String, String>, out: &mut Ruleset) {
    let jumps = |rule: &str| -> Vec<String> {
        let words: Vec<&str> = rule.split_whitespace().collect();
        words
            .windows(2)
            .filter(|w| w[0] == "jump" || w[0] == "goto")
            .map(|w| w[1].trim_matches([',', '}']).to_string())
            .collect()
    };
    let incoming = reached(chains, jumps);
    for (name, chain) in chains {
        let into = incoming.contains(name);
        for rule in &chain.rules {
            let accepts = rule.split_whitespace().any(|w| w.trim_matches([',', '}']) == "accept");
            let door = redirects(rule)
                && stays_here(rule)
                && !is_managed(table)
                && !is_managed(name)
                && sources(rule, sets).iter().any(is_public);
            if !accepts && !door {
                continue;
            }
            // a named set's members belong to the rule: a new member is a new permission
            let members: Vec<String> = rule
                .split_whitespace()
                .filter_map(|w| w.strip_prefix('@'))
                .filter_map(|n| sets.get(n.trim_matches([',', '}'])).map(|m| format!("[@{n} = {m}]")))
                .collect();
            let shown = format!("{rule} {}", members.join(" "));
            if door {
                out.accepts.insert(format!("redirect {table} {name}: {}", shown.trim_end()));
                out.public_redirects.insert(format!("table {table}, chain {name}: {rule}"));
                continue;
            }
            out.accepts.insert(format!(
                "{} {table} {name}: {}",
                if into { "incoming" } else { "other" },
                shown.trim_end()
            ));
            if into && !replies_only(rule) && sources(rule, sets).iter().any(is_public) {
                out.public_allows.push(format!("chain {name}: {}", shown.trim_end()));
            }
        }
    }
}

/// Read the output of `nft list ruleset` (or an nftables settings file).
pub fn read_ruleset(text: &str) -> Ruleset {
    let mut out = Ruleset::default();
    let mut table = String::new();
    let mut chains: BTreeMap<String, Chain> = BTreeMap::new();
    let mut sets: BTreeMap<String, String> = BTreeMap::new();
    let mut chain = String::new();
    // the set being read: its name and text so far
    let mut set: Option<(String, String, i32)> = None;
    let braces = |l: &str| l.matches('{').count() as i32 - l.matches('}').count() as i32;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if let Some((name, body, depth)) = &mut set {
            body.push(' ');
            body.push_str(line);
            *depth += braces(line);
            if *depth <= 0 {
                if let Some((_, rest)) = body.split_once("elements = {") {
                    let list = rest.split('}').next().unwrap_or("");
                    let members: BTreeSet<String> =
                        list.split(',').map(without_counter).filter(|m| !m.is_empty()).collect();
                    sets.insert(name.clone(), members.into_iter().collect::<Vec<_>>().join(", "));
                }
                set = None;
            }
        } else if let Some(rest) = line.strip_prefix("table ") {
            judge_table(&table, &chains, &sets, &mut out);
            table = rest.split('{').next().unwrap_or("").trim().to_string();
            chains.clear();
            sets.clear();
        } else if let Some(rest) =
            line.strip_prefix("set ").or_else(|| line.strip_prefix("map ")).filter(|r| r.ends_with('{'))
        {
            set = Some((rest.trim_end_matches('{').trim().to_string(), String::new(), 1));
        } else if let Some(rest) = line.strip_prefix("chain ") {
            chain = rest.split('{').next().unwrap_or("").trim().to_string();
            let named_incoming = chain.to_ascii_lowercase().contains("input");
            chains.entry(chain.clone()).or_default().incoming = named_incoming;
        } else if line == "}" {
            chain.clear();
        } else if line.starts_with("type ") && line.contains("hook ") {
            let hooked = line.contains("hook input");
            chains.entry(chain.clone()).or_default().incoming = hooked;
            out.protects |= hooked && line.contains("policy drop");
        } else if !chain.is_empty() {
            let rule = without_counter(line);
            let entry = chains.entry(chain.clone()).or_default();
            // "policy drop;" may be on its own line in a settings file
            out.protects |= entry.incoming
                && (rule.starts_with("policy drop")
                    || ["drop", "reject"].contains(&rule.split_whitespace().next().unwrap_or("")));
            entry.rules.push(rule);
        }
    }
    judge_table(&table, &chains, &sets, &mut out);
    out
}

/// Parse the output of `iptables-legacy-save` (`family` "ip") or `ip6tables-legacy-save` ("ip6").
pub fn read_iptables(saved: &str, family: &str) -> Ruleset {
    let mut out = Ruleset::default();
    let mut table = "";
    let mut chains: BTreeMap<String, Chain> = BTreeMap::new();
    for line in saved.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            table = name;
            chains.clear();
        } else if let Some(rest) = line.strip_prefix(':') {
            let mut words = rest.split_whitespace();
            let name = words.next().unwrap_or("").to_string();
            let incoming = table == "filter" && name.to_ascii_lowercase().contains("input");
            out.protects |= table == "filter" && name == "INPUT" && words.next() == Some("DROP");
            chains.entry(name).or_default().incoming = incoming;
        } else if let Some(rest) = line.strip_prefix("-A ") {
            let (name, rule) = rest.split_once(' ').unwrap_or((rest, ""));
            chains.entry(name.to_string()).or_default().rules.push(rule.to_string());
        } else if line == "COMMIT" {
            let jumps = |rule: &str| -> Vec<String> {
                let words: Vec<&str> = rule.split_whitespace().collect();
                words.windows(2).filter(|w| w[0] == "-j" || w[0] == "-g").map(|w| w[1].to_string()).collect()
            };
            let incoming = reached(&chains, jumps);
            for (name, chain) in &chains {
                let into = table == "filter" && incoming.contains(name);
                for rule in &chain.rules {
                    let words: Vec<&str> = rule.split_whitespace().collect();
                    let target = words.windows(2).find(|w| w[0] == "-j").map(|w| w[1]);
                    // a drop rule without any condition
                    let bare =
                        matches!(words.as_slice(), ["-j", "DROP" | "REJECT"] | ["-j", "REJECT", "--reject-with", _]);
                    out.protects |= table == "filter" && chain.incoming && bare;
                    let from_public = words.iter().enumerate().any(|(i, w)| {
                        matches!(*w, "-s" | "--source")
                            && (i == 0 || words[i - 1] != "!")
                            && words.get(i + 1).is_some_and(|list| addresses(list).any(|a| is_public(&a)))
                    });
                    let to_loopback = words.windows(2).any(|w| {
                        w[0] == "--to-destination"
                            && w[1]
                                .trim_start_matches('[')
                                .split(']')
                                .next()
                                .is_some_and(|a| a.starts_with("127.") || a == "::1")
                    });
                    if from_public
                        && !is_managed(name)
                        && (target == Some("REDIRECT") || target == Some("DNAT") && to_loopback)
                    {
                        // told by `netwatch` with every other rule of this old firewall
                        out.accepts.insert(format!("redirect iptables-legacy {family} {table} {name}: {rule}"));
                    }
                    if target != Some("ACCEPT") {
                        continue;
                    }
                    out.accepts.insert(format!(
                        "{} iptables-legacy {family} {table} {name}: {rule}",
                        if into { "incoming" } else { "other" }
                    ));
                    if into && from_public && !replies_only(rule) {
                        out.public_allows.push(format!("chain {name}: {rule}  (iptables-legacy)"));
                    }
                }
            }
            chains.clear();
        }
    }
    out
}

/// The output of `iptables-legacy-save` and its IPv6 counterpart, and why either could not be run.
/// Only run when the old system has tables loaded: running it otherwise could make the kernel load
/// them.
pub(crate) fn legacy_saved(ctx: &ScanCtx) -> (Vec<(&'static str, String)>, Vec<String>) {
    let (mut saved, mut failed) = (Vec::new(), Vec::new());
    if !ctx.sys.is_live() || !ctx.privileged {
        return (saved, failed);
    }
    for (family, program, loaded) in [
        ("ip", "iptables-legacy-save", "/proc/net/ip_tables_names"),
        ("ip6", "ip6tables-legacy-save", "/proc/net/ip6_tables_names"),
    ] {
        if !ctx.sys.read_string(loaded).map(|t| !t.trim().is_empty()).unwrap_or(false) {
            continue;
        }
        match crate::external_tools::find_binary(program)
            .ok_or_else(|| "not installed".to_string())
            .and_then(|p| crate::external_tools::run_checked(&p, &[], 30))
        {
            Ok(text) => saved.push((family, text)),
            Err(why) => failed.push(format!("{program}: {why}")),
        }
    }
    (saved, failed)
}

/// The loaded rules, if either system could be queried. An error when one of them could not: what
/// was read from the other is not the whole firewall.
fn loaded_rules(ctx: &ScanCtx) -> Result<Option<Ruleset>, String> {
    if !ctx.sys.is_live() || !ctx.privileged {
        return Ok(None);
    }
    let (legacy, mut failed) = legacy_saved(ctx);
    let mut nft = None;
    if let Some(program) = crate::external_tools::find_binary("nft") {
        match crate::external_tools::run_checked(&program, &["list", "ruleset"], 30) {
            Ok(text) => nft = Some(read_ruleset(&text)),
            Err(why) => failed.insert(0, format!("nft: {why}")),
        }
    }
    if !failed.is_empty() {
        return Err(failed.join("; "));
    }
    if nft.is_none() && legacy.is_empty() {
        return Ok(None);
    }
    let mut rules = nft.unwrap_or_default();
    for (family, saved) in legacy {
        rules.merge(read_iptables(&saved, family));
    }
    Ok(Some(rules))
}

/// What the settings enable, without querying the kernel.
fn from_settings(ctx: &ScanCtx) -> Vec<String> {
    let mut on = Vec::new();
    let enabled = |unit: &str| {
        ["sysinit.target.wants", "multi-user.target.wants", "basic.target.wants"].iter().any(|d| {
            ctx.sys.read_link(format!("/etc/systemd/system/{d}/{unit}")).is_some()
                || ctx.sys.exists(format!("/etc/systemd/system/{d}/{unit}"))
        })
    };
    if ctx
        .sys
        .read_string("/etc/ufw/ufw.conf")
        .map(|t| t.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")))
        .unwrap_or(false)
    {
        on.push("ufw is switched on".to_string());
    }
    if enabled("nftables.service")
        && ctx
            .sys
            .read_string("/etc/nftables.conf")
            .map(|t| read_ruleset(&t).protects || t.contains("include "))
            .unwrap_or(false)
    {
        on.push("nftables loads rules from /etc/nftables.conf".to_string());
    }
    // firewalld is a Python program, so its file proves nothing; a root process with that name can
    // only have been started by root
    if enabled("firewalld.service") || ctx.processes.iter().any(|p| p.uid == 0 && p.comm == "firewalld") {
        on.push("firewalld is switched on".to_string());
    }
    on
}

/// Ports that listen on every network, for the finding's evidence.
fn open_ports(col: &Collector) -> String {
    let ports: BTreeSet<(u16, String)> = col
        .inventory
        .connections
        .iter()
        .filter(|c| c.listening && matches!(c.local_addr.as_str(), "0.0.0.0" | "::" | "[::]" | "*"))
        .map(|c| (c.local_port, format!("{}/{}", c.proto.trim_end_matches('6'), c.local_port)))
        .collect();
    let list: Vec<String> = ports.into_iter().map(|p| p.1).collect::<BTreeSet<_>>().into_iter().collect();
    if list.is_empty() {
        "no port listens to every network right now".to_string()
    } else {
        format!("listening to every network: {}", clip(&list.join(", "), 400))
    }
}

/// The chain a rule of the baseline's form belongs to: the last word before the colon.
fn chain_of(rule: &str) -> &str {
    rule.split_once(": ").and_then(|(head, _)| head.split_whitespace().last()).unwrap_or("")
}

/// The accept rules that ufw's own files give: those in its `before` chains, when `before.rules`
/// and `before6.rules` are as the package ships them (checked by dpkg's records). A person's own
/// rule (`ufw allow 22`) is in another chain, and an edited file counts for nothing.
pub fn packaged_rules(ctx: &ScanCtx, accepts: &BTreeSet<String>) -> Option<Vec<String>> {
    use crate::pkgverify::{verify_paths, Verdict};
    let files = ["/etc/ufw/before.rules".to_string(), "/etc/ufw/before6.rules".to_string()];
    let verdicts = verify_paths(ctx.sys, &files, std::time::SystemTime::UNIX_EPOCH);
    let unchanged = files
        .iter()
        .all(|f| matches!(verdicts.get(f), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })));
    unchanged.then(|| {
        accepts.iter().filter(|r| matches!(chain_of(r), "ufw-before-input" | "ufw6-before-input")).cloned().collect()
    })
}

pub(crate) fn run(ctx: &ScanCtx, col: &mut Collector) {
    let (live, unread) = match loaded_rules(ctx) {
        Ok(rules) => (rules, false),
        Err(why) => {
            col.gap(format!("Firewall: NOT CHECKED – the loaded rules could not be read ({why}; this needs root with network administration rights). Only the settings files were looked at, and the rules are not compared with the baseline."));
            (None, true)
        }
    };
    if let Some(rules) = &live {
        col.inventory.firewall_rules = Some(rules.accepts.iter().cloned().collect());
        col.inventory.firewall_packaged = packaged_rules(ctx, &rules.accepts);
        if !rules.public_allows.is_empty() {
            col.push(
                Finding::new(Severity::Medium, MODULE, "NET-FIREWALL-ALLOW", "The firewall lets certain internet addresses in")
                    .evidence(clip(&rules.public_allows.join("\n"), 900))
                    .about(&rules.public_allows)
                    .description("These rules accept connections from an address on the internet, to every port or to the ports they name. A server of your own or a VPN may need one; an intruder adds one to get back in.")
                    .verify("nft list ruleset")
                    .verify("iptables-legacy-save"),
            );
        }
    }
    let settings = from_settings(ctx);
    let protects = live.as_ref().map(|r| r.protects).unwrap_or(false) || live.is_none() && !settings.is_empty();
    // only a certain answer is recorded in the baseline
    if ctx.privileged && !unread {
        col.inventory.boot.insert("firewall".into(), if protects { "on" } else { "off" }.into());
    }
    if protects {
        return;
    }
    let (severity, how) = if live.is_some() {
        (Severity::Low, "the loaded rules refuse no incoming traffic")
    } else if unread {
        (Severity::Info, "ufw, nftables and firewalld are not switched on, and the loaded rules could not be read")
    } else if ctx.privileged {
        (Severity::Low, "ufw, nftables and firewalld are not switched on")
    } else {
        (Severity::Info, "ufw, nftables and firewalld are not switched on (run as root to see the loaded rules)")
    };
    col.push(
        Finding::new(severity, MODULE, "NET-NO-FIREWALL", "No firewall stops incoming connections")
            .evidence(format!("{how}\n{}", open_ports(col)))
            .description("Every program that listens can be reached from the networks this computer joins. A home router protects against the internet, not against others on the same network. A simple choice: sudo apt install ufw && sudo ufw enable.")
            .verify("nft list ruleset")
            .verify("ufw status verbose"),
    );
}
