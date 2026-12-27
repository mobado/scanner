//! Merges net_proc's one-finding-per-port noise: all unknown ports of one program become one
//! finding, and all ownerless sockets explained by NFS become one finding.

use super::Collector;
use crate::finding::{Finding, Severity};
use crate::verify::Verify;

/// Short notes for well-known services that show up as unknown ports.
fn service_note(name: &str) -> Option<&'static str> {
    match name {
        "rpcbind" | "rpc.statd" => Some(
            " rpcbind and rpc.statd are the helpers for NFSv3 mounts and NFS file locking, so they are expected when you mount NFS shares. If you only use NFSv4 you can switch them off with: systemctl disable --now rpcbind.socket rpcbind.service rpc-statd.service (as root).",
        ),
        "dnsmasq" => Some(" This dnsmasq is probably the one libvirt/virt-manager starts for its virtual network (check the command line in the evidence)."),
        "tailscaled" => Some(" tailscaled is the Tailscale VPN daemon."),
        _ => None,
    }
}

// What is grouped, and how, goes by the finding's values (program, process, port), never by its
// title or evidence, which a program's name or command line shapes.

/// The process of a finding, as text for the commands to verify it.
fn pid_of(f: &Finding) -> String {
    f.pid.map_or_else(|| "?".to_string(), |pid| pid.to_string())
}

/// The key port findings are grouped by: the program, its file, or the process when both are unknown.
fn program_of(f: &Finding) -> String {
    f.program.clone().or_else(|| f.program_path.clone()).unwrap_or_else(|| pid_of(f))
}

/// The port of a finding: "tcp/111".
fn port_of(f: &Finding) -> String {
    f.facts.port.clone().unwrap_or_else(|| "?".to_string())
}

/// Group the findings added since index `from`.
pub fn group_listener_findings(col: &mut Collector, from: usize) {
    let tail: Vec<Finding> = col.findings.split_off(from);
    let mut keep: Vec<Finding> = Vec::new();
    let mut by_program: Vec<(String, Vec<Finding>)> = Vec::new();
    let mut orphans: Vec<Finding> = Vec::new();
    for f in tail {
        if f.rule == "NET-LISTEN-UNKNOWN" {
            let program = program_of(&f);
            match by_program.iter_mut().find(|(p, _)| *p == program) {
                Some((_, v)) => v.push(f),
                None => by_program.push((program, vec![f])),
            }
        } else if f.rule == "NET-ORPHAN-LISTEN" && f.severity == Severity::Low && f.facts.kernel_thread {
            orphans.push(f);
        } else {
            keep.push(f);
        }
    }
    for (_, mut group) in by_program {
        let mut first = group.remove(0);
        let mut pids = vec![pid_of(&first)];
        let name = first.program.clone().unwrap_or_default();
        let mut ports = vec![port_of(&first)];
        for g in &group {
            ports.push(port_of(g));
            if g.severity > first.severity {
                first.severity = g.severity;
                first.description.clone_from(&g.description);
            }
            first.add_subjects(&g.subjects);
            // another process of the same program is named before its first socket
            let pid = pid_of(g);
            let known = pids.contains(&pid);
            for line in g.evidence.lines().take(2).skip(usize::from(known)) {
                first.evidence.push('\n');
                first.evidence.push_str(line);
            }
            if !known {
                pids.push(pid);
            }
        }
        ports.sort();
        ports.dedup();
        let shown: Vec<String> = ports.iter().take(8).cloned().collect();
        let more = if ports.len() > 8 { format!(" +{} more", ports.len() - 8) } else { String::new() };
        first.title = format!("Unknown listening ports: {}{more} ({name})", shown.join(", "));
        if let Some(note) = service_note(&name) {
            first.description.push_str(note);
        }
        let pid = pids[0].clone();
        first.verify = vec![
            if pids.len() == 1 {
                Verify::cmd("ss -tulpn").pipe(Verify::cmd("grep").arg(format!("pid={pid},"))).into()
            } else {
                Verify::cmd("ss -tulpn").pipe(Verify::cmd("grep -E").arg(format!("pid=({}),", pids.join("|")))).into()
            },
            Verify::cmd("dpkg -S").output_of(Verify::cmd("readlink -f").arg(format!("/proc/{pid}/exe"))).into(),
            Verify::cmd("systemctl status").arg(&pid).into(),
        ];
        keep.push(first);
    }
    if !orphans.is_empty() {
        let mut first = orphans.remove(0);
        let mut ports = vec![port_of(&first)];
        let mut sockets = vec![first.evidence.lines().next().unwrap_or("").to_string()];
        for o in &orphans {
            ports.push(port_of(o));
            sockets.push(o.evidence.lines().next().unwrap_or("").to_string());
        }
        ports.sort();
        ports.dedup();
        let mount = first.evidence.lines().nth(1).unwrap_or("").to_string();
        first.title = format!("Listening sockets without an owner process (kernel NFS client): {}", ports.join(", "));
        first.evidence = format!("{}\n{mount}", sockets.join("\n"));
        first.verify = vec!["grep nfs /proc/mounts; rpcinfo -p".into(), "ss -tulpn".into()];
        keep.push(first);
    }
    col.findings.extend(keep);
}
