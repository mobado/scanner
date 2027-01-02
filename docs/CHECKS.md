# What scanner checks

Every finding has a stable **rule id**. Use it in `ignore_rules` (whitelist) to switch a
whole rule off, or look it up here. Severities are the usual level; some rules go up or down
depending on the evidence (for example a binary deleted from `/usr` is Low, from `/home` High).

## What a finding is about

A finding that gathers several things lists them as its `subjects` (JSON report): paths, host
names, command lines, libraries, keys, programs and where they connect; never process numbers.
The nightly alarm counts a finding as new when its rule did not report one of them the night
before, and a finding approved with *Hide this finding* shows again when it gains one. For a
file that matters as a whole (hook scripts, SUID and changed system programs, preload
libraries) the fingerprint of its content is a subject. A check that adds a finding which can
hold more than its title says must give it all of its subjects, also those the evidence leaves
out (`Finding::about`).

An approval also records the severity, and the finding shows again when it has grown more
serious. A finding about a running program names it with `ProcInfo::subject`: user, program
file (both the kernel's word) and, for shells and interpreters, the task from the command line,
with the fingerprint of a script file (read with `SysRoot::open_named_by`: only what that user
may read, at most 16 MiB), marked when the file or a link to it changed after the process
started; without a script, what its input is (pipe and writer, socket, file, terminal).
**The command line is only what the process says** and can be rewritten (`setproctitle`). Such
subjects hold `procinfo::CLAIM`, and an approval lists a High or Critical finding with one as
Low instead of hiding it (`Config::judge`). A new check that puts anything a process says about
itself into a subject must mark it with `CLAIM`. Listening ports add who can reach them
(`exposure`).

A subject that does not tell one thing from another (a program read from a pipe or socket, an
unread or missing file, a program that has ended) must hold `finding::UNKNOWN` or one of the
other marks in `finding.rs`. Such a finding cannot be approved, no approval hides it and it is
new every night. Never write one text for every case that could not be looked at without such a
mark.

## Which program is it?

A process chooses its short name (`comm`, with `prctl`) and its `argv[0]` (with `exec -a`)
itself. Wherever a name earns an exception (who may read saved passwords, answer as the
wallet, read the keyboard, hold root-like rights, use a lot of CPU, listen on a trusted port,
create a sandbox …), only the program file counts (`/proc/<pid>/exe`, which the kernel sets),
and never an interpreter's or shell's (`python3`, `perl`, `node`, `sh`, the loader …), which
runs whatever it is handed. A tool of yours written in a script language therefore shows up and
can be hidden. Where a name points to trouble (known malware, shells, tunnel tools), every name
the process goes by is looked at. Where a program file cannot be read (without root, other
users' processes), notes say what was **NOT CHECKED**.

`argv[1]` proves nothing either (`python3 /usr/bin/tool`): a process can rewrite its whole
command line after it starts.

In the sensitive checks (saved passwords, who answers as the wallet, keyboard readers, holders
of the virtual keyboard) the right file is not enough: the program must also run no code from a
place your programs can write to (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, home folders) or
from memory (`memfd`) – every executable mapping in `/proc/<pid>/maps` counts, whatever its
name. A program with such code in it (`LD_PRELOAD`, a plugin, a slipped-in library) loses the
exception and its finding weighs more. A program whose maps cannot be read does not count as
clean either; its finding says so. Two exceptions:

* Chrome, Chromium, Brave, Edge and Vivaldi run the Widevine video module from their profile:
  accepted only as `<home>/<the browser's profile>/WidevineCdm/<version>/_platform_specific/`
  `linux_<arch>/libwidevinecdm.so`, for that browser's own program file and the user it runs as
  (default profile folders only), and listed as `PROC-BROWSER-MODULE`.
* Qt compiles QML in memory files it names `JITCode:…`. Whoever makes a memory file names it, so
  these are accepted only in installed programs known to compile QML (Plasma, KWin, System
  Settings, KRunner, the lock and login screens, Discover and the like) that have the Qt QML
  library loaded, and never for programs that handle keys or answer as the password wallet.
* The graphics driver writes the code it makes while a program draws (OpenGL, EGL) into a memory
  file it names `/.glXXXXXX`. That one name is accepted only in installed programs that have an
  installed OpenGL or EGL library loaded (libglvnd's `libGLdispatch`, or NVIDIA's own GL
  libraries), never for programs that handle keys or answer as the password wallet. Without the
  exception a browser or the desktop's window manager on such a computer was reported as running
  foreign code (`PROC-SECRET-ACCESS` Critical, `PROC-INPUT-READER` High).

### Programs in a mount namespace of their own

The paths in `/proc/<pid>/exe` and `maps` are those the process sees. On Debian any user may
create a user and mount namespace (`bwrap`, `unshare`) and mount a program of their own at an
installed program's path. So for every process outside the host's mount namespace the files are
compared by what the kernel knows of them:

* **Program file:** device and inode of `/proc/<pid>/exe` (the file that runs) must be those of
  the file at the same path on this system. A root-owned file replaced by an upgrade while it ran
  still counts.
* **Flatpak:** a program of a Flatpak counts when the sandbox's `.flatpak-info` leads to the very
  file under `/var/lib/flatpak`, which only root can change. Flatpaks installed for one person
  get no exception: that person's programs can change them.
* **Otherwise** the program gets no exception. In a namespace made without root its paths and
  name count for nothing (a path that looks installed is shown as `/proc/<pid>/root/…`; one in
  a home or temporary folder stays as it is and is judged as such), and it is reported as
  `PROC-FAKE-PROGRAM` when it shows the path of a program on this computer or the name of one
  that earns exceptions (Low for other programs of Steam's runtime and of containers root runs).
  In a namespace made by root (containers, Snap) it only loses the exceptions of the sensitive
  checks.
* **Libraries:** for an installed program in a namespace made without root, every executable
  mapping must be the file its path names (device and inode from `maps`, or the mapped file
  itself through `map_files` with root), or a root-owned file of a system Flatpak. Others count as
  foreign code. A deleted mapping can only be checked as root.
* **bubblewrap** explains that a namespace exists, not what runs in it: programs under it that
  run from home or temporary folders, or pose as another, are listed as `PROC-NAMESPACE`.
* **Control group names** count only where root chose them. Under their own `user@….service` a
  person creates and names groups at will (`systemd-run --user --unit=docker-x`), and the groups
  of `cron` and `atd` hold whatever people schedule.

### Files that could trap the scanner

Whoever owns a file can swap it for a pipe, which makes a reader wait for ever, or for a link to
a device. Every file is therefore first found without opening it, checked to be a plain file
through that handle, and only then opened (`/dev/null` reads as empty). In a process's own root
(`/proc/<pid>/root`) the way is also walked one name at a time without following links, since an
absolute link there would lead into the scanner's own files, and a file is only read when its
device and inode are those of the mapping.

**Size.** A file can be made any size without taking room on the disk, and some of the kernel's
files claim none. At most 16 MB of a file is read into memory (256 MB for apt's and dpkg's
records, login logs, network tables and boot programs; the last 4 MB of a shell history), and a
note says which files were read only in part. A settings file or script of a person's that is
too large to read whole is also a finding (`FS-READ-CUT`), since commands can hide behind
padding. Memory maps too long to read whole count as not seen.

**Reading for others.** Running as root, the scanner does not read on a person's behalf what
they cannot read themselves: wherever a person owns a folder on the way (their home, `/tmp`
folders, `/run/user`), they must be able to reach and read the file, going by owner, group,
rights and the POSIX access list (`setfacl`), as the kernel decides; where such a path leads on
through a link, so must the service accounts on the way. Otherwise it is skipped with a note, and
a link to such a file is a finding (`FS-LINK-UNREADABLE`). Links to files everyone may read work
as before. An access list entry that keeps a person out counts, also when their group or the
rights for others would let them in; one that cannot be read lets nobody but the owner through.
Access granted by groups that are not in `/etc/group` is not seen, so such a file is skipped.

**Folders that change while they are walked.** Whoever owns a folder can swap what is in it
while the scanner goes through it. Below the folder a walk starts at, nothing is looked up by its
path: each file and folder is found by its name in the folder that listed it, never through a
link, and keeps a handle on what was found. Its facts (size, owner, rights) are those it had
then, a folder is walked through its own handle, and a file is read through its handle, so a
file or folder put at the same path later is not what is read; one removed since is still read.
Whether whoever chose the way may read it is decided by the folders the walk passed. At most ten
folders are held open; one closed for room is found again by name only if it is still the same
folder (device and inode), and otherwise not walked further.

**Another root** (`--root /mnt/disk`). Every path is followed inside it, as `chroot` would: an
absolute link (`/etc/shadow`) means that path on the disk, never the computer the scanner runs
on; `..` at the root stays there; the kernel's own links (`/proc/self/root`, a process's open
files) are not followed, since they lead outside it; and what a path leads to must still lie
under the root once it is found.

**FUSE file systems.** A FUSE file system is a program, which decides what every question about
it answers, and when. Root is turned away at once from one a person mounted, unless
`/etc/fuse.conf` has `user_allow_other` (`KERN-FUSE-ALLOW-OTHER`): then a program that never
answers would stop the scan, and nothing makes the kernel give up. So nothing in a FUSE file
system that somebody other than root mounted is looked at; a note says which. The mounts come
from `/proc/self/mountinfo`, read again every second, because even `fstatfs` asks the program.
On top of that, every step of every path and folder walk compares the mount id of what it just
opened with the folder it came from (`statx` with nothing asked for and `AT_STATX_DONT_SYNC`, which
the kernel answers without the program). A step onto a mount the table does not know yet makes it
read the running system's table again at once, so a FUSE file system mounted during the scan is
recognised before anything in it is asked (`scripts/fuse-test.sh` checks both cases). In a FUSE
file system that root mounted, the scanner may look up names and list folders, but opens no file:
the program decides when a read ends. Such a mount is named once in the notes, however many files
lead there. Both kinds make the module that met them `limited`, but keep no automatic baseline
from being saved, since they are never read however often the scan runs: what is in them is not
saved as known, and what the baseline holds below one of them is not reported as removed (a note
says how many things were left out that way).

**Files that could not be read.** A file a check tried to read or a folder it tried to list, and
could not for any other reason (an error of the disk or of a network file system, a loop of
links, a file root may not read), is named in a note, and the module is `limited`; such a gap
keeps the automatic baseline back, as any other. These are not gaps: a file that is not there,
the kernel's files under `/proc`, `/sys` and `/dev`, what is not a regular file, a file skipped
for a person who may not read it (see "Reading for others"), and a file a process named in its
command line. Without root no file is named for being unreadable: the note that the scan ran
without root says so once.

**Tools.** Programs the scanner runs have a time limit; when it is reached, everything they
started is stopped with them, also what left their process group (`setsid`, coreutils'
`timeout`) or lost its parent: the scanner takes in such orphans (`PR_SET_CHILD_SUBREAPER`)
and each run is marked in the environment. At most 64 MB of their output is kept, and a tool
that was cut short is not taken as an answer. (Stopping the scanner with Ctrl+C leaves a
running tool to finish.)

This is not proof of identity: code written straight into a program's memory with `ptrace`
leaves no mapping to see (see `KERN-PTRACE-SCOPE`), and code can still pose as Qt's compiler
inside one of the QML programs or as a browser's video module. The journal records a sender's
program path without its namespace, so login lines from the few programs that log as the person
can be forged this way; they never lead to more than a Medium finding. Without root on btrfs, a
library is compared by inode only.

## Which package a file belongs to

Many checks ask whether a package installed a file. dpkg's lists (`/var/lib/dpkg/info/*.list`)
say so, but anyone with root can add a line to one, so a list alone is not enough:

* the package has to be one that dpkg's status file knows;
* a file under `/etc`, `/usr/bin`, `/usr/sbin`, `/usr/libexec` or `/usr/lib`, and a program or
  script anywhere, also needs the package's checksum (`*.md5sums`), and its content has to match
  it. A settings file (conffile, only in `/etc`) is known by the status file, and a package that
  ships no checksums at all by its list;
* a link belongs to its package unless it leads to a program or unit that belongs to none;
* other data files (spelling dictionaries and keyrings that packages write themselves) are known
  by the list.

A file that is listed without a checksum, or by a package that is not installed, is reported as
`PERS-FALSE-LISTING` and counts as no package's. The sweep of the system folders only asks
whether a checksum is recorded; the content is compared for the files that checks ask about
(running programs, what starts by itself, units) and by the checks of changed system files. The
checksums are dpkg's own, like the lists: an attacker who writes a matching checksum too is
caught by the baseline's package fingerprints (`BASE-PACKAGE-REPLACED`), not by a first scan.

## Levels and context

| Level | Meaning |
|-------|---------|
| Critical / High | What was found is itself suspicious |
| Medium | It works, but changes what runs or who sees your data |
| Low | Worth a look |
| Info | Ordinary desktop activity, listed on one line each; it never changes the verdict. Hidden in the window until you switch it on (`--min-severity low` leaves it out of reports) |

* Findings about files in a home folder, Medium or lower, are marked **user level**: yours to
  review, not a change to the system.
* Low findings that are everyday life become Info, for example autostart entries for installed
  programs, own session scripts, AppImages, downloads that can run, administrator actions,
  busy programs, accounts without a login that packages create and the sockets of the kernel's
  NFS client; outgoing connections, listening ports and similar are Info when the program
  comes from a package.
* A finding about a process ends with a `context:` line: PID, parent, user, package and start
  time. A finding about a file says its package (for system folders) and when it changed.
* A program of no package from a home or temporary folder (or from memory) that calls itself
  something unlike its file's name gets a `context:` line saying so. It is no rule of its own,
  since programs may rename themselves, but it tells beside a removed file and the network.
* A High or Critical finding about a process or a program file gives the program's SHA-256, also
  for a program that has been deleted (read through `/proc/<pid>/exe`), and says when it is
  packed with UPX. Look the hash up on VirusTotal or MalwareBazaar. Nothing in a report masks
  hashes or addresses: they are what you need.

## Signs that point together (`correlation`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `CORR-SAME-PROGRAM` | **Critical** | One program shows one of the four sets of signs below. The report's conclusion then says that the computer is probably compromised |
| `CORR-DOWNLOAD-CALLS-OUT` | High | A program of no package runs straight from the download folder and connects, or tries to connect, to an address on the internet. Not for AppImages, or for applications kept elsewhere in the home folder. Snowlight and many droppers look like this when they start. Found by the lab: five Snowlight samples were Medium only |

**Pretending to be another program** — a process whose program file is not the one at the path it
shows (`PROC-FAKE-PROGRAM` at High: Flatpaks of your own, containers and Steam's runtime are not
counted), and which listens on the network or is connected to another computer. The finding names
the file that really runs (`/proc/<pid>/root/…`) and needs nothing that starts it.

The other three are for programs of no package.

**Removed itself and on the network** — it deleted its own file from a place users can write to
(or runs from memory), nothing was put in its place, and it listens on the network or is
connected to another computer. Nothing needs to start it: malware that arrives as a download
does this and lives until the next restart. Not counted: an update, which leaves a new file at
the path, or another version beside what is gone: beside a versioned file name
(`versions/2.1.9` → `2.1.10`) or beside the folder that went with it (`app-1.2/` → `app-1.3/`).
A whole folder that is just gone counts: a program can remove its own. A port that only this computer reaches does not count as the network, but the
finding shows it: such a port often keeps a second copy from starting.

**Dropped by a program that removed itself** — it lies loose in a home, temporary or download
folder, and a program that deleted its own file started it (perhaps through a shell). It must be
on the network, or packed with UPX: then nothing needs to be on the network. Found by the lab: a
Prometei sample that had not yet reached the network was High only.

**Without anything that starts it** — all four at once, which hardly ever happens except after
a break-in (Mirai and much else lives only until a restart):

1. root runs it (not inside a container);
2. no package installed it;
3. it runs from a place users can write to: a home folder, `/tmp`, `/var/tmp`, `/dev/shm`,
   `/run/user` or memory;
4. it talks to the internet: a connection to a public address, one being made, or a raw socket
   for TCP, UDP or any protocol.

A program you build or fetch yourself and run with `sudo` meets these too, if it contacts the
internet: approve the finding then.

**Started by itself** — (1) a file that starts things (cron, a systemd unit, autostart, a shell
start file …) runs it, (2) it listens on the network or is connected to another computer, and
(3) one more sign:

* it removed its own file;
* a package's list claims it, or what starts it, without a checksum (`PERS-FALSE-LISTING`);
* it is tied to a program that hides: one that deleted itself or runs from a temporary or
  download folder (or the wastebasket) and started within a minute of it, or one that is its
  parent or child (then also a program loose in a home folder or with a hidden name);
* for a program that root runs: it lies among the packages' programs (`/usr/bin`, `/usr/sbin`,
  `/usr/libexec`, `/usr/lib`) and the unit that starts it among the packages' units, with no
  package for either (`PERS-UNOWNED-UNIT`, `PERS-FALSE-LISTING`);
* for a program that root runs: a file in a system folder that everyone may write to
  (`FS-WORLD-WRITABLE`, part of `fs_perms`) was changed within a minute of its start.

For the further sign, the parts of one application that start from its own folder, an update
that replaced a running program's file and AppImages do not count; Snap, Flatpak and Nix
programs never do. The checks need the `net_proc` module (the second also `persistence`), and no
baseline. After a restart a program that deleted itself is gone, and for a program in a home
folder only (1) and (2) may remain: each is then reported on its own (High for the listener and
for what starts it). A root program and unit that pose as parts of the system are still
linked.

The findings that are about nothing but the program, the programs linked to it and the files
that start it are listed under the Critical one, in one line each in the text report
("8 related findings"), folded in the window and in the HTML page, and not again among the High
and Medium findings. The counts include them; JSON keeps them with a `part_of` field. A finding
that is also about something else stays by itself, and so do all of them when the Critical one
is hidden.

## Network and hidden processes (`net_proc`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `NET-REVSHELL` | Critical/High | A shell or `nc`/`socat` with an established connection, or stdin/stdout tied to a socket; also in another network namespace (its tables are read through one of its processes), and High when fd 0–2 are sockets in no table that could be read |
| `NET-BINDSHELL` | Critical–Medium | A shell/interpreter that listens on a port; a shell also in another network namespace |
| `NET-INTERP-CONN` | Medium/Low | A script interpreter with an outgoing connection |
| `NET-SUSP-PORT` | High | A connection to a typical backdoor port (4444, 1337, 31337 …). Not on the ports of IRC (6660–6669, 7000) when the program file is a Debian package's and unchanged (or a system Flatpak's), it is no shell, network tool or interpreter running code of its own, and no foreign code runs in it; a client under an interpreter counts only when its script is a package's and unchanged too |
| `NET-TMP-SOCKET` | Critical | A program from `/tmp`, `/var/tmp`, `/dev/shm` or `/run` holds a network socket |
| `NET-DELETED-SOCKET` | Medium/Critical | A deleted binary holds a network socket. The evidence lists its sockets, connections to other computers first (as does `NET-TMP-SOCKET`) |
| `NET-LISTEN-UNKNOWN` | High–Info | A listening port that is not in the whitelist (one finding for each program file, however many processes run it). High, when the network can reach it, for a program in a home folder (no package installs there) and for a program of no package that root runs (a whitelisted program name does not hide one among the packages' programs). Low for Steam's client (`steam`/`steamwebhelper` in a Steam folder, started by Steam's main program) on Steam's ports (27000–27100, 4380); never hidden, as your programs can write to that folder |
| `NET-ORPHAN-LISTEN` | High/Low | A listening socket without any owner process (Low when the NFS client explains it). On the running system it is reported only when it is still without an owner in three looks a second apart, compared by protocol, address and port; one whose owner turns up is judged with it. The built-in ports of applications do not silence it (they hold for packaged programs); a port you added does |
| `NET-ORPHAN-CONN` | High | An established TCP connection to an address of the internet that no process holds, seen as root (without root nothing is reported). On the running system only when it is still without an owner in three looks a second apart, compared by protocol and both addresses, as for `NET-ORPHAN-LISTEN`; one whose owner turns up is judged with it, one that closes is left out. The kernel's NFS and CIFS clients (when such a file system is mounted), sockets without an inode, and connections that are closing stay out |
| `NET-HIDDEN-CONN` | High | `ss` (netlink, `-e` for the socket's inode) shows an established TCP connection that no socket of `/proc/net/tcp` or `tcp6` has the inode of, in three looks in a row (the files are read before and after `ss`; a connection that differs only for a moment is a note) |
| `NET-SS-MISMATCH` | High | `ss` sees a listening socket that `/proc/net` hides, in three comparisons in a row (short-lived sockets only get a note). A TCP listener is compared by protocol, family, local address and port, so one hidden on `[::]:8080` is not covered by a visible one on `0.0.0.0:8080`, nor a second one on port 22 by sshd's; UDP is compared by port alone, since a socket that connected to a peer has another address |
| `NET-TASK-NAME-ODD` | High | A task in the scheduler's list or a process in `/proc` (`/proc/<pid>/comm`, which needs neither root nor debugfs), has a line break, another control character or bytes that are no text in its name: nothing but a program that sets its own name does that, and it is what makes the list unreadable for a program that reads it line by line. A letter that the kernel cut in the middle is not that |
| `NET-HIDDEN-PID` | High | A PID the scheduler knows but `/proc` does not list. High when `/proc/<pid>/status` answers for it, and when the number was in the scheduler's list at two looks on a running system (a task that ended meanwhile is gone at the second look); Medium only when the list was read once (a root that is not the running system). The list is read by its header (`PID` column, also with a `weight` column, whatever the names hold: the kernel prints a name in 15 bytes, so the PID is taken at its fixed place in the row, and the row ends at the first line break after it). Rows that cannot be read are told in a note, and the others are used; a table without a header is a note that the comparison was skipped. Twenty or more tasks, and a fifth of the list, missing from `/proc` is one finding at High that says that either the list cannot be read or a great many processes are hidden |
| `NET-KTHREAD-FAKE` | Critical | A normal process disguised as a kernel thread (`[kworker/…]`) |
| `NET-NAME-ERASED` | High | A process wiped both its name and its command line, so that a process list shows nothing to know it by (Gafgyt does this) |
| `NET-KTHREAD-NAME` | Low | A kernel thread with an unknown name (NVIDIA's `vidmem lazy free` is known while its driver is loaded) |
| `NET-ARGV0-MASK` | High/Medium | `argv[0]` does not match the real binary in `/proc/<pid>/exe`. High when it runs as root, holds a connection, or runs straight from the download folder (not an AppImage). `/proc/self/exe` (how Chromium, Electron and Steam start helpers) is accepted when the process shows `exe` or the program's own name, or runs from `/usr`, `/opt` or `/app`; so are `(udev-worker)` and `(sd-pam)` from systemd's own programs |
| `NET-OUTBOUND-SWEEP` | High/Medium/Low | One program connects, or tries to, to 20 or more different internet addresses on the same port (not 53, 80, 443, 853): a worm or botnet looking for computers to break into, such as an SSH sweep. High when at least half of its connections on that port are unanswered attempts (SYN_SENT), Medium otherwise, Low for a program of `/usr`, `/opt` or `/snap` |
| `NET-OUTBOUND-UNUSUAL` | High–Low | An outgoing internet connection on a port that is not in `common_remote_ports`. High for a program of no package that root runs (a whitelisted program name does not hide it), and for one that removed its own file from a place users can write to or runs from memory; Medium for other programs outside the system folders or run by root; Low for Steam's client on Steam's ports |
| `NET-DNS-DIRECT` | Medium | A program talks DNS to a server that is not the system resolver (possible tunnelling) |
| `NET-RESOLVER` | High/Medium | `resolv.conf` writable or linked oddly, or an unknown public DNS server (`trusted_resolvers`) |
| `NET-HOSTS-OVERRIDE` | High | `/etc/hosts` redirects Debian, GitHub or security sites |
| `NET-ARP-DUPLICATE` | High/Low | Several addresses with one hardware address (High when it includes the gateway) |
| `NET-ROUTE-DEFAULT` | Medium | Two default gateways with the same priority |
| `NET-TUNNEL-IFACE` | Medium/Low | A WireGuard, TUN/TAP, GRE or IP tunnel interface that no network configuration declares (Low without root; Tailscale, Docker, libvirt and similar are skipped) |
| `NET-WG-PEER` | Medium | A running WireGuard peer that no configuration file lists (root, `wg` installed) |
| `NET-TUNNEL-PROGRAM` | High/Medium | A running tunnel tool from `tunnel_programs` (ngrok, cloudflared, chisel, frpc …) |
| `NET-SSH-REVERSE` | High–Low | A running `ssh -R` tunnel, or `RemoteForward` in SSH settings |
| `NET-HIDDEN-PS` | High | `ps` and the `/proc` listing disagree about which processes exist |
| `NET-LOCAL-SERVER` | Low | A script serves something that only this computer can reach (not a bind shell) |
| `NET-SSH-AGENT` | Medium/Low | SSH settings forward the key agent (Medium for every host) |
| `NET-BLUETOOTH` | Low | Paired Bluetooth keyboards; an adapter that is visible to everyone (paired devices need root) |
| `NET-SHARE` | Medium | NFS exports with `no_root_squash` or open to all, Samba folders where guests may write |
| `NET-DNS-CONFIG` | High/Medium | Unknown DNS servers in systemd-resolved or NetworkManager settings; dnsmasq redirects of update and developer sites |
| `NET-DNS-HANDED` | Low | DNS servers handed out by the network or VPN that are not well known |
| `NET-DNS-LEAK` | Low | Traffic goes through a VPN but a DNS server sits on the local network |
| `NET-PROMISC` | Medium | A network card in promiscuous (sniffing) mode (`IFF_PROMISC`) |
| `NET-NO-FIREWALL` | Low/Info | Nothing refuses incoming connections: no `drop`/`reject` in the loaded nftables and `iptables-legacy` rules (root), or ufw, nftables and firewalld all off (Info without root). Lists the ports open to every network. The old tables are only asked for when they are loaded, so nothing is loaded into the kernel |
| `NET-FIREWALL-ALLOW` | Medium | A rule in an incoming chain (also one reached by `jump`) accepts connections from an address on the internet, with or without a port, also through a named set (root). Replies to your own connections do not count |
| `NET-LOCAL-EXPOSED` | High/Medium | A service meant for this computer listens to the network: debuggers (High), databases, AI model and agent (MCP) servers, development servers, sync and torrent control pages |
| `NET-LLMNR` | Info | Names are looked up by asking the local network (LLMNR, or mDNS by systemd-resolved) |
| `NET-ROUTE-TABLE` | Low | Routes in separate tables, which the ordinary route list does not show (Tailscale's and wg-quick's are only noted) |
| `NET-SNIFFER` | High–Low | A raw packet socket for all protocols, IPv4 or IPv6 (`/proc/net/packet`; ARP and 802.1X are left out), mapped to its program; network services such as NetworkManager are skipped, tcpdump and Wireshark are Medium. A socket without an owner is confirmed in three looks first, as for `NET-ORPHAN-LISTEN` |
| `NET-RAW-SOCKET` | High–Low | A raw IP socket (`/proc/net/raw`, `raw6`), whose packets and connections appear in no connection list, mapped to its program. For TCP, UDP or any protocol: High for a program of no package, Medium for a script interpreter (other installed programs are not reported). Low for a program of no package with another protocol (ICMP …). A socket no process holds is High as root (its owner is hidden), else Low; on the running system only when it is still without an owner in three looks a second apart, as for `NET-ORPHAN-LISTEN`. All raw sockets are in the network list |
| `NET-NAT-REDIRECT` | Low/Medium | Firewall rules (`nft`; Medium for old `iptables-legacy`) that redirect or forward traffic. A rule of `nft` that sends the connections of a certain internet address to a port of this computer is Medium; Docker/libvirt rules are skipped (needs root; `nft` not in the timer service) |

`NET-LISTEN-UNKNOWN` says who can reach the port, and the notes count how many ports are open to
every network, to one address, or only to this computer.

## Kernel and modules (`kernel`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `KERN-MODULE-HIDDEN` | High | A module in `/sys/module` that `/proc/modules` (lsmod) hides |
| `KERN-ROOTKIT-NAME` | Critical | A known rootkit module name |
| `KERN-MODULE-FILE` | High–Medium | A kernel module file (`.ko`, `.ko.xz`, `.ko.zst`, `.ko.gz`) in `/usr/lib/modules` that no package installed and DKMS did not build (by its own records in `/var/lib/dkms`, with the same content, not by the folder's name). High when `/etc/modules` or a `modules-load.d` file loads it by name at boot (the line is in the evidence), Medium otherwise. A rootkit that hides from the module list still has its file and that line on the disk. Names you added to `allowed_out_of_tree_modules` are left out; a name that is only in the scanner's own default list (`vboxdrv` …) is Medium when the file is loaded at boot, since anyone can read that list |
| `KERN-MODULE-UNTRUSTED` | Medium | Out-of-tree, unsigned or forced modules not in `allowed_out_of_tree_modules` |
| `KERN-SYSCTL` | Critical–Low | Dangerous settings: `kernel.modprobe`, `core_pattern`, `hotplug`, ASLR off, link protection off … Both what is set now and what a sysctl file sets at the next start (`/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d`, read as systemd-sysctl reads them: the value that applies last counts, a key with a wildcard sets the names it matches unless one is written out). `/etc/sysctl.conf`, which Debian 13's systemd no longer reads at boot, is judged on its own. These files are recorded for the baseline; an unchanged file of a package gives no finding |
| `KERN-FUSE-ALLOW-OTHER` | Low | `/etc/fuse.conf` has `user_allow_other`: users may open their own FUSE file systems to others, root included |
| `KERN-PTRACE-SCOPE` | Low | `kernel.yama.ptrace_scope = 0` (Debian's default): any program of a user can attach to the user's other programs and write code into their memory. Set it to 1 in `/etc/sysctl.d/`; `PROC-TRACED` reports a tracer that is attached at the time of the scan |
| `KERN-MODPROBE-CMD` | Critical–Medium | An `install`/`remove` command in `modprobe.d` (`/etc`, `/run`, `/usr/local/lib`, `/usr/lib`; tabs and `\` continuations as kmod reads them): suspicious (High or more), or any in a file no package ships (Medium) |
| `KERN-EBPF` / `KERN-EBPF-PINNED` | Medium/Low | Loaded eBPF programs that can watch system calls or traffic (Medium when the holder is unfamiliar or none; systemd's own file system filter is not listed); pinned objects in `/sys/fs/bpf`. Complete with root and the `bpftool` package, otherwise only programs held by processes |
| `KERN-TAINTED` | High–Low | Why the kernel is "tainted", bit by bit; Medium when the module that caused it is no longer loaded, High after a forced removal |
| `KERN-SECUREBOOT` | Medium/Low | Secure Boot off, or on without kernel lockdown (with `sig_enforce` and `modules_disabled`) |
| `KERN-BOOT-ENTRY` | Low | UEFI boot entries that start another loader than Debian's, Windows' or the default one |
| `KERN-APPARMOR-OFF` / `-PROFILES` | Medium / Low | AppArmor is not active; profiles that only complain or are disabled (listing them needs root). Profiles an unchanged package file ships in complain mode are only counted in the notes |
| `KERN-SELINUX` | Medium | SELinux is in permissive mode |
| `KERN-USB-BADUSB` | High | A connected USB device is both a keyboard and a drive (BadUSB, Rubber Ducky) |
| `KERN-USB-HISTORY` | Medium | The kernel log (last `log_days` days, running system only) shows one USB port registering both |
| `KERN-THUNDERBOLT-OPEN` / `KERN-THUNDERBOLT` | Medium / Low | Thunderbolt security level `none` without IOMMU protection; approved Thunderbolt devices that are connected |

## Web files and containers (`services`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `SVC-WEBSHELL` | Critical/High | A script in a web folder (`web_roots`) that runs what a visitor sends (`eval($_POST…)`, `system($_…)`, backquotes around `$_GET`, `$f($_POST[…])`, `include($_GET[…])` and the other forms). The visitor's values (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `php://input`, `$_SERVER["HTTP_…"]`, `$_SERVER["QUERY_STRING"]`, `REQUEST_URI`, `PATH_INFO`, `getallheaders()`, `filter_input(INPUT_GET, …)` without a number filter) are also followed through the file to `system`, `exec`, `passthru`, `shell_exec`, `popen`, `proc_open`, `eval`, `assert`, `include`/`require` (also after `"./"` or `""`, which name no folder), backquotes, `array_map("assert", …)`-like calls and a function the visitor names (`$f($x)`): Critical as they are or through `trim`, `base64_decode`, `substr`, `explode` and the like, High through a variable, `list(…) =`, `global`, a closure's `use`, every variable after `extract` or `parse_str`, or a parameter of a function of the file. With Apache's `userdir` module enabled, the users' `public_html` folders (the `UserDir` folders) are read as web folders too. `escapeshellarg`, `escapeshellcmd`, `intval`, `(int)` and any other function stop it. Read as PHP: `.php`, `.phtml`, `.php3`–`.php8`, `.pht`, `.phps`, `.phar`, `.inc`, and what `SVC-PHP-SETTING` files hand to PHP; Python CGI and web scripts (`.py`, `.cgi`) are followed from `cgi.FieldStorage`, `QUERY_STRING`, `HTTP_` variables and Flask's or Django's `request` to `os.system`, `os.popen`, `subprocess`, `eval` and `exec` |
| `SVC-PHP-SETTING` | High/Critical | A `.user.ini` or `.htaccess` file in a web folder makes PHP run a file that is not PHP: `auto_prepend_file`/`auto_append_file` naming a file with another ending or a hidden one, or `AddType`, `AddHandler`, `SetHandler`, `ForceType` handing images or other endings (or every file of the folder) to PHP. Critical when such a file holds PHP code |
| `SVC-CONTAINER-SOCKET` | Critical | The Docker/Podman/containerd socket (also a user's rootless one) is writable by everyone |
| `SVC-PODMAN-API` | High | Podman's control service listens on the network |
| `SVC-DOCKER-API` | High | The Docker API listens unencrypted on port 2375 |
| `SVC-CONTAINER-PRIVILEGED` | High | Processes in a privileged container |
| `SVC-CONTAINER-SOCKET-MOUNT` | High | The container engine socket is mounted into a container |

## Logs and clock (`integrity`)

The login records `/var/log/wtmp` and `btmp` are checked where they exist. Debian 13 keeps its logins
in wtmpdb (`/var/lib/wtmpdb`), which the scanner does not read yet, and does not install `last`; the
commands findings offer use `journalctl` instead.

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `INT-LOG-DEVNULL` | High/Medium | A log (High) or shell history (Medium) linked to `/dev/null`; histories are looked for in every home the other checks of a home look in (each account's home, `/root`, `/home/*`), each once |
| `INT-LOG-EMPTY` | Medium | A log empty for days although older logs have content |
| `INT-WTMP` | Medium/Low | Damaged or blanked login records |
| `INT-TIME-BACKWARDS` | Medium | Log time jumps back more than an hour; lists logins and administrator actions within 10 minutes of the jump |
| `INT-BOOT-OPTIONS` | High–Medium | Kernel options (running, `/etc/default/grub`, `grub.d/*.cfg`, `/etc/kernel/cmdline`, `grub.cfg`, the `options` of `/boot/loader/entries/*.conf` and `/efi/loader/entries/*.conf`) such as `init=`, `apparmor=0`, `lsm=` without AppArmor, `systemd.debug_shell`, `systemd.run=`, `systemd.setenv=` with `LD_PRELOAD`/`LD_AUDIT`/`SYSTEMD_SULOGIN_FORCE`, `systemd.set_credential(_binary)=`, `systemd.mask=` of AppArmor or audit, `kgdboc=`/`kgdbwait`, `break`/`rd.break`/`rd.shell`, `systemd.wants=`/`rd.systemd.wants=` (High for `debug-shell`, `emergency` and `rescue`, Medium for another unit), `security=` other than AppArmor or SELinux, `audit=0`/`audit=off`, `systemd.unit=`/`rd.systemd.unit=` rescue or emergency and `single` (not in Debian's recovery entries), `intel_iommu=off`/`amd_iommu=off`, `nokaslr`, `mitigations=off`; quoted values with blanks are one option |
| `INT-EFI-FILE` | High–Info | shim, GRUB, MokManager, fallback and fwupd files on the EFI partition compared byte for byte with the signed copies the packages installed. High when a newer file differs, Medium when it is older than the package (run `grub-install`), Low for the fallback `EFI/BOOT`. Without the signed GRUB package `grub-install` builds its own `grubx64.efi`; that is listed as Info and remembered in the baseline (`BASE-EFI-FILE-CHANGED`) |
| `INT-GRUB-SCRIPT` | Critical–Medium | An executable boot menu script that no package installed |
| `INT-KERNEL-FILE` | Critical/Low | `vmlinuz`/`System.map` differs from its package, or a kernel from no package |
| `INT-DISK-ERRORS` | Low | ext4 error counters and disk I/O errors in the kernel log, which can look like tampering |
| `INT-JOURNAL-CORRUPT` / `-VOLATILE` | Medium/Low | Journal fails verification (root, full scan only, at most `journal_verify_secs` = 90 s; Low when only the `.journal~` files journald set aside after an unclean shutdown are damaged) / not kept across reboots |
| `INT-JOURNAL-OFF` | Medium | journald keeps nothing: `Storage=none` in `journald.conf` or the drop-ins of `journald.conf.d` (`/etc`, `/run`, `/usr/local/lib`, `/usr/lib`), read in systemd's order; or only the gravest messages: `MaxLevelStore=` `emerg`, `alert` or `crit`, which leaves out logins, `sudo` and failures |
| `INT-CLOCK` | Medium/Low | Automatic time setting off or clock not synchronised |
| `INT-SCAN-UNFINISHED` | Medium | The nightly scan before this one left no report: stopped by its two hour time limit, a crash or a shutdown. The report also says so at the top |
| `CFG-WHITELIST-CHANGED` | High | Nightly scan only: the system whitelist (`/etc/scanner/whitelist.toml`) is not the one the last nightly scan saw, or changed while the nightly scan ran. The finding lists every entry it hides now that it did not before (`hidden now: ignore_rules: …`, approvals, trusted programs, allowed files), settings that changed, and what is shown again. A copy of the whitelist is kept in `/var/lib/scanner/whitelist-last-night.toml` after each nightly scan. Changes made through the window are followed by the copy and told once as `CFG-WHITELIST-WINDOW`; any other change comes every night, and no automatic baseline is saved, until it is acknowledged (the window's "Acknowledge…" or `sudo scanner --acknowledge-watch`) |
| `CFG-WHITELIST-WINDOW-SERIOUS` | High | Nightly scan only: a change through the scanner's own window (the helper) since the last nightly scan hides something that can be High or Critical: the approval of a High or Critical finding, a rule that can find such things turned off, or a program trusted for all its listening ports. Told once, with each change, so that it reaches the desktop notification and `/etc/scanner/alert` like any High finding; what stays hidden is also named in every report (`Hidden`: turned-off rules, trusted programs, and approvals of High or Critical findings). It cannot be hidden. Changes that only show more, or that only hide Info, Low or Medium findings, stay `CFG-WHITELIST-WINDOW` |
| `CFG-WHITELIST-WINDOW` | Info | Nightly scan only: the whitelist was changed through the scanner's own window (the helper) since the last nightly scan. Told once, with what was changed (also in `journalctl -t scanner-helper`); no alarm and no hold on the baseline |
| `CFG-BASELINE-CHANGED` | High | Nightly scan only: the automatic baseline (`/var/lib/scanner/baseline.json`) is not what the last nightly scan left (its SHA-256 is kept in `/var/lib/scanner/baseline-last-night.sha256`). Only the nightly scan saves it (also the verified apt upgrades it brings into it); saved baselines belong in `/var/lib/scanner/saved/`, and a scan from the window or with `sudo scanner` never writes it. A change made while the nightly scan runs is reported at the end of that run and again the next night: what is kept for the next night is what the run read before its scan, and what it wrote itself |

**`CFG-WHITELIST-CHANGED` and `CFG-BASELINE-CHANGED` cannot be hidden.** They report a change to
what the scanner hides or compares with, so `ignore_rules`, `ignore_evidence_containing`,
`ignore_findings` and approvals have no effect on them, and the window offers no button to hide
them (`config::UNHIDEABLE`). A change you made through the window, or that a package upgrade made,
is followed by the nightly scan's copy and told once. Any other change, yours by hand included, is
reported every night, and no automatic baseline is saved, until you have acknowledged it
(`sudo scanner --acknowledge-watch`, which lists what it approves and asks at the terminal first, or "Acknowledge…" in the window;
saving a baseline as root clears only the baseline's change, not the whitelist's).

## Processes and run paths (`proc_audit`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `PROC-TMP-EXE` | High/Critical | A process runs from a temporary directory |
| `PROC-DELETED` | Low–Critical | The binary was deleted while running (several Low ones become one "restart needed" finding); Critical when it ran from a temporary folder such as `/dev/shm` |
| `PROC-APP-SPAWN` | High/Medium | A document viewer started a shell or download tool, or a browser or mail program started one (browser helpers and `xdg-open` are skipped; the program itself, or the script an interpreter is given, decides, not a word somewhere in the command line, and a download tool is never a helper) |
| `PROC-MEMFD` | Critical | A fileless process running from a memfd |
| `PROC-ANON-EXEC` | High | A program that never generates code (sshd, cron, systemd, bash and a few more; not browsers, Java, Python, Node or anything with a JIT) has executable memory that belongs to no file: anonymous memory whatever its other rights (also code that was written and then made read-only), a named `[anon:…]` area, the heap or a stack; not the kernel's `[vdso]`, `[vsyscall]` and `[uprobes]` pages: injected shell code |
| `PROC-UNOWNED-CODE` | High–Medium | Such a program, seeing the host's files, runs code from a file that no package installed (checked against the package lists and their checksums, not a list of folders): High for a library in `/var/www`, `/dev`, `/etc`, a hidden folder or anywhere outside the system's folders, Medium when every such file is under `/usr`, `/lib` or `/opt` (something built by hand). Only when the program file is a package's itself: a shell from Nix, Homebrew or conda runs its own libraries. In an ordinary user's own `bash` or `dash` the Steam client's files and a mounted AppImage's are quiet, and the rest of that user's home is Medium. A library an update replaced while the program runs counts by the file at its path now |
| `PROC-PROGRAM-CHANGING` | Medium | A process ran another program at each of five readings (the same id and start time, another program file): it is kept with its user, parent and sockets, and its program is not checked, rather than dropped from the scan. A program that runs another once when it starts is read again and is no finding |
| `PROC-CMDLINE-CODE` | High–Critical | A running shell or interpreter that is its package's own file was given code on its command line (`sh -c '…'`, `python3 -c '…'`, `perl -e '…'`) that is High or Critical when judged as a cron line: a download loop into a shell, a reverse shell. Only a process that has run for 5 seconds and is still the same process at a second look is reported, so an installation with `curl … \| sh` is not. The command line is the process's own claim: it can raise a verdict, and approving it never hides it |
| `PROC-CMDLINE-CUT` | Low | Command lines longer than 64 KiB or 1,000 arguments (and all of them past 32 MiB together, then 1 KiB each): one finding names the processes with their length and the digest of the whole (secrets hidden first); the report and the checks have their beginning only, and the finding says that the rest was not judged |
| `PROC-LD-PRELOAD` | Medium–Critical | A process with `LD_PRELOAD` set (Firefox's sandbox, Flatpak etc. are whitelisted) |
| `PROC-MALWARE-NAME` | Critical | A known malware name (miners …) |
| `PROC-SHM-CWD` | Medium | A process works in `/dev/shm` |
| `PROC-ODD-PLACE` | High–Medium | A program of no package runs from where no program belongs: `/etc`, `/dev`, `/run`, a web server's folder (`/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx`), or a hidden folder or file outside the home folders; or a system account (below uid 1000, not root) runs one from a place it can write to itself. High when it is connected, or trying to connect, to the internet; Medium otherwise. A service's own mount namespace (`PrivateTmp=`) is judged when the program is the host's file, or when it cannot be compared and the namespace is a system service's. `/opt`, `/usr/local`, temporary folders (`PROC-TMP-EXE`), home folders, containers, Snap, Flatpak and Nix are judged as before |
| `PROC-MAIN-THREAD-GONE` | Medium | A process whose main thread has ended while another thread runs on: shown as a zombie, without program, command line or open files. It is read and judged through the thread that runs (`/proc/<pid>/task/<tid>/`) |
| `PROC-ROOT-ODD-PATH` | Medium/Low | A root process from outside the package folders. Like `PROC-TMP-EXE` and `PROC-DELETED`, one finding for each program, naming all its processes |
| `PROC-HIGH-CPU` | Medium/Low | At least `high_cpu_percent` (70) CPU on average (a miner sign): after 10 minutes for programs outside the system folders, after `high_cpu_minutes` (60) for installed ones; `cpu_heavy_programs` (browsers, compilers, players, indexers) are skipped |
| `PROC-HOME-EXE` | Medium–Info | Every program that runs from a home folder, one finding for each, with its SHA-256. Medium from the folder itself, the download folder, the wastebasket or as a hidden file; Low from a cache, a hidden folder or another folder; Info for Steam and Rust's toolchains |
| `PROC-PACKED` | High | A running program packed with UPX, from a home or temporary folder or another place users can write to |
| `PROC-APPIMAGE` | Low | A program running from a mounted AppImage |
| `PROC-TRACED` | Critical–Low | A process is being traced (`TracerPid`): Critical when an unknown program traces sshd, sudo, a browser, a key agent …; Low for an installed debugger on an ordinary program |
| `PROC-HIDDEN-MOUNT` | Critical–Medium | A mount over `/proc/<pid>` (hides a process), or over parts of `/etc`, `/usr/bin`, `/usr/libexec`, `/usr/local`, libraries, the packages' records (`/var/lib/dpkg`), the cron tables (`/var/spool/cron`) … A btrfs subvolume that `/etc/fstab` mounts at that very place is quiet |
| `PROC-LD-LIBRARY-PATH` | High/Low | `LD_LIBRARY_PATH` points to a temporary (High) or relative folder (AppImages are skipped) |
| `PROC-SECRET-ACCESS` | Critical–Low | A program other than the browser (or wallet program) has saved passwords or cookies (`Cookies`, `Login Data`, `logins.json`, `key4.db` …) or a keyring/KWallet file open. Low for backup, search and antivirus programs; Critical from a temporary, download or hidden folder, and when one of the accepted programs runs foreign code (High when its code cannot be read) |
| `PROC-BROWSER-MODULE` | Info | A browser runs the Widevine video module from its profile (accepted); path, checksum and processes |
| `PROC-ENV-INJECT` | Critical–Low | A running program has a variable that loads code: `NODE_OPTIONS=--require`, `PYTHONSTARTUP`, `BASH_ENV`, `LD_AUDIT`, `PERL5OPT`, `RUBYOPT`, `-javaagent` (also in `JDK_JAVA_OPTIONS`), library paths in temporary folders, and `OPENSSL_CONF`, `GTK_MODULES`, `GIO_EXTRA_MODULES`, `QT_QPA_PLATFORM_PLUGIN_PATH`, `ZDOTDIR` or `ENV` naming a temporary, download or cache folder or a hidden file (one's own hidden start files are no alarm for `ZDOTDIR` and `ENV`) … |
| `PROC-SSH-SOCKET` | Medium | `SSH_AUTH_SOCK` points somewhere key agents do not normally put their socket |
| `PROC-ENV-SECRETS` | Medium/Low | Programs carry API keys, tokens or passwords in their environment (**names only**, values are never reported); Medium when a browser, viewer or temporary program has one |
| `PROC-CAPABILITIES` | High–Low | A running program that is not root holds root-like capabilities (`CapEff`/`CapAmb`, and `CapPrm`, which it can switch on at any time: sys_admin, sys_ptrace, sys_module, dac_override, fowner, net_raw …). Known services, set-uid programs and sandboxes with a user namespace of their own are skipped; shells and programs from home or temporary folders are High |
| `PROC-ENV-PROXY` | Medium/Low | Running programs started with `http_proxy`/`https_proxy`/`all_proxy` (Low for a proxy on this computer; passwords are hidden) |
| `PROC-SECRET-SERVICE` | High/Medium | Another program than the usual one answers as the password wallet (`org.freedesktop.secrets`, KWallet) or as the desktop portal on the session bus; High also when the usual one runs foreign code |
| `PROC-KEY-LIBRARY` | High | SSH, GnuPG, sudo, OpenVPN or a wallet runs code from a temporary or home folder, `/run/user` or memory |
| `PROC-SECRET-CALL` | Critical–Low | A program asked the password wallet (Secret Service, GNOME Keyring, KWallet) for secrets while the scanner listened: full scan (`wallet_watch_secs` = 15) or `--watch-wallet SECS`. Medium for scripts and command line tools, High/Critical from odd folders; installed programs are only named in the notes. Passwords never pass through the scanner (`dbus-monitor --profile` shows who asked for what) |
| `PROC-IO-URING` | High–Low | A program outside the system folders uses io_uring, which sidesteps system call monitoring |
| `PROC-NAMESPACE` | High–Low | Processes in their own user, network or mount namespace that no known sandbox (Flatpak, bubblewrap, browsers, Electron apps – whose folder holds Chromium's files), container, Snap or system service explains. bubblewrap does not explain programs in home or temporary folders, or ones posing as others (also inside a Flatpak app). A control group only explains where root chose its name. Listed as Low: spaces of programs that a running Steam client started (also games, and the runtime container that started Steam), of programs from a system-wide Flatpak that nothing else explains, and of installed programs your systemd started. A mount namespace alone only counts for programs in home or temporary folders, or posing ones |
| `PROC-FAKE-PROGRAM` | High–Low | In a mount namespace made without root, the file that runs is not the one installed at the path it shows (see *Programs in a mount namespace of their own*). High; Medium for a Flatpak installed for one person with the name of a program that earns exceptions; Low for ordinary programs of containers root runs (rootless Podman and Docker stay High) and of Steam's runtime |

## File permissions (`fs_perms`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `FS-SUID-UNKNOWN` | High–Low | A SUID/SGID file that is not in `allowed_suid`: High for a SUID root file that no package installed or whose content is not its package's, Medium for a package's unchanged SUID file, Low for SGID |
| `FS-SUID-NONROOT` | High | A SUID file owned by someone other than root |
| `FS-SUID-TEMP` | Critical | A SUID/SGID file in `/tmp`, `/dev/shm`, `/home` or `/var/www` |
| `FS-SUID-WRITABLE` | Critical | A world-writable SUID/SGID file |
| `FS-WORLD-WRITABLE` | High | A world-writable file or folder in a system location |
| `FS-SENSITIVE-PERMS` | Critical/High | Wrong permissions on `passwd`, `group`, `shadow`, `gshadow`, `sudoers` and `sudoers.d`: not owned by root, a mode that lets others write (or read the password files), `shadow`/`gshadow` in a group other than root or shadow (High), or an access list that lets another account read the password files (High) or write any of them |
| `FS-SUID-SHELL` | Critical/High | A shell, interpreter, `find`, `vim` … with SUID root (Critical) or with SGID (High) |
| `FS-TMP-EXEC` | High–Low | Executable programs or scripts in `temp_dirs`, grouped per folder (High in `/dev/shm` or hidden); also when `/tmp` is held in memory. Git's sample hooks (`.git/hooks/*.sample`, byte for byte the templates in `/usr/share/git-core/templates/hooks`) are left out: git never runs them |
| `FS-CAPABILITY` | Critical–Low | A file with capabilities that is not in `allowed_capability_files`; Critical for root-level rights on a shell/interpreter or in a temporary or home folder. The rights Debian's own packages give (such as `slock` of `suckless-tools`) are expected while the file is exactly what the package ships |
| `FS-IMMUTABLE` | High/Low | A locked (`chattr +i`) file in `/etc`, system program folders, `/root`, cron or `.ssh` (Low for `resolv.conf`) |
| `FS-LINK-UNREADABLE` | Medium | A link where a person chooses leads to a file they cannot read; it was not read (see *Files that could trap the scanner*) |
| `CFG-WATCH-UNSAFE` | High | The folder with the nightly run's references (the copy of the whitelist, the baseline's record) can be changed by someone other than root: they were not read and no new ones written. Cannot be hidden |
| `CFG-WHITELIST-BROKEN` | High | The nightly scan could not read the whitelist: it ran with the built-in defaults (so nothing of yours is hidden) and saved no baseline. Cannot be hidden |
| `SCAN-TOOL-CHANGEABLE` | High | A program the scanner would run (ss, ps, debsums, lynis, journalctl ...) can be changed by someone other than root, in the file or any folder above it, along links: it was not run, and the checks that need it were skipped |
| `SCAN-DIR-TOO-BIG` | Medium | A folder holds more than 200,000 names: a walk took up the first 200,000, left the rest of that folder unread and went on in the others. Also a temporary folder (/tmp, /var/tmp, /dev/shm) that holds more than 50,000 files: the rest of it was not checked. The folder may have been filled to hide something among its files. Also a scan that has hashed 16 GB of files that root does not own (SUID/SGID and startup files made by users, sparse ones included): the rest are not hashed, stay in the report with their content marked as not read, and are listed here with their number |
| `PERS-FILE-HUGE` | Medium | A file that something runs at login or start (a startup file, a unit, a cron file ...) is larger than 64 MB. Only the beginning is hashed; its size is compared with the baseline as well |
| `SCAN-DIR-TOO-DEEP` | Medium | A folder lies more than 256 levels below where a walk started: the walk did not go further down. The tree may have been built to hide something at the bottom or to use up the scan's memory |
| `FS-NAME-NOT-UTF8` | Critical/High | A file whose name is not text (UTF-8), found by any folder listing or walk, anywhere but under `/home`, `/media`, `/mnt` and `/run/media` (there it is a note): `/etc`, `/usr`, `/tmp`, `/var/tmp`, `/dev/shm`, `/opt`, `/srv`, `/var`, `/run` and the rest, whoever owns the folder, since malicious code puts its files in such folders and can give them any owner. sshd, sudo and the shell read such files like any other, and Debian names none of its files this way; the scanner's checks that go by name leave it out, so it is a way to hide a file. Its content is checked here instead, for every such file before the level is set (at most 2000 files and 64 MB in all, the first 1 MB of each; a note says when that was reached): Critical when one holds a command typical of a break-in |
| `FS-READ-CUT` | Medium | A settings file or script of a person's too large to be read whole (more than 16 MB) |
| `FS-SYSTEM-CHANGED` | Critical | `su`, `sudo`, `sshd`, systemd, `pkexec`, `ps`, `ls`, a PAM module, libpam, libc … differs from the checksum its package ships (dpkg records MD5) |
| `FS-PACKAGE-LINK` | High/Medium | A file that a package ships as a regular file (dpkg records a checksum for it) is a link now, whatever it points at: High for a program in a `bin`, `sbin` or `libexec` folder, else Medium |
| `FS-PACKAGE-CHANGED` | Critical | Any program in `/usr/bin` or `/usr/sbin` rewritten after its package was installed and no longer matching it |
| `FS-TIMESTAMP` | Medium/Low | Times that do not fit (timestomping): a modification time later than the change time, or a file from no package in `/usr/bin`, `/usr/sbin` or startup folders in `/etc` dated long before it last changed. A settings file that still is what its package put there (the checksum `ucf` recorded, or `sshd_config` equal to its template) keeps that date and is not listed |
| `FS-SYSTEM-UNPACKAGED` | High | A PAM module that no package installed |
| `FS-USRMERGE` | High | `/bin`, `/sbin`, `/lib` or `/lib64` is not the link into `/usr` that Debian 13 uses |
| `FS-DIVERSION` | Medium | A system program or library diverted by hand with `dpkg-divert` |
| `FS-DOWNLOAD-PROGRAM` | Low | Files in the download folder that are allowed to run (one finding per folder; `download_dirs` and the XDG setting) |
| `FS-DOWNLOAD-DISGUISED` | Medium | A download that looks like a document but runs (`invoice.pdf.desktop`) |
| `FS-SCRIPT-SUSPICIOUS` | Critical/High | A script in the download folder or `~/.local/bin` with a command typical of a break-in |
| `FS-HOME-HIDDEN-PROGRAM` | Medium | A compiled program with a hidden name, or loose in `.cache`, `.config` or `.local/share` |
| `FS-BROWSER-ADDON` | High/Medium | A Firefox or Chrome/Chromium/Brave/Edge/Vivaldi/Opera add-on that did not come from the store (unsigned, from a file or folder, forced) |
| `FS-BROWSER-SETTING` | High–Low | Proxy, remote control, unsigned add-ons allowed, unfamiliar search engine or DNS server, dangerous start options in launchers, browser policies (forced extensions, also through `ExtensionSettings`, and proxies: Medium; root certificates that Firefox's `Certificates/Install` adds: High). Firefox's own default settings (`defaults/pref/*.js`, `browser/defaults/preferences/*.js`, `/etc/firefox-esr/*.js`) are read too, and the autoconfig script that `general.config.filename` names (decoded when `general.config.obscure_value` hides it): a script is Medium, High when it turns its sandbox off (`general.config.sandbox_enabled` false) or starts programs, and its settings are judged like the others. These files are recorded for the baseline; unchanged files of a package give no finding |
| `FS-BROWSER-NATIVE` | Critical–Low | A native messaging host (a program browser add-ons can start) in an odd place, from no package, or your own; Critical when it is a script with a break-in command. The host descriptions are also recorded in the baseline |
| `FS-SECRET-PERMS` | High–Low | Files in home folders that other users can read: private keys (`~/.ssh`, `~/.gnupg`) High; `.aws/credentials`, `.kube/config`, `gh`, Docker, `.netrc`, npm and PyPI tokens and `.env` files Medium; Low when the files are open but a closed folder keeps others out |

## Persistence (`persistence`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `PERS-GETTY-AUTOLOGIN` | High–Low | A text console logs a user in by itself: `agetty --autologin` (or `-a`, or a start of the long name such as `--auto`) in a system unit or a drop-in such as `getty@tty1.service.d/*.conf`, also through a shell or `env`; `-n` with a login program other than `login` is root's shell at once. High for root (or user id 0), Medium for a user in a group that gives root power, Low for any other. An unchanged unit of a package gives no finding |
| `PERS-SYSTEMD-DANGLING` | Low | An enable link in a `*.wants` folder leads to a unit file in a unit folder that is not there (left behind when a package with a service was removed): nothing starts; `PERS-SYSTEMD-LINK` is for a target anywhere else |
| `PERS-SYSTEMD-EXEC` | Critical–Medium | A systemd unit/timer starts a suspicious command |
| `PERS-SYSTEMD-LOCAL` | Low–Critical | A locally made unit. Low, Medium for an enabled timer, path trigger or network socket; when what it starts is a script that holds a backdoor's line, it is as severe as that line would be in the unit (see `PERS-STARTS-SCRIPT`). A unit file's settings that change what the service runs without an `Exec` line, and the text fed to its input, are judged as a drop-in's are (see `PERS-SYSTEMD-DROPIN`): at least Medium, High when a file is laid over the system's; such a High unit is reported also when its name is in `allowed_systemd_units`. The same holds for `PERS-SYSTEMD-USER` |
| `PERS-SYSTEMD-USER` / `-LINK` / `-PERMS` | Low–High | A user unit (also one that lasts until logout), a link to an odd place, loose permissions. For these and `PERS-SYSTEMD-LOCAL`, units are looked for in: `/etc`, `/run`, `/usr/local/lib` and `/usr/lib` `systemd/{system,user}`, the `system.control` folders of `systemctl set-property`, the `system.attached` folders of portable services (in `/etc` since 0.40.74 in the baseline), `/etc/xdg/systemd/user`, `/usr/local/share/systemd/user`, `~/.config/systemd/user` and `user.control`, `~/.local/share/systemd/user` and `/run/user/<uid>/systemd/user` (and `user.control`). Units under `/run/user`, `/run/systemd/user` and `/run/systemd/system.control` are judged but not kept in the baseline |
| `PERS-CRON-CMD` / `-REBOOT` / `-USER` / `-UNKNOWN` / `-PERMS` | Critical–Low | Suspicious cron jobs and unknown cron files. A person's own crontab is `-USER` Low (root's is Medium) and a job at every boot `-REBOOT` Medium; each is High when it starts a compiled program of no package (see `PERS-STARTS-UNOWNED`), which your own scripts are not |
| `PERS-STARTS-SCRIPT` | Medium–Critical | A cron job, unit, udev rule, login or shell file, SSH `ForceCommand` or other file that starts things runs a script (directly, through a shell or interpreter, or with `.`/`source`) whose content holds a line the scanner would call High or Critical if it stood in that file: a reverse shell, a download piped into a shell. In Ruby, PHP, Node and Lua a reverse shell is a shell the script starts and ties to a connection; a shell and a connection without a visible tie are Medium. In those languages and in Python a program or code that came in over a connection and is run is Critical when the answer is sent back, otherwise High, and so is code that a web address answered with (High); base64 that is decoded and is itself the code or command, or is read as that by a shell or interpreter (`sh -c`, its input), is High, and judged by what it holds when the script has the text; as input or argument of another program (`gpg --import`) it is data. The interpreter named in the command decides the script's language, then its `#!` line, then its ending. Scripts that start scripts are followed three steps, each file once; each has 10 s, and one that was not judged whole is named in the report; files a package ships unchanged are not read, nor more than 1 MB of a script or more than 400 scripts in a scan. The finding of the start (`PERS-SYSTEMD-LOCAL`, `PERS-CRON-UNKNOWN`, `PERS-UDEV` …) is raised instead where its rule reaches the level; this one is made where none does. The evidence shows the steps and the lines, and each script's content is a subject, so an approved finding comes back when a script changes. A script that cannot be read is noted |
| `PERS-ROOT-CHANGEABLE` | Medium–High | A file that root runs by itself can be changed by others than root: a program or script that `/etc/crontab`, `/etc/cron.d` (jobs run as root), root's crontab, `anacrontab`, the `cron.daily` … folders, `rc.local`, an init script, a udev rule or a system unit that runs as root starts (its `User=` and `DynamicUser=` from the unit and all its drop-ins, the last one counting; a command with `+`, `!` or `!!` always; what `sudo -u`, `runuser -u`, `su` or `setpriv --reuid` start as another user does not count), and the files those scripts run in turn (three steps). The file, a folder above it or where a link leads: High when everyone can write there, Medium when a particular user, a group with members other than root or an access list can. Whoever can change it becomes root the next time it runs. Files a package keeps root's own, and files on a file system that is read-only as a whole (its super options say `ro`, not only one mount), are quiet |
| `PERS-STARTS-UNOWNED` | High | A cron job, unit, autostart entry, login or shell start script, `rc.local`, init script, udev rule, network hook (ppp, dhclient, networkd-dispatcher, ifupdown's `up` lines), SSH `ProxyCommand`, wg-quick `PostUp`, OpenVPN `up`, rsyslog `omprog` or other file that starts things runs a compiled program that no package installed, and no other finding is about it (a login script in `/etc/profile.d`, for one). Where there is one, such as `PERS-CRON-REBOOT` or `PERS-SYSTEMD-LOCAL`, that finding is raised to High instead. Needs no baseline. A program among the system's own (`/usr/bin`, `/usr/lib` …) is pointed out as posing as part of the system. Scripts are judged by what they hold (`PERS-STARTS-SCRIPT`); AppImages, aliases and the scanner itself are left out, and so are menu entries and link handlers, which start only what a person chooses |
| `PERS-AT-JOBS` | Medium | Pending `at` jobs |
| `PERS-RC-LOCAL` | Critical–Medium | `/etc/rc.local` contains commands |
| `PERS-LDPRELOAD` | Critical | `/etc/ld.so.preload` is filled in |
| `PERS-LDCONF` | High | A library search path in `/etc/ld.so.conf`, a file it `include`s (wildcards, relative to the file) or `/etc/ld.so.conf.d` points to a temporary, home or web folder, or one others than root can change: itself or any folder above it, or, when it is not there yet, the nearest folder that is (Debian's `staff` in `/usr/local` is fine) |
| `PERS-LDCACHE` | High/Medium | `ldconfig -p` lists libraries in a folder no configuration names (`ldconfig /tmp/x`); High when that folder is one of the kind above. Only on the running system |
| `PERS-LIB-SHADOW` | High/Medium | A library in `/usr/local/lib` or its multiarch folder (also in `glibc-hwcaps`) with the name of one in `/usr/lib`'s multiarch folder: Debian's `ld.so.conf.d` puts `/usr/local` first, so every program, setuid ones too, loads that copy. High for a library logins and root's programs load (the list of `FS-SYSTEM-CHANGED`). Every library of the two folders is recorded from 0.40.68 |
| `PERS-SSHD-INCLUDE-LIMIT` | High | `Include` in sshd_config goes deeper than sshd's own 16 levels, one pattern names more than 1000 files, or all of them cause more than 5000 file reads: what lies beyond was not read. A file included from two places is read in both, as sshd does |
| `PERS-INCLUDE-LIMIT` | High | The `include` lines of PAM, sudoers, apt or `ld.so.conf` bring in more than 300 files (those of the folder itself do not count): the rest were not read |
| `PERS-SSHD-*` | Critical–Low | Unsafe sshd settings (`PermitRootLogin yes`, changed `AuthorizedKeysFile`, odd subsystem, `TrustedUserCAKeys` from no package, `AuthorizedPrincipalsCommand`/`File`, `SetEnv` of a variable that loads code …), in `sshd_config` and every file its `Include` lines name, expanded as sshd expands them (glob(3): `*`, `?`, `[...]` and classes in any part of the path, relative to `/etc/ssh`, quoted names, several per line) |
| `PERS-SSHD-HELPER` | High/Medium | `SshdSessionPath` or `SshdAuthPath` names another program than `/usr/lib/openssh/sshd-session` or `/usr/lib/openssh/sshd-auth` (OpenSSH 10; the manual says they are meant for tests); `SecurityKeyProvider` names a library other than `internal`, or `XAuthLocation` a program other than `/usr/bin/xauth` (High when no package ships it, else Medium) |
| `PERS-SSHD-PAM-SERVICE` | Medium | `PAMServiceName` is not `sshd`: SSH logins follow the PAM rules of another service |
| `PERS-SSHD-HOSTBASED` | Medium | `HostbasedAuthentication yes`, or `IgnoreRhosts` other than `yes` (`no`, `shosts-only`) |
| `PERS-SSHD-STRICTMODES` | Medium | `StrictModes no`: sshd accepts key files and home folders that others can write to |
| `PERS-SSH-COMMAND` | Critical/High | A key in `authorized_keys` with `command=`; Critical when the command is one a break-in uses |
| `PERS-SSH-CA` | High | A `cert-authority` entry in `authorized_keys`: every certificate it signs logs in as the user |
| `PERS-SSH-UNREADABLE` | Medium | A line in `authorized_keys` that is no comment and no key the scanner can read; sshd may still accept it |
| `PERS-SSH-ENV` / `-TUNNEL` / `-WEAK` / `-NOCOMMENT` / `-UNKNOWN-KEY` / `-KEYS` / `-RC` / `-PERMS` | High–Low | Other suspicious `authorized_keys` entries and `~/.ssh/rc` |
| `PERS-PAM-PERMIT` | Critical | `pam_permit.so` as `sufficient` in auth/account |
| `PERS-PAM-EXEC` / `-PATH` / `-UNKNOWN` / `-PERMS` | Critical–Medium | Odd PAM modules and permissions. `-PATH` is also a module path that climbs out with `..` (PAM follows it), judged as walked, not as written; lines ending in `\` are joined first |
| `PERS-PAM-INCLUDE` | High | `include`, `substack` or `@include` in a PAM file leads outside `/etc/pam.d` (an absolute path, or a `..`); the file is read like any PAM file |
| `PERS-PAM-JUMP` | Critical/High | `pam_permit` with `[success=N …]` (Critical), or any `pam_succeed_if` in auth that is `sufficient` or jumps (Critical for a condition that always holds, `uid >= 0`, otherwise High): the jump lands on Debian's `required pam_permit.so` |
| `PERS-PAM-BYPASS` | Critical/High | Every service's auth stack (`/etc/pam.d`, `/usr/lib/pam.d`, `other`, includes, substacks, `-` lines) worked through as libpam does, with every module that proves who logs in failing: the stack still ends in success. Critical; High when it holds only for some users or situations (the condition is named), and for `pam_rootok` in sudo. One finding per cause, listing the services. Modules of no known kind get a note. Quiet: `pam_rootok` in su, su-l, runuser, runuser-l, chsh and chfn, and the automatic-login and greeter services while their files are as their package installed them |
| `PERS-PAM-UNOWNED` | Medium | A PAM module a PAM file loads that no installed package lists with its checksum |
| `PERS-SHELLRC` | Critical–Medium | Suspicious shell start files (also a user's `~/.bash_completion`, `~/.local/share/bash-completion/completions/`, fish's `conf.d` and `functions`), also an alias or a shell function that takes the place of `sudo`, `su`, `ssh`, `scp`, `passwd`, `pkexec`, `doas`, `run0` or `gpg` (High), a hidden folder put first in `PATH` (Medium; `~/.local/bin`, `~/.cargo/bin` and other usual ones are quiet) or one others can change (High), a `trap … DEBUG` (Medium), and a hidden file outside the home folder read with `.` or `source` (High) |
| `PERS-COMMAND-SHADOW` | High–Low | A program or link in `/usr/local/bin`, `/usr/local/sbin`, `~/.local/bin` or `~/bin`, which come before the system's folders in the search path, with the name of a system command: High for those that take a password (`sudo`, `su`, `ssh`, `scp`, `passwd`, `pkexec`, `doas`, `run0`, `gpg`, `login`), Medium for `apt`, `apt-get`, `dpkg`, `systemctl`, `journalctl`, `ps`, `top`, `ls`, `find`, `ss`, `netstat`, `lsof`, `lsmod` and `scanner`. A link to the system's own program gives nothing. A link in `/etc/alternatives`, `/usr/bin` or `/usr/sbin` whose final file (every link on the way followed, folders too) no package installed: High when that file lies in a temporary folder, a home folder or a place others than root can change, Low otherwise |
| `PERS-SYSEXT` | High/Medium | A systemd system extension (`/etc/extensions`, `/run/extensions`, `/var/lib/extensions`) or configuration extension (`/run/confexts`, `/var/lib/confexts`, `/usr/lib/confexts`, `/usr/local/lib/confexts`), whose files are laid over `/usr` and `/opt` or over `/etc`: High when one is laid over them now (an overlay in the mount table) or its service is switched on, Medium otherwise. Also High: an overlay over `/usr`, `/opt` or `/etc` while all these folders are empty (an extension loaded, then deleted), Low, naming the file, when one of a live system or a container is there (`/run/live`, `/.dockerenv`, `/run/.containerenv`, `/run/systemd/container`). Debian installs none |
| `PERS-TMPFILES` | High | A line of systemd's tmpfiles.d (`/etc`, `/run`, `/usr/local/lib`, `/usr/lib`) in a file no package owns as it is writes, copies, links, makes or changes the owner or mode of something in `/etc/sudoers`, `/etc/sudoers.d`, `/etc/cron*`, `/etc/systemd`, `/run/systemd/system`, `/etc/pam.d`, `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/ld.so.preload`, `/etc/ld.so.conf.d`, `/usr/local/bin`, `/usr/local/sbin`, `/etc/credstore`, `/etc/credstore.encrypted`, `/etc/userdb`, `/etc/extensions`, `/etc/profile.d`, `/etc/udev`, `/root/.ssh`, root's shell files (`.bashrc`, `.profile`, `.zshrc` …), `/etc/ssh`, `/var/spool/cron`, `/etc/apt`, `/etc/profile`, `/etc/environment`, `/etc/bash.bashrc`, `/etc/ld.so.conf`, `/etc/perl` or `/usr` (also by `/lib`, `/bin`, `/sbin`, `/lib64`), a user's keys or shell files as root's, or writes in `/etc/rc.local`, `/etc/init.d`, `/etc/modules`, `modules-load.d`, `modprobe.d`, `sysctl.d`, `binfmt.d`, `/etc/polkit-1`, `/etc/security`, NetworkManager's `dispatcher.d`, `update-motd.d`, `logrotate.d`, `/etc/initramfs-tools`, `/etc/kernel`, `/etc/default/grub` and `grub.d`, `/etc/environment.d`, `sudo.conf`, `doas.conf`, `/etc/dpkg`, `/etc/dbus-1`, `/etc/xdg/autostart`, `/run/udev/rules.d`, `/var/lib/systemd/linger`, `/boot/grub`, `/proc/sys/kernel/core_pattern` or `/sys/kernel/uevent_helper` (a folder line there only when it opens the folder), or changes a folder above one of them: `C`, `L`, `R`, `Z`, `z`, `a`, `A`, `t`, `T`, `h`, `H` always, `d`, `D`, `e`, `v`, `q`, `Q`, `m` only when the mode lets group or others write or the owner is not root (`d /run 0755 root root` is quiet), with the line read as systemd reads it (quotes, C escapes, `%h` and the other folder specifiers, `//`, `/./` and `..`); tmpfiles.d, `/etc/security/pam_env.conf`, `/etc/nsswitch.conf` and `/etc/bash_completion.d` are recorded for the baseline |
| `PERS-CREDSTORE` | High–Low | A file in systemd's credential stores (`/etc/credstore`, `/run/credstore`, `/usr/local/lib/credstore`, `/usr/lib/credstore` and the `.encrypted` ones), which services take in at start: High for root's SSH keys (`ssh.authorized_keys.root`), `passwd.*`, `sysusers.*`, `udev.*`, `sysctl.*`, getty's `agetty.*` and `login.*` (`agetty.autologin`, `login.noauth`, also as `tty.<kind>.<name>.agetty.*`; not `login.issue` and `login.motd`), Medium for `network.*` and for a `tmpfiles.*` that writes nowhere guarded (one that does is `PERS-TMPFILES`), Low for any other name. Only the name is shown, never what a credential holds |
| `PERS-INIT-SCRIPT` | Critical–Low | A SysV init script, which systemd still runs through `systemd-sysv-generator`: the scripts in `/etc/init.d` and whatever a link in `/etc/rcS.d` or `/etc/rc0.d` … `rc6.d` leads to, also outside `/etc/init.d`. A suspicious line (a reverse shell, a download piped into a shell) gives its own level, for a package's script only when Critical; a script of no package is Medium when an `S` link in `rcS.d` or `rc2.d` … `rc5.d` starts it at boot and Low otherwise. What it starts is judged as for other starter files (`PERS-STARTS-UNOWNED`, `PERS-STARTS-SCRIPT`), and loose permissions are reported. The units the generator writes in `/run/systemd/generator.late` are not read again. Recorded in the baseline since 0.40.74 |
| `PERS-TCPWRAP` | Critical–Medium | A `spawn` or `twist` option in `/etc/hosts.allow` or `/etc/hosts.deny` (TCP wrappers, which Debian's sshd checks): a shell command that root runs at every connection. At least Medium, more when the command is worse. Both files are recorded in the baseline since 0.40.74 |
| `PERS-DBUS-SYSTEM` | Critical–Low | A service of the system bus (`/usr/share`, `/usr/local/share` and `/etc` `dbus-1/system-services`) that no package installed as it is: the bus starts its `Exec=` program, as its `User=` (root when none), whenever anything asks for its name. Low, or the level of a suspicious command, at least Medium. `SystemdService=` names a unit and is judged as one. Recorded in the baseline since 0.40.74 |
| `PERS-DPKG-SCRIPT` | Critical–High | A package's maintainer script (`/var/lib/dpkg/info/*.preinst`, `.postinst`, `.prerm`, `.postrm`), which dpkg runs as root at the next upgrade or removal, that was written after its package was unpacked (later than the package's file list, or with none) and holds a High or Critical line. The scripts as dpkg wrote them are not judged: packages do there what only packages may (set SUID bits, write sudo's rules, unpack data). Every script is recorded in the baseline since 0.40.74; one that changed without an apt run since the baseline is `BASE-PERSIST-CHANGED` |
| `PERS-SESSION-SCRIPT` | Critical–Low | Network and sleep scripts that root runs (NetworkManager's `dispatcher.d`, ifupdown's `if-*.d`, ppp's `ip-*.d`, `ipv6-*.d` and `auth-*.d`, networkd-dispatcher's folders, dhclient's hooks, dhcpcd's `enter-hook` and `exit-hook`, resolvconf's `update.d` and `update-libc.d`, systemd's `system-sleep`, ca-certificates' `update.d`, libvirt's `hooks`, needrestart's settings and `hook.d`, `notify.d` and `restart.d`, certbot's `renewal-hooks`, `/etc/bash_completion.d`): suspicious commands, or not installed by a package; suspicious `action=` commands of acpid's `/etc/acpi/events`, `PROGRAM` of `/etc/mdadm/mdadm.conf` and `-M exec` of `/etc/smartd.conf` (all recorded); and suspicious `up`, `pre-up`, `post-up`, `down`, `pre-down` and `post-down` commands and `mapping` scripts (and what a script holds) in `/etc/network/interfaces`, `interfaces.d` and the files they take in with `source` and `source-directory` (at most 200 files, which is said) |
| `PERS-POLKIT` | Critical–Low | polkit rules that no package installed (above all ones that allow actions without a password), polkit files in home folders |
| `PERS-POLKIT-PERMS` / `PERS-SESSION-PERMS` | High | A polkit file or a session script that others than its owner can change: anyone could add their own rules or commands |
| `PERS-UDEV` | Critical–Medium | A udev rule runs a suspicious command (High or more), a program that others than root can change or that lies in a folder they can change (High), a console-setup script that holds more than setting the console's font and keyboard (High), or a program that no package ships unchanged, wherever it lies, `/usr/local` and new files among the system's own programs included (Medium). For an interpreter (`sh`, `bash`, `python3.13`, `perl`, `node` … with their options) the script it is given is judged too, and for a program that starts another (`env`, `nohup`, `timeout`, `flock`, `systemd-run`, `busybox` …) the program it starts, with the command split as udev splits it (quotes and `\`). A rule that sets a variable another rule runs (`ENV{REMOVE_CMD}="…"` for `RUN+="$env{REMOVE_CMD}"`) is judged as the command it is. A file a package ships unchanged and console-setup's own scripts started by its own rule are nothing; a comment line is skipped before continuations are joined, as udev does (`RUN`, `RUN{program}`, `PROGRAM`, `IMPORT{program}`, spaces around the operator and `\` continuations as udev reads them) |
| `PERS-UDEV-UNOWNED` | Medium | A rules file in `/usr/lib/udev/rules.d`, the packages' folder, that no package ships |
| `PERS-SYSTEMD-GENERATOR` | Critical/High | A systemd generator, or environment generator (`system-environment-generators`, `user-environment-generators`), that no package installed |
| `PERS-MOUNT-BIND` | High | A line of `/etc/fstab` or a local `.mount` unit binds a folder (`bind`, `rbind`), mounts an image file (`loop`, or a file as its source) or lays an overlay over a system folder (`/usr`, `/etc`, `/lib`, `/bin`, `/sbin`, `/var/spool/cron`, `/var/spool/at`, `/var/lib/dpkg`, `/root`, `/boot`, or a folder above one), so the system runs other files as its own. A folder bound over itself, and an own partition or btrfs subvolume there, are left out. `/etc/fstab` is kept in the baseline since 0.40.77 |
| `PERS-MOUNT-FUSE` | Medium–Critical | A FUSE mount in `/etc/fstab` or a local `.mount` unit runs a program (`fuse.sshfs` runs `sshfs`; `prog#source` runs `prog`) that is judged as a command started at boot is. Its file (the path given, or the name in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`) is Medium when no package installed it and High when others than root can change it; packaged ones (sshfs, ntfs-3g) are quiet |
| `PERS-SYSTEMD-DROPIN` | Critical–Medium | A `*.d/*.conf` drop-in with a suspicious command (also in the text fed to the service, `StandardInputText=` and `StandardInputData=`), or one from no package that adds `Exec…=` or `LD_PRELOAD` to a unit, or changes what it runs without an `Exec` line (`RootDirectory=`, `RootImage=`, `MountImages=`, `BindPaths=`, `BindReadOnlyPaths=`, `ExtensionImages=`, `ExtensionDirectories=`, `ExecSearchPath=`, `PAMName=`, `StandardInput=file:`): Medium, High when a file is laid over a system program or rule or a whole system folder (`/etc`, `/usr`), or what it points to can be changed by others than root. These settings count in `/run/systemd/system` too |
| `PERS-BINFMT` | Critical–Medium | A registered binary format (`binfmt_misc`) whose interpreter is in an odd place or from no package |
| `PERS-GIT-HOOK` | Critical–Low | Git hooks in repositories in system folders (etckeeper's own is skipped); `core.hooksPath`, `fsmonitor` (not a yes or no), `sshCommand` or `init.templateDir` in git settings, read as git reads them and through `include.path` and `includeIf` (up to git's depth of 10 and 100 files, which is said); a suspicious command (High or above) given to an `!` alias, the pager, the editor, an `!` credential helper or one given as a path (short names such as `cache` are git's own), `diff.external`, a diff, filter or merge driver, `difftool.*.cmd`, `mergetool.*.cmd`, `gpg.program` and `gpg.<format>.program`, `core.askPass`, `core.gitProxy`, a submodule's `update = !…` or `uploadpack.packObjectsHook` |
| `PERS-PKG-CONFIG` | High–Low | pip or npm set to use another package server, skip certificate checks or run a script (tokens are never shown) |
| `PERS-DPKG-HOOK` | Critical–Medium | dpkg runs a command at installations |
| `PERS-INITRAMFS-HOOK` | Critical–Medium | A boot image (initramfs) hook or script that no package installed |
| `PERS-INITRAMFS-UNKNOWN` | Medium | Scripts or programs inside a boot image that nothing on the system explains (full scan as root) |
| `PERS-INITRAMFS-REBUILT` | Low | A boot image written without any package activity around that time |
| `PERS-CA-ADDED` | Low | A locally added certificate authority |
| `PERS-KEY-PERMS` | High | A private SSH host or TLS key readable by others |
| `PERS-UID0` | Critical | A second account with UID 0, in every spelling glibc takes: blanks or a sign before the number (`evil:x: 0:0`, `-0`), four to seven fields or more, blanks before the line, and a `+name` line of NIS |
| `PERS-ACCOUNT-LINE` | Low | A line of `/etc/passwd` or `/etc/group` that the system leaves out because it does not parse (`0x0`, a number past 32 bits): it gives no account, but someone wrote it by hand |
| `PERS-DUP-ID` | High/Medium | Two accounts share a UID, two groups a GID, or a name appears twice |
| `PERS-APT-UNSIGNED` | Medium | A software source with `trusted=yes` or `allow-insecure=yes` |
| `PERS-APT-THIRDPARTY` | Low | A software source whose host is not in `trusted_apt_hosts` (`*.debian.org`). Not reported: scanner's own source, exactly `https://mobado.github.io/scanner`, with no options that change the checks and `Signed-By: /usr/share/keyrings/scanner-archive-keyring.gpg`, when that key is the unchanged one the installed scanner package ships |
| `PERS-APT-HOOK` | Critical–Medium | apt runs a suspicious command (hooks in `apt.conf`, `apt.conf.d` and the files they `#include`, also the program of `Acquire::<method>::Proxy-Auto-Detect` and dpkg's `--pre-invoke=`/`--post-invoke=` in `DPkg::Options`; names in any case), or any command from a file no package ships as it is (Medium) |
| `PERS-APT-BIN` | High/Medium | `Dir::Bin::*` or `APT::Compressor::*::Binary` tells apt which program to run: outside the system's folders, in a folder others can change, or (for the unpacker) a file no package ships (High), or set by a file of no package |
| `PERS-APT-DIR` | High/Medium | `Dir` or one of apt's own `Dir::Etc::*` settings moves where apt finds its settings, sources or trusted keys (High outside `/etc/apt`; keys in a moved `Trusted`/`TrustedParts` are judged like those in `trusted.gpg.d`), or `DPkg::Path` names a folder others than root can change (High) |
| `PERS-APT-INCLUDE` | High | `#include` in apt's configuration leads outside `/etc/apt`; the file is read too |
| `PERS-HISTORY` | High–Low | Suspicious commands in a shell history (reverse shells, history switched off, logs deleted, download-and-run …); only those lines are shown |
| `PERS-PERL-MODULE` | Critical/High | A Perl module, script or compiled part (`.pm`, `.pmc`, `.pl`, `.so`, also through links to files and folders) in `/etc/perl`, the first folder of Perl's search path, that no package ships unchanged (High: it runs in every Perl program, root's and apt's too); a module in `/usr/local/lib/x86_64-linux-gnu/perl` or `/usr/local/share/perl` that holds a reverse shell or a line the command analysis finds Critical. Every file of the three folders is recorded in the baseline from 0.40.65 |
| `PERS-PYTHON-STARTUP` | High–Low | A `.pth` file with `import` lines, or `sitecustomize.py`/`usercustomize.py`, from no package or changed (system folders, `/usr/local`, `~/.local`, virtual environments). High when it runs text as code, starts programs or uses the network; a `.pth` file is only skipped when every code line is exactly what setuptools, editable installs, namespace packages, virtualenv or coverage write. `sitecustomize`/`usercustomize` (source, package or compiled) are also looked for in the folders that `.pth` files add. Every `.pth` file is recorded in the baseline |
| `PERS-PYTHON-PATH` | High | A `.pth` file adds a folder that others control (also through a link): in a temporary folder or another user's home, or where the folder or one above it is writable by everyone, writable by a group with other members, or owned by someone other than root and the owner of the `.pth` file (or of the home it lies in), also through an access list (`setfacl`). A sticky folder above an existing folder does not count |
| `PERS-PYTHON-WRITABLE` | High | Others can change what Python runs: a `site-packages`, `dist-packages` or version folder, a `.pth` file or a `sitecustomize`/`usercustomize` file (or a folder above) writable by everyone, by a group with other members or through an access list, or owned by someone other than root and the owner of the home it lies in |
| `PERS-MOTD` | Critical–Medium | A script in `/etc/update-motd.d` from no package or changed; it runs as root at every login |
| `PERS-LOGROTATE` | Critical–Low | A `postrotate`/`prerotate` script in a logrotate file from no package, changed, or with a suspicious command; a suspicious `compresscmd` or `uncompresscmd`; files and folders taken in with `include` are read too (up to a depth of 10 and 100 files, which is said) |
| `PERS-ENV-PROXY` | Medium/Low | A proxy set in environment files, `curlrc`, `wgetrc` or git settings (desktop, browser, apt and pip proxies have their own rules) |
| `PERS-PAC-FILE` | Low | Proxy auto-config files (`*.pac`, `wpad.dat`) in `/etc` or home folders |
| `PERS-SSH-RC` | Critical–Medium | `/etc/ssh/sshrc` or a user's `~/.ssh/rc` runs at every SSH login |
| `PERS-SYSTEMD-LOCAL` (triggers) | Medium/Low | Local `.path` and `.socket` units show what they wait for; Medium when enabled path triggers or sockets open to the network |
| `PERS-TRIGGER-UNIT` | Medium/Low | A path or socket unit created on the fly (`systemd-run`) |
| `PERS-FALSE-LISTING` | High | A package's list names a file that nothing else shows to be its own: no checksum for it, no such package installed, or a link to a program of no package (see *Which package a file belongs to*). One finding for each file (past 20, the rest share one) |
| `PERS-UNOWNED-LIB` | High/Medium | Programs and libraries in `/usr/lib` that no package lists or ships (copies and links of packaged files are skipped; Python packages and kernel modules have other checks). High among PAM and systemd files or with hidden names: one finding for each of those, named in its title (past 20, the rest share one) |
| `PERS-UNOWNED-SYSTEM` | Medium/Low | Other files of no package in `/etc/systemd` (mount units, targets, scripts) |
| `PERS-UNOWNED-UNIT` | High | A unit of no package in `/usr/lib/systemd/system` or `user`, where only packages put units, also a link there to such a file (masks and other names of packaged units are skipped). It is recorded in the baseline |
| `PERS-UNOWNED-BIN` | High | Programs in `/usr/bin`, `/usr/sbin` and `/usr/libexec` that no package lists or ships, with their SHA-256 (links, such as those of `update-alternatives`, and copies of packaged files are skipped). Programs installed by hand belong in `/usr/local`. One finding for each program, named in its title (past 20, the rest share one) |
| `PERS-LOCAL-PACKAGE` | Low | Installed packages that no software source offers (a `.deb` from a file, or a removed source); old Debian kernels are only noted. Packed package lists (`.lz4`, `.gz`, `.xz` …) are read with apt's `apt-helper`. scanner itself is left out, with a note, while its own source is set up and apt has not fetched that source's list yet (as just after installing the `.deb`) |
| `PERS-RETIRED-PACKAGE` | Info | Packages with a Debian maintainer (`debian.org` or a Debian team list) that the sources no longer carry **and that apt installed**: named in `/var/lib/apt/extended_states`, or with the same version in `/var/log/apt/history.log*` (from a command that names no `.deb` file), `/var/log/aptitude*` or the installer's `/var/log/installer/status`. One line. The maintainer is what the package says about itself, and `dpkg -i` writes in none of these. Old kernels need the same proof. A package apt installed more than a year ago, after the installation, may have no record left (logs are kept 12 months) and is then listed as local |
| `PERS-PKG-NEWER` | Medium/Low | A version newer than anything the sources offer (Medium for central system packages) |
| `PERS-EDITOR-SCRIPT` | High/Medium | A Vim or Neovim script (`~/.vimrc`, `~/.vim/vimrc`, `~/.config/vim/vimrc`, `~/.vim/plugin`, `after`, `autoload`, `ftplugin`, `ftdetect`, `indent`, `syntax`, `colors`, `pack`, Neovim's folders, also lazy.nvim plugins, `vim.cmd("!…")`) that runs a command typical of a break-in |
| `PERS-EDITOR-EXTENSION` | Medium/Low | VS Code (also Insiders), VSCodium, Cursor or Windsurf extensions installed from a file, loaded from elsewhere, or in a folder the editor does not list (a folder must be the extension's id followed by its version) |
| `PERS-VSCODE-TASK` | High/Medium | A project's `.vscode/tasks.json`, or a user's own `tasks.json` (VS Code, VSCodium, Cursor, profiles), runs a task when a folder is opened (`runOn: folderOpen`); High when the command is typical of a break-in or `task.allowAutomaticTasks` is `"on"`. Recorded in the baseline |
| `PERS-VSCODE-AUTOTASKS` | Low | The user's settings run folder tasks without asking (`task.allowAutomaticTasks: "on"`) |
| `PERS-JETBRAINS-PLUGIN` | Info | Plugins added to IntelliJ, PyCharm and other JetBrains editors (`~/.local/share/JetBrains/*/`); new ones show as `BASE-EDITOR-NEW` |
| `PERS-BOOT-SETTINGS` | Critical–High | A suspicious command in `/etc/default/grub`, `/etc/default/grub.d/*.cfg`, `/etc/initramfs-tools/initramfs.conf` or `conf.d/*`, which update-grub and update-initramfs read as shell code |
| `PERS-KERNEL-HOOK` | Critical–Medium | A script in `/etc/kernel/*.d` or `initramfs/post-update.d` that no package installed; it runs as root at every kernel installation |
| `PERS-UKI` | Info | Unified kernel images on the EFI partition (recorded, so the baseline notices a change) |
| `PERS-QUADLET` | Critical–Info | A Podman Quadlet starts a container; Medium with host folders, host network or full privileges, higher with a suspicious command |
| `PERS-GPG-PROGRAM` | High/Medium | GnuPG is set to run a pinentry, smart card or other program from an odd place or from no package |
| `PERS-KEY-MODULE` | Critical–Medium | A PKCS#11 / p11-kit library (also in browser, SSH and OpenVPN settings) or an OpenVPN `plugin` from an odd place or from no package, or a module that runs a command |
| `PERS-CONNECT-COMMAND` | Critical–High | A suspicious command that a connection program runs from its settings: SSH's `ProxyCommand`, `LocalCommand` (only where `PermitLocalCommand yes` or `true` lets it run), `KnownHostsCommand` and `Match exec` (also `exec="…"`; a keyword may be quoted, as ssh reads it) in `/etc/ssh/ssh_config`, `ssh_config.d` and `~/.ssh/config` (with the files they `Include`); wg-quick's `PreUp`, `PostUp`, `PreDown` and `PostDown` in `/etc/wireguard`; OpenVPN's `up`, `down`, `route-up`, `route-pre-down`, `ipchange`, `tls-verify`, `auth-user-pass-verify`, `client-connect`, `client-disconnect`, `learn-address` and `tls-crypt-v2-verify` in `/etc/openvpn`, `client` and `server`. Ordinary commands (`ssh -W`, `nc`, `cloudflared`, `iptables`, `nft`) and files that a package ships unchanged are quiet; only the command lines are shown, never keys or inline key blocks |
| `PERS-MAIL-LOG-PROGRAM` | Critical–Medium | A mail or log service hands what it gets to a program: `|program` in `/etc/aliases`, `/etc/mail/aliases` (and the files they `:include:`) or `~/.forward`, `pipe` in an Exim filter, and rsyslog's `omprog` (`action(type="omprog" binary=…)`, `$ActionOMProgBinary`) or old `^program` action, and a library rsyslog loads by its path (`module(load="/x.so")`, `$ModLoad /x.so`), in `/etc/rsyslog.conf`, `/etc/rsyslog.d` and the files they take in with `include(file=…)` or `$IncludeConfig`. Medium, more when the command looks like a backdoor; a file that a package ships unchanged is quiet |
| `PERS-TOOL-COMMAND` | Critical–Medium | A suspicious command that a tool runs from its settings each time it starts: tmux's `run-shell` (`run`, not with `-C`), the condition of `if-shell` (`if`, not with `-F`) `default-command`, `default-shell`, `#(…)` in an option's format (`status-left`, `status-right` …) and what a `set-hook` runs in `~/.tmux.conf`, `~/.config/tmux/tmux.conf` and `/etc/tmux.conf`; gdb's `shell`, `!`, `pipe` and `python` (one line or a block up to `end`, judged as the code it is) in `~/.gdbinit`, `~/.config/gdb/gdbinit`, `/etc/gdb/gdbinit` and `gdbinit.d`; the files tmux's `source-file` and gdb's `source` take in (a `.py` file as Python; at most 64, which is said); cargo's `runner` and `rustc-wrapper` (and `rustc-workspace-wrapper`, `rustc`) in `~/.cargo/config.toml` and `~/.cargo/config`. Ordinary commands (a plugin manager, `sccache`, `qemu-…`, `wine`) are quiet, and so is a system file that a package ships unchanged |
| `PERS-APT-CONFIG` | Medium/Low | apt accepts unsigned or old lists, skips certificate checks, or uses a proxy (passwords are not shown) |
| `PERS-APT-KEY` | Medium/Info | Signing keys from no package: trusted for every source (`trusted.gpg.d`), or only for the sources that name them |
| `PERS-TRANSIENT-UNIT` | Critical–Medium | A service created on the fly (`systemd-run`) with a suspicious command |
| `PERS-ENV-INJECT` | Critical–Low | `/etc/environment` (read as pam_env reads it), `environment.d` (`/etc`, `/run`, `/usr/local/lib`, `/usr/lib` and your own; read as systemd reads it), `.pam_environment`, `/etc/security/pam_env.conf` (in its own form, `NAME DEFAULT=… OVERRIDE=…`; `LD_PRELOAD` there is `PERS-SHELLRC`, Critical, as in `/etc/environment`) or a shell start file sets a variable that loads code, every assignment of a shell line counted (`export A=1 B=2`, `NAME+=…`, `declare -x`, `readonly`, after `;`, `&&`, `||` or `if`, `then`, `do`, `{`, `!`, `time`, `command`; not inside a subshell `( )`) (as `PROC-ENV-INJECT`, which also knows `APT_CONFIG` outside `/etc/apt` and a `LESSOPEN`/`LESSCLOSE` that runs something other than Debian's filters; units, drop-ins, sshd's `SetEnv`, crontabs and saved `at` environments are judged by the same rules); `LD_PRELOAD` in environment.d or `.pam_environment` is High for each library the settings do not allow, Critical in a temporary or home folder, and a temporary folder in `LD_LIBRARY_PATH` is High |
| `PERS-EMPTY-PASSWORD` | Critical/High | An empty password field in `/etc/shadow` or in `/etc/passwd` itself (which libc and pam_unix take as the password when it is not `x`): anyone logs in or uses `su` without a password. Critical for an account with UID 0 |
| `PERS-PASSWD-HASH` | Medium | A password or hash written in `/etc/passwd` instead of `/etc/shadow` (anything but `x`, `*` or `!…`); the value is never shown |
| `PERS-SYSACCT-SHELL` / `PERS-SUDO-NOPASSWD` | High–Low | Account and sudo settings, read as sudo reads them: aliases are followed (in any order, through each other, ending where they name each other), each list of a rule after `:` has its own tags, and each setting of a `Defaults` line counts on its own (`! authenticate` with a space). `PERS-SUDO-NOPASSWD` is Medium for `Defaults !authenticate`, `exempt_group`, a `pam_service`, `pam_login_service` or `pam_askpass_service` of another PAM file, and for a command without a password that is `ALL`, a shell or an interpreter, a program that easily gives root with any arguments (`vim`, `less`, `find`, `tar`, `tee`, `cp`, `systemctl` …), a wildcard (`/usr/bin/*`), a file others can change, or with `CHROOT=*`; other commands without a password are Low. `/etc/doas.conf` is judged the same way (`permit nopass`) |
| `PERS-SUDO-INCLUDE` | High | `#include`, `#includedir`, `@include` or `@includedir` in sudoers leads outside `/etc/sudoers.d`; the files are read like sudoers files |
| `PERS-SUDO-ENV` | High | `Defaults !env_reset`, `env_keep` or `env_check` of a variable that loads code (`LD_*`, `BASH_ENV`, `PYTHON*` …) or of a wildcard that matches one (`*`, `LD*`), `Defaults setenv`, a `SETENV:` tag, a folder others can change in `secure_path`, and doas's `keepenv` or `setenv` of such a variable; Medium for `runchroot=*` and `CHROOT=*` with the password |
| `PERS-SUDO-PLUGIN` | High | `/etc/sudo.conf` names a `Plugin` or `Path` file, or sudoers a `group_plugin`, outside the system folders, or one no installed package lists |
| `PERS-SUDO-ADMIN` | Medium | A rule makes every user (`ALL`) an administrator, with their own password (Medium); or a rule in a sudoers file that no package installed makes a named user, or a group other than sudo, admin and wheel, an administrator (Low) |
| `PERS-USERDB` | High–Low | A file in systemd's userdb folders (`/etc/userdb`, `/run/userdb`, `/run/host/userdb`, `/usr/local/lib/userdb`, `/usr/lib/userdb`) that adds an account, a group or a membership beside `/etc/passwd` and `/etc/group`: High for membership of a privileged group (`sudo`, `adm`, `docker` …) or an account with UID 0, Medium for another account, Low for other groups and memberships, and Low for all of them while `nsswitch.conf` does not ask `systemd` |
| `PERS-CRON-ENV` | Critical–Low | A crontab, `/etc/anacrontab` or the saved environment of an `at` job sets `SHELL` to something but an ordinary shell, `PATH` with a folder anyone can write to or a relative entry, `BASH_ENV`/`ENV`, or `LD_*`. Crontab lines are read as Debian's cron reads them, with the name or the value in quotes (`"SHELL"=/opt/x`); anacrontab fields are split at any number of blanks |
| `PERS-SYSTEMD-ENVFILE` | Critical–Low | In a unit or a drop-in, `Environment=` sets a variable that loads code, or a file read through `EnvironmentFile=` (wildcards expanded, `%i` filled in with each enabled instance) sets `LD_PRELOAD`/`LD_AUDIT` (Critical), another variable that loads code, or one that points into `/tmp`, `/home` … |

## Desktop session (`desktop_session`)

Everything tied to a graphical session. Each title starts with a label: `[xdg]` (shared
standards), `[kde]`, `[gnome]`, `[cinnamon]`, `[mate]`, `[xfce]`, `[lxqt]`, `[wm]` (sway, i3 and other window managers, LXDE),
`[login]` (login screen), `[x11]`, `[input]`, `[remote]`, `[media]` (sound, camera, screen),
`[portal]`, `[flatpak]`, `[snap]` and `[appimage]`.

**Servers.** If the machine has no desktop session, login screen or X server installed and no
graphical program running, only the keyboard check runs and the report notes it. A baseline
made then reports `BASE-DESKTOP-NEW` (High) when a desktop appears.

**How findings are graded**

| Level | Meaning | Examples |
|-------|---------|----------|
| Critical / High | What runs is itself suspicious | download-and-run, reverse shell, program in `/tmp`, unknown keyboard reader outside the system folders |
| Medium | It works, but changes what runs or who sees your data | program no package installed, entry replacing a system one, proxy, remote desktop, `xhost +`, own portal |
| Low (information) | Your own ordinary things, worth knowing | own session scripts, installed programs in autostart, extensions already there at the baseline, screen lock off |
| Baseline difference | A startup file is new or changed | Medium in a home folder, High for system files; state that changes at every logout is not recorded |

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `PERS-AUTOSTART` | Critical–Low | `[xdg]` autostart (`/etc/xdg`, `/usr/share/autostart`, GNOME and user folders): suspicious commands; own scripts, programs no package installed, or a user entry that replaces a system entry (Medium); installed programs in a user's autostart (Low) |
| `PERS-SESSION-SCRIPT` | Critical–Low | X11 and login-screen scripts, `~/.xprofile`, `~/.xinitrc`, `~/.xsessionrc`, Plasma `env` and `shutdown`, XFCE `xinitrc` |
| `PERS-DM-SCRIPT` | Critical–Medium | `[login]` LightDM, SDDM or GDM settings that run an unusual command |
| `PERS-DBUS-SERVICE` | Critical–Low | Session D-Bus services in home folders or `/usr/local` (Medium when they replace a system service, such as a portal) |
| `PERS-PORTAL` | Medium | A desktop portal that no package installed |
| `PERS-DESKTOP-COMMAND` | Critical–Medium | A command from a desktop's own settings that is suspicious or runs from an odd place: KDE saved session, notification actions and shortcuts; GNOME shortcuts and saved session; XFCE session, shortcuts, saved session and panel; Cinnamon and MATE shortcuts and MATE panel buttons; LXQt shortcuts; sway (also `~/.config/sway/config.d`), i3, Hyprland (with the files of `include` and `source =`, at most 100, which is said; and the bar's `status_command`), swayidle, openbox, LXDE, labwc, wayfire, fluxbox, xscreensaver, bspwm's `bspwmrc`, river's `init`, qtile's `autostart.sh` and `config.py`, awesome's `rc.lua`. Also KDE's add-ons of your own: Plasma widgets (plasmoids) that run commands through the `executable` engine, Konsole profiles (`Command=`), KRunner's D-Bus plugins and the scripts of power management (`powerdevilrc`, `powermanagementprofilesrc`), and XFCE's generic monitor (`genmon-*.rc`). Also what file managers offer in their right-click menu: Dolphin (`kio/servicemenus`), Nautilus, Nemo and Caja scripts, Nemo actions, Thunar's `uca.xml` and `file-manager/actions` (PCManFM). These files are recorded for the baseline; they run only when chosen, so they do not count as starting by themselves. The copies of the system's own defaults that Thunar, LXQt and LXDE make at the first login are not recorded until they hold something of their own |
| `PERS-FM-EXTENSION` | Low | A Python extension of your own for Nautilus, Nemo or Caja, which the file manager loads every time it starts (suspicious ones are `PERS-DESKTOP-COMMAND`). It counts as autostart: a program of no package that it starts is High (`PERS-STARTS-UNOWNED`) and part of the linked Critical finding |
| `PERS-WINDOW-MANAGER` | Critical–Medium | LXQt's `session.conf` names as window manager something that no package installed |
| `PERS-KWIN-SCRIPT` / `-RULE` | Medium/Low | `[kde]` an own KWin script is on (Medium when it can start programs); window rules that make windows invisible |
| `PERS-DESKTOP-PROXY` | Medium | KDE or GNOME settings send traffic through a proxy (passwords are not shown) |
| `PERS-REMOTE-DESKTOP` / `PERS-SCREEN-LOCK` | Medium / Low | GNOME remote desktop is on / the screen lock is off or weakened (KDE, GNOME, Cinnamon, MATE, xfce4-screensaver, light-locker, or one of these switched off in your autostart folder) |
| `DESK-REMOTE-SCREEN` | High/Medium | A remote desktop program from `remote_desktop_programs` is running (also on servers), or KDE screen sharing allows unattended access |
| `DESK-FLATPAK-OVERRIDE` / `-REMOTE` / `-ACCESS` | High–Low | Extra permissions added to Flatpak apps (writing where things start — `xdg-config/autostart`, `xdg-config/systemd`, `xdg-data/systemd`, `~/.bashrc`, `~/.profile` and the like, also as full paths — is High; reading there, `:ro`, is not); sources outside Flathub or without signature check; apps with wide access |
| `DESK-SNAP` | Medium/Low | Snaps installed from a local file or in developer mode; classic snaps |
| `DESK-APPIMAGE` | Low | AppImage programs in home folders (nothing verifies or updates them) |
| `PERS-GNOME-EXTENSION` / `PERS-CINNAMON-ADDON` | Medium/Low | Own GNOME Shell extensions, and Cinnamon applets, desklets and extensions, that are switched on (read from the dconf database). JavaScript that runs inside the shell. Medium when added since the baseline |
| `PERS-UNOWNED-EXTENSION` | High | A GNOME Shell extension or Cinnamon add-on in `/usr/share` whose code no package installed, or changed |
| `DESK-X11-SESSION` | Info | For each user whose session is X11: what that means (any program there can read typing and the screen and type into windows), with the advice to choose Wayland where the login screen offers it |
| `PERS-X11-OPEN` | Medium | `xhost +` opens the X11 display to others |
| `PERS-MIME-HANDLER` | High–Info | `mimeapps.list` sends links or files to a menu entry of one's own (Medium for web, mail, folders, text and PDF; Info for app sign-in links) or to one with a suspicious command |
| `PERS-LAUNCHER` | Critical–Medium | A menu entry in a home folder with a suspicious command, one that starts something from a hidden, cache or download folder, or one that replaces an installed program's entry |
| `DESK-AUTOLOGIN` | Medium | SDDM, GDM, LightDM or greetd logs a user in by itself |
| `DESK-LINGER` | Low | Services of a user run without a login (lingering) |
| `DESK-SESSION-REMOTE` / `-ROOT` | Medium/Info | A graphical session from another computer, or a desktop running as root |
| `DESK-XSERVER-OPEN` | High | Xorg or Xwayland runs without access control or accepts network connections |
| `DESK-XWAYLAND-KEYS` | Medium/Low | KDE lets X11 programs see all typing, or the mouse, under Wayland |
| `DESK-INPUT-INJECT` | High–Low | A program that can type and click for you (`ydotool`, `wtype`, `xdotool`, holders of `/dev/uinput`); High when an accepted holder runs foreign code. Info for the guest agents of virtual machines (`spice-vdagent`, `open-vm-tools`, VirtualBox's and QEMU's) at their usual paths, exactly as their packages ship them and running no foreign code; copies installed by hand, such as from VirtualBox's disc image in `/opt`, stay Medium |
| `DESK-INPUT-GROUP` / `-OPEN` | Medium / High | Users in the `input` group; keyboard devices, raw HID devices (`hidraw`) or the virtual keyboard opened to everyone by a local udev rule |
| `DESK-AUDIO-EXEC` / `-NETWORK` / `-SCRIPT` / `-VIRTUAL` | High–Info | PipeWire/WirePlumber settings from no package that start programs, send audio over the network, run own scripts or add virtual devices |
| `DESK-RECORDING` | High–Info | A program is recording sound or video right now (`pw-dump`); High from an odd place, Medium for recording tools |
| `DESK-DEVICE-OPEN` | High–Info | A program holds the camera or microphone device itself |
| `DESK-PORTAL-GRANT` | Low/Info | Apps with a remembered permission to control or record the screen (Low), or to use camera, microphone, location or the background |
| `PROC-INPUT-READER` | High/Medium | A program that reads `/dev/input` or a raw HID device (`/dev/hidraw*`, which a keyboard has too) directly and is not a known compositor, key or mouse tool (for a raw HID device alone also a browser, a security-key or smart-card tool, or a device manager) (High from outside the system folders, and when a known one runs foreign code), known keyloggers, or `xinput test`. The report's notes also say whether each session is Wayland or X11. While an X11 session runs, this, `DESK-INPUT-INJECT` and `PERS-X11-OPEN` weigh one step more: Low becomes Medium, and Medium High for a program that no package installed |

## Pending updates (`updates`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `UPD-SECURITY` | Medium | Security updates are waiting (from `apt-get -s upgrade`, a simulation) |
| `UPD-AVAILABLE` | Low | Other updates are waiting |
| `UPD-REBOOT` | Medium/Low | A reboot is needed to finish installed updates |
| `UPD-STALE-LISTS` | Low | The package lists are more than a week old |
| `UPD-NO-SECURITY-REPO` | Medium | No software source provides security updates |
| `UPD-OLD-REPO` | Low | A Debian source for an older release |
| `UPD-MICROCODE` | Medium | `intel-microcode`/`amd64-microcode` is not installed (real machines only) |
| `UPD-FIRMWARE` | Low | `fwupd` missing, or its list of firmware updates older than 90 days |

## Login attempts (`auth_logs`)

Reads the systemd journal, or `/var/log/auth.log*` when the journal is not available (for
example on a mounted disk), and never further back than `log_days` days (default 28, four
weeks; for a mounted disk counted from its newest log line). "Many" means at least
`login_fail_threshold` (default 10).

Anyone may write a log line under any program name (`logger`). In the journal a line therefore
only counts when the journal's own fields (`_UID`, `_EXE`, `_SYSTEMD_UNIT`, which a sender
cannot set) show that root, the polkit service, or `sudo`, `su`, `pkexec`, `gpasswd`, the
polkit helper or a screen lock sent it, the last ones only under their own name. Each group is
asked for by itself, so a flood of other lines cannot push the real ones out. A program of the
person can still imitate `sudo`, `su`, `pkexec` and screen locks; their findings are never more
than Medium. `auth.log` has no such fields, and its findings say that they may be forged.

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `AUTH-SSH-SUCCESS-AFTER-FAIL` | **Critical** | An address made 5 or more failed SSH attempts and then logged in |
| `AUTH-SSH-ROOT-PASSWORD` | High | root logged in over SSH with a password |
| `AUTH-SSH-PUBLIC` | Medium/Low | A successful SSH login from an internet address (Low with a key) |
| `AUTH-SSH-BRUTEFORCE` | Medium | Many failed SSH logins from one address |
| `AUTH-SSH-FAILED` | Low | A few failed SSH logins (all addresses in one finding) |
| `AUTH-SSH-INVALID-USER` | Medium/Low | SSH attempts with user names that do not exist |
| `AUTH-SUDO-FAILED` | Medium/Low | Wrong sudo password |
| `AUTH-SUDO-DENIED` | Medium | A user who may not use sudo (for that command) tried to |
| `AUTH-SU-FAILED` | Medium/Low | Wrong password with `su` |
| `AUTH-LOCAL-FAILED` | Medium/Low | Wrong password at the console, display manager (SDDM, GDM, LightDM), screen lock or password dialog; the evidence says where. The KDE password box closing after a fingerprint or smart card unlock logs a "failure" too; those are not counted |
| `AUTH-PKEXEC-DENIED` | Medium/Low | A request to run something as root through `pkexec` was refused |
| `AUTH-POLKIT-FAILED` | Medium/Low | Wrong password in an administrator dialog (polkit) |
| `AUTH-ADMIN-ACTIONS` | Medium/Low | What was run with `pkexec` and approved in polkit dialogs (Medium for programs from a temporary or home folder) |
| `AUTH-NEW-USER` | Low | An account was created (from the logs) |
| `AUTH-GROUP-ADD` | Medium | A user was added to a powerful group (sudo, docker …) |
| `AUTH-LOG-UNCONFIRMED` | Low | Lines in the journal that look like logins but are not from the program that writes them (forged, or from a program that had already exited); not counted elsewhere |

## Baseline comparison (`baseline`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `BASE-SUID-NEW` | **Critical** | A new SUID/SGID file since the baseline (Low when apt installed it and it matches the package) |
| `BASE-CAPS-NEW` / `BASE-CAPS-CHANGED` | High/Medium | A file has capabilities that it did not have when the baseline was made, or other ones (High when one of them gives root's power over the machine). A file that lost its capabilities is not reported |
| `BASE-SUID-CHANGED` | Critical/Medium | A SUID/SGID file changed. Not reported when verified as an apt upgrade; Medium if it matches its package but apt did not touch it; Critical if it differs or no package owns it |
| `BASE-SUID-PERMS` / `-REMOVED` | High/Low | Changed permissions / file gone |
| `BASE-LISTEN-NEW` | High/Medium | A new listening port. Random ports are ignored only for a program the baseline knows by its full path (older baselines know names, which are then believed for programs under `/usr`) |
| `BASE-ACCOUNT-NEW` / `-UID` / `-SHELL` / `-GROUP` / `-PASSWORD` / `-REMOVED` | Critical–Low | New accounts, changed user id or shell, new powerful group, a locked account got a password (root and service accounts High, ordinary accounts Medium) |
| `BASE-PERSIST-NEW` / `-CHANGED` / `-REMOVED` | High–Low | A persistence file appeared / changed / disappeared |
| `BASE-PERSIST-WATCHED` | Info | Files of a kind the older scanner did not record, from no package and unchanged since before the baseline was made: listed once, then watched |
| `BASE-SSH-KEY-NEW` | **Critical** | A new key in an `authorized_keys` file |
| `BASE-BLUETOOTH-NEW` | High/Medium | A new paired Bluetooth device (High for a keyboard) |
| `BASE-ADDON-NEW` | Medium | A browser add-on that was not switched on before |
| `BASE-UNIT-ENABLED` | High | A unit switched on since the baseline (a link in a `*.wants`, `*.requires` or `*.upholds` folder, also in home folders), or one that points elsewhere now. Not reported when the unit it points to came with an apt install or upgrade after the baseline |
| `BASE-UNIT-DISABLED` | High–Info | A unit that was switched on when the baseline was made is not any more (its link is gone). Medium; High for a unit that protects the system (`auditd`, `apparmor`, `ufw`, `firewalld`, `nftables`, `netfilter-persistent`, `fail2ban`, `unattended-upgrades`, apt's daily timers, `dailyaidecheck`, `usbguard`, scanner's own timers); Low for a link in a home folder. Info when its unit file is gone too and the folder of the link was last changed while apt ran after the baseline (Medium for a protecting unit). A link that this scan may not look for is not reported; it is a gap |
| `BASE-LOCAL-PROGRAM-NEW` / `-CHANGED` | High/Medium | A new or changed file or link in `/usr/local/bin` or `/usr/local/sbin`. High when packed with UPX |
| `BASE-HOME-PROGRAM-NEW` / `-CHANGED` | High/Medium | A compiled program or script that may be run (execute permission) that was not there before in a home folder itself, its download folders (three levels) or `~/.local/bin`; or a compiled one that changed. High when packed with UPX. At most 30 are listed one by one. Part of `fs_perms`; a baseline from an earlier version gets the list from the next clean scan as root |
| `BASE-EDITOR-NEW` | Low | A new editor extension |
| `BASE-LOCAL-PACKAGE` | Medium | A package that no source offers and that was not installed in this version when the baseline was made, also one that looks like an old Debian package. Packages a release upgrade leaves behind were installed then and stay quiet |
| `BASE-PACKAGE-REPLACED` | High/Medium | A package's file list, checksum list, install scripts, debconf script (`config`) or triggers (`/var/lib/dpkg/info`) changed while its version stayed the same. High when no source offers the package, and when only the file list changed. A list that apt wrote while installing (another package taking a file over) is not reported. A baseline from an earlier version gets the lists from the next clean scan as root |
| `BASE-PACKAGE-CHANGED` | Medium | Packages installed in another version, newly installed or with new files for another architecture, that apt's history does not explain (see below); one finding with the list. After moving the system to a new disk or restoring a backup every package can show here: check a few and save a new baseline. A new version of scanner itself installed from a `.deb` is listed too, with the `gh attestation verify` command to check the file |
| `BASE-PACKAGE-REMOVED` | High–Info | A package that the baseline recorded is no longer installed. Medium, High for a package that protects the system (`auditd`, `apparmor`, `ufw`, `firewalld`, `nftables`, `iptables`, `fail2ban`, `aide`, `unattended-upgrades`, `debsums`, `rkhunter`, `chkrootkit`, `usbguard`). When apt's or aptitude's history shows that it removed the package after the baseline, the ordinary ones are one Info finding with the list, and a protecting one is Medium. A clean scan as root then drops the package from the automatic baseline |
| `BASE-FIREWALL-ON` | Info | A firewall was switched on since the baseline (nothing refused incoming connections before): its own rules from ufw's unchanged `before.rules` / `before6.rules` are not listed as new, rules of your own still are |
| `BASE-FIREWALL-OFF` | High | A firewall that was on is off |
| `BASE-FIREWALL-RULE` | Medium/Low | A new accept rule, or a new rule that sends an internet address to a port of this computer, since the baseline (root; compared without counters, with the members of named sets). Medium for incoming chains, Low for forwarded and other traffic. In Docker's and libvirt's own chains (not `DOCKER-USER`) private addresses and `veth*`/`br-*` names are ignored, so a new container is not a new rule |
| `BASE-EFI-FILE-CHANGED` | Medium/Info | A boot file built on this computer (such as a local `grubx64.efi`) or one in another folder of the EFI partition (`.efi` files, up to 500, recorded since 0.40.68) changed, or such a file is new to a baseline that read the partition; Info when `dpkg.log` shows an update of GRUB (or fwupd) after the baseline, and the baseline then takes the new file in |
| `BASE-DEVICE-NEW` | Medium | A USB keyboard or Thunderbolt device that was not connected before |
| `BASE-APPARMOR-OFF` | High | AppArmor or SELinux stopped protecting |
| `BASE-DESKTOP-NEW` | High/Medium | A graphical desktop appeared on a machine that had none; a virtual or remote screen (Xvnc, x11vnc, Xvfb) started running |
| `BASE-SECUREBOOT-OFF` / `BASE-LOCKDOWN-OFF` | High | Secure Boot or the kernel lockdown was switched off |
| `BASE-BOOT-ENTRY-NEW` / `-CHANGED` / `BASE-BOOT-ORDER` | Medium/Low | UEFI boot entries or their order changed |

### What a baseline holds, and how it is made

A baseline is the scanner's picture of one machine at one moment, as JSON (`format_version` 1): it
holds what later scans compare with, and nothing else. It is made two ways: by the first complete
nightly scan as root (the automatic baseline, `/var/lib/scanner/baseline.json`), or by
`sudo scanner --cli --baseline-save FILE`. Neither is made from a scan that found anything Critical or
High, that ran without all five core modules, or in which a module failed; the automatic one is only
ever written by the nightly scan.

| Part | What it represents | From module |
|------|--------------------|-------------|
| `suid` | every SUID/SGID file on the local file systems (also in btrfs subvolumes, which have their own device numbers; network and FUSE mounts are left out and listed in a note, a directory on a device that no mount covers is a gap), with owner, mode and checksum | `fs_perms` |
| `listeners` | every listening port with its program's full path | `net_proc` |
| `persistence_files` | the files that start things or decide who may log in (cron, systemd, SSH, PAM, sudo, apt sources, shell and Python startup files...), by checksum | `persistence` |
| `accounts`, `ssh_keys` | users with their privileged groups; every key that may log in | `persistence` |
| `enabled_units`, `local_programs`, `editor_plugins` | units that are switched on, what is in `/usr/local/bin`, editor extensions | `persistence` |
| `installed_packages`, `package_sums`, `local_packages` | every package and version, a fingerprint of dpkg's checksums and scripts for each, packages no source offers | `persistence` |
| `home_programs` | programs in home folders, download folders and `~/.local/bin` | `fs_perms` |
| `desktop`, `shell_addons`, `addons` | signs of a desktop, desktop shell add-ons, browser add-ons | `desktop_session`, `browsers` |
| `bluetooth`, `peripherals`, `boot`, `firewall_rules` | paired devices, USB keyboards and Thunderbolt devices, boot settings and entries, accept rules | `net_proc`, `kernel`, `firewall` |

A part is empty (or missing) when its module did not run or could not read it, and the comparison
then skips it: nothing is reported as new from a part the baseline never held. A baseline does not
hold file contents (only checksums), processes, logs, other users' files or anything about what the
machine did, so it shows change, not harm: what was already wrong when it was made looks normal
afterwards. It is read only after checks (size, entries, format, unchanged while read, and as root
only if no one else can change it), and each save keeps the previous one as `.bak`.

### After a scanner upgrade

A newer version records more kinds of files than an older baseline holds. Those that are
exactly what their package ships (also through a link the package ships) are not reported;
those from no package that have not changed since before the baseline become one
`BASE-PERSIST-WATCHED` line; only files changed after the baseline are listed one by one. All
of them are taken into the automatic baseline after a clean scan as root; it counts as updated
once such a scan has included both `persistence` and `desktop_session`.

### How an apt upgrade is verified

A changed (or new) SUID or persistence file is accepted as an upgrade only when **all** hold:
a package owns it (`/var/lib/dpkg/info/*.md5sums`, or a conffile in `/var/lib/dpkg/status`),
its content equals that package's checksum, and `/var/log/dpkg.log` shows an install/upgrade of
the package after the baseline (or its file list was rewritten since). This uses dpkg's own
MD5 records, like `debsums`; a root attacker who also rewrites those records and the log could
fool it, so run `debsums` or scan from trusted media when in doubt.

A changed or new **package** is accepted, and written into the automatic baseline with its new
version and fingerprint, only when **all** hold: apt or aptitude's history shows that exactly this
version was installed after the baseline, by a command that was not handed a `.deb` file; none of
dpkg's files for the package (`/var/lib/dpkg/info`) has been written since that run ended (its
file list may have been written by a later run of apt); and a software source offers the package. Everything else is gathered in `BASE-PACKAGE-CHANGED`, so
packages stay protected as updates arrive. A root scan is needed to update the baseline.

## External tools (`external:*`)

| Rule | Usual level | Meaning |
|------|-------------|---------|
| `EXT-DEBSUMS-CHANGED` / `-MISSING` | Critical–Low | A package file differs from its `.deb` / is missing. A file that debsums could not see is not "missing": files of the kernel that is running, and of a package of which nearly all files are said to be missing (90 %, at least 10), are one note that they could not be seen (a gap), and a changed one is still `-CHANGED` (a kernel module: Critical) |
| `EXT-LYNIS-WARN` / `-SUGGEST` | Medium/Low | Lynis warnings and hardening suggestions. A failed `apt-get check` (PKGS-7390) is tried again and is Low when it passes |

`chkrootkit` and `rkhunter` are no longer run (since 0.14.0): they mostly raised false alarms
on Debian 13, and the scanner's own checks cover hidden modules and processes, known rootkit
module names, changed system files and login record gaps.

## What it cannot see

* A **kernel rootkit** can lie to every user-space program. `ss` ↔ `/proc/net` and
  `sched_debug` ↔ `/proc` catch simple ones; for certainty, scan the disk from trusted boot
  media with `--root /mnt/disk`.
* Without **root**, other users' processes, `/root`, `/var/spool/cron` and debugfs are
  unreadable. The report says what was skipped.
* Very large folders are only searched up to a limit; the notes then say `Incomplete` and which
  search stopped early. In home folders, ordinary folders are searched before hidden ones, the
  hidden folders with Python environments each on their own. Skipped are `node_modules` and
  `.git` everywhere, and caches, games and containers at their usual place only (`~/.cache`,
  `~/.local/share/Trash`, `Steam`, `containers`, `flatpak`, `~/.var`, `.cargo/registry`,
  `.rustup`, `.npm`, `.yarn`, `.gradle`, `.m2`, `.conda/pkgs`, `go/pkg/mod` …): a project folder
  with one of these names is searched.
* A scan is a short moment: the password wallet is only heard while the scanner listens, and a
  program that read a password file and closed it before the scan leaves nothing open. A program
  that ends right after asking the wallet may not be identified.
* **Places left out on purpose** (0.40.62), because they are rare, belong to other programs, or
  could not be read without guessing:
  * SSH: options given on the command line (`ssh -o ProxyCommand=…`); `Include` is followed for
    file names (with `*` and `?`), not for `Match` conditions. OpenVPN's commands are judged
    whatever `script-security` allows; wg-quick files outside `/etc/wireguard` (given by path)
    are not read. NetworkManager runs no `PostUp` or `up` commands, so its connections are not
    judged for them.
  * Mail and logs: `~/.procmailrc`, Sieve scripts, Postfix's `pipe` services in `master.cf`,
    Exim's own routers in `exim4.conf`, rsyslog files reached by `include()` from other
    folders, and syslog-ng's `program()` destinations.
  * tmux's `source-file`, gdb's `source` and auto-loaded scripts (`*-gdb.py`), and cargo's
    settings inside a project (`<project>/.cargo/config.toml`) and its `[env]`.
  * Command links: only `/etc/alternatives`, `/usr/bin` and `/usr/sbin` are followed; a link
    whose final file belongs to a package but was changed is told by the package checks, not
    here.
  * sudo: the rules are judged line by line, not per user, so `Defaults:bo !authenticate`
    counts as a password turned off whoever it names.
* A **baseline** only shows change. If the machine was already compromised when it was made,
  the intrusion looks normal – which is why it is not saved automatically when the first scan
  has critical or high findings.
