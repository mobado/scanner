#!/bin/sh
# Runs inside the lab machine, which has no network card: scan, start the sample, wait, scan
# again and send the report out on the second serial port. Then the machine switches off.
# With CLEAN=<name> in the options it starts an ordinary program instead (the false-alarm test,
# see clean-programs.txt), installed the way a person would.
exec >/dev/ttyS0 2>&1
echo "LAB: starting"
finish() {
    sync
    systemctl poweroff &
    sleep 60
    echo o >/proc/sysrq-trigger
}
mkdir -p /run/lab
mount -o ro,nosuid,nodev /dev/disk/by-label/SAMPLE /run/lab || finish
. /run/lab/options

# A pretend network that leads nowhere: a program that calls home shows its attempt, and not a
# single packet leaves the machine (there is no network card at all).
ip link add lab0 type dummy
ip addr add 10.77.0.2/24 dev lab0
ip link set lab0 up
ip route add default via 10.77.0.1 dev lab0
ip neigh add 10.77.0.1 lladdr 02:00:00:00:00:01 dev lab0
rm -f /etc/resolv.conf
echo "nameserver 10.77.0.1" >/etc/resolv.conf
echo "LAB: network interfaces:"
ip -o link | cut -d: -f2

# What is this file? "x86-64" is a 64-bit program for Linux on an x86 processor, no other.
part() { od -An -j"$2" -N"$3" -tx1 "$1" | tr -d ' \n'; }
kind() {
    if [ "$(part "$1" 0 4)" != 7f454c46 ]; then
        echo not-elf
        return
    fi
    case "$(part "$1" 18 2)" in
    3e00) ;;
    0300) echo x86 && return ;;
    *) echo another-processor && return ;;
    esac
    case "$(part "$1" 4 1) $(part "$1" 7 1) $(part "$1" 16 2)" in
    "01 "*) echo x86 ;;
    # 2 and 3 are programs, for Linux (0 or 3 says so); others say here which system they are for
    "02 00 0200" | "02 00 0300" | "02 03 0200" | "02 03 0300")
        if grep -qaF /system/bin/linker "$1"; then echo not-linux; else echo x86-64; fi ;;
    "02 00 "* | "02 03 "*) echo not-a-program ;;
    *) echo not-linux ;;
    esac
}
# Is this one to start? A series wants 64-bit x86 programs only; a single run also takes
# scripts and 32-bit programs. What cannot run here is never started.
wanted() {
    case "$(kind "$1")" in
    x86-64) true ;;
    x86 | not-elf) [ "${ONLY:-any}" != x86-64 ] ;;
    *) false ;;
    esac
}
scan() { scanner --cli --no-sudo --no-auto-baseline --deep-pid-scan --config /etc/scanner/whitelist.toml --json "$@"; }
home=$(getent passwd anna | cut -d: -f6)
downloads=$home/Downloads
# a report goes out on the second serial port, between lines the lab looks for
send() {
    stty -F /dev/ttyS1 raw -echo
    {
        echo "BEGIN-$1"
        gzip -c "$2" | base64
        echo "END-$1"
    } >/dev/ttyS1
}

# The timeline of a real sample's run (summarize.py, timeline lines and "course:"): the kernel's
# audit records of the programs started, the connections tried, the ends and the crashes, from
# before the first scan until the wait is over, streamed out on the third serial port
# (timeline.log). The audit daemon of the desktop layer (guest-system.sh) runs with settings of its
# own under /run: its log is there, nothing goes to the console, the kernel log or the journal,
# and a full queue loses records (counted) instead of slowing a program down. No program is put
# around the sample: it starts as before. Only root can write to the port; a sample that gets root
# can write to it too, and the summary says so.
timeline=/run/lab-audit
timeline_start() {
    if [ "${AUDIT:-yes}" != yes ] || [ ! -x /usr/sbin/auditd ] || [ ! -c /dev/ttyS2 ]; then
        echo "LAB: timeline not recorded"
        return 0
    fi
    chown root:root /dev/ttyS2 && chmod 0600 /dev/ttyS2 && stty -F /dev/ttyS2 115200 raw -echo || {
        echo "LAB: timeline not recorded"
        return 0
    }
    mkdir -p -m 0700 "$timeline" "$timeline/plugins.d"
    cat >"$timeline/auditd.conf" <<END
local_events = yes
write_logs = yes
log_file = $timeline/audit.log
log_group = root
log_format = RAW
flush = DATA
freq = 0
max_log_file = 40
num_logs = 2
max_log_file_action = ROTATE
space_left = 2
space_left_action = IGNORE
admin_space_left = 1
admin_space_left_action = IGNORE
disk_full_action = IGNORE
disk_error_action = IGNORE
name_format = NONE
q_depth = 2000
overflow_action = IGNORE
plugin_dir = $timeline/plugins.d
END
    chmod 0600 "$timeline/auditd.conf"
    # only what the summary reads, from the mark of the sample's start on (the scan before it is
    # recorded, so that both scans are alike, but not sent), at most 10 MB, then one line that says
    # so; the end mark and the line after it pass in any case
    cat >"$timeline/stream.awk" <<'END'
BEGIN {
    most = 10485760
    "date +%s.%N" | getline now
    close("date +%s.%N")
    line = "LAB-TIMELINE start " now
    print line
    fflush()
    used = length(line) + 1
}
/^type=(SYSCALL|SOCKADDR|ANOM_[A-Z_]+|USER) / {
    mark = /^type=USER / && index($0, "lab-timeline ") > 0
    if (!started && !(mark && index($0, "lab-timeline sample ") > 0))
        next
    started = 1
    if (!capped && used + length($0) + 1 > most) {
        capped = 1
        print "LAB-TIMELINE capped"
    }
    if (!capped || mark) {
        print
        used += length($0) + 1
    }
    fflush()
    if (mark && index($0, "lab-timeline end ") > 0) {
        print "LAB-TIMELINE end"
        fflush()
        exit
    }
}
END
    : >"$timeline/audit.log"
    chmod 0600 "$timeline/audit.log"
    if ! /usr/sbin/auditd -c "$timeline" >/dev/null 2>&1; then
        echo "LAB: timeline note daemon-failed"
        echo "LAB: timeline not recorded"
        return 0
    fi
    i=0
    while [ $i -lt 20 ] && ! auditctl -s 2>/dev/null | grep -q '^pid [1-9]'; do sleep 0.5; i=$((i + 1)); done
    {
        auditctl -D
        auditctl -b 16384
        auditctl --backlog_wait_time 0
        auditctl -f 0
        auditctl -r 0
        auditctl --reset-lost
    } >/dev/null 2>&1
    mkfifo -m 0600 "$timeline/stream"
    # unbuffered: the last records, the end mark among them, must not wait in tail for more
    stdbuf -o0 tail -n +1 -F "$timeline/audit.log" 2>/dev/null >"$timeline/stream" &
    timeline_tail=$!
    # mawk reads a pipe in large blocks unless it is told to read line by line
    if command -v mawk >/dev/null 2>&1; then reader="mawk -W interactive"; else reader=awk; fi
    # shellcheck disable=SC2086 # the program and its option, as separate words
    LC_ALL=C $reader -f "$timeline/stream.awk" <"$timeline/stream" >/dev/ttyS2 2>/dev/null &
    timeline_awk=$!
    for arch in b64 b32; do
        for call in execve execveat clone clone3 fork vfork exit_group kill tkill tgkill connect; do
            auditctl -a always,exit -F arch=$arch -S $call >/dev/null 2>&1 || echo "LAB: timeline note no-rule $arch $call"
        done
        # datagrams of the machine's ordinary users only (the kernel filters on the first four
        # arguments alone, not on the address): root's services would fill the timeline. A send
        # without an address has no address record, and the summary leaves it out.
        auditctl -a always,exit -F arch=$arch -S sendto -F 'uid!=0' >/dev/null 2>&1 || echo "LAB: timeline note no-rule $arch sendto"
    done
    # 32-bit programs of old may connect through socketcall (3 connect, 11 sendto)
    auditctl -a always,exit -F arch=b32 -S socketcall -F a0=3 >/dev/null 2>&1 || echo "LAB: timeline note no-rule b32 socketcall"
    auditctl -a always,exit -F arch=b32 -S socketcall -F a0=11 -F 'uid!=0' >/dev/null 2>&1 || echo "LAB: timeline note no-rule b32 socketcall"
    auditctl -e 1 >/dev/null 2>&1
    echo "LAB: timeline recording"
    # what the lab's own test reads (summarize.py --timeline-test): numbers and fixed words only
    if auditctl -s 2>/dev/null | grep -q '^pid [1-9]'; then daemon=yes; else daemon=no; fi
    if kill -0 "$timeline_awk" 2>/dev/null; then stream=yes; else stream=no; fi
    echo "LAB: timeline note daemon $daemon stream $stream rules $(auditctl -l 2>/dev/null | grep -c '^-a ')"
}
# the mark the timeline counts from: the lab shell that starts the sample, right before it does
timeline_mark() {
    [ -n "${timeline_awk:-}" ] && auditctl -m "lab-timeline sample shell=$$" >/dev/null 2>&1
    return 0
}
# the end: the number of records the kernel lost, the rules removed and auditing off, and the
# stream given a while to send what it has
timeline_end() {
    [ -n "${timeline_awk:-}" ] || return 0
    lost=$(auditctl -s 2>/dev/null | sed -n 's/^lost \([0-9]\{1,12\}\)$/\1/p')
    if kill -0 "$timeline_awk" 2>/dev/null; then stream=yes; else stream=no; fi
    echo "LAB: timeline note before-end stream $stream log $(wc -c <"$timeline/audit.log" 2>/dev/null || echo 0) records $(grep -c '^type=SYSCALL' "$timeline/audit.log" 2>/dev/null || echo 0)"
    auditctl -m "lab-timeline end lost=${lost:-unknown}" >/dev/null 2>&1
    sent=$?
    sleep 2
    echo "LAB: timeline note end-mark rc $sent in-log $(grep -c "lab-timeline end" "$timeline/audit.log" 2>/dev/null || echo 0) sample-marks $(grep -c "lab-timeline sample" "$timeline/audit.log" 2>/dev/null || echo 0)"
    auditctl -D >/dev/null 2>&1
    auditctl -e 0 >/dev/null 2>&1
    i=0
    while [ $i -lt 120 ] && kill -0 "$timeline_awk" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    if kill -0 "$timeline_awk" 2>/dev/null; then stream=yes; else stream=no; fi
    kill "$timeline_awk" "$timeline_tail" 2>/dev/null
    echo "LAB: timeline stopped (stream still running: $stream)"
    # the records of the run in the kernel's log and the journal: there should be none
    echo "LAB: timeline note kernel-log $(dmesg 2>/dev/null | grep -c 'type=1300\|type=SYSCALL') journal $(journalctl -b -o cat 2>/dev/null | grep -c 'type=1300\|type=SYSCALL')"
    if runuser -u anna -- sh -c ': >>/dev/ttyS2' 2>/dev/null; then anna_writes=yes; else anna_writes=no; fi
    echo "LAB: timeline note serial $(stat -c %a:%U /dev/ttyS2 2>/dev/null) anna-writes $anna_writes"
}

# The desktop false-alarm test (DESKTOP_CLEAN in the options): no program is started. anna logs
# in to the desktop by herself; once the session has fully started the machine is scanned, then
# again after a restart, and again after apt-get upgrade has installed the updates that were
# downloaded while the machine was prepared. The restart ends this boot: QEMU then stops
# (-no-reboot), and the lab starts the same disk again for the second half.
# the program that is there once the desktop has drawn itself
case "${DESKTOP:-none}" in
    kde) marker=plasmashell ;;
    gnome) marker=gnome-shell ;;
    xfce) marker=xfce4-panel ;;
    cinnamon) marker=cinnamon ;;
    mate) marker=mate-panel ;;
    lxqt) marker=lxqt-panel ;;
    *) marker=none ;;
esac
session_started() {
    waited=0
    while [ $waited -lt 900 ]; do
        id=$(loginctl list-sessions --no-legend | awk '$3 == "anna" { print $1; exit }')
        if [ -n "$id" ] && [ "$(loginctl show-session "$id" -p State --value)" = active ] && pgrep -u anna -x "$marker" >/dev/null; then
            # and then the programs the session starts by itself, and its own services
            sleep "$WAIT"
            echo "LAB: desktop session started after $waited s"
            return 0
        fi
        sleep 5
        waited=$((waited + 5))
    done
    echo "LAB: the desktop session did not start"
    return 1
}

# The test of the nightly service (NIGHTLY_TEST in the options): scanner-diff.service as systemd
# runs it, with its sandbox and its limits. The first run saves the baseline, the second compares
# with it. Then the version before this one (previous.deb) is installed, from a clean state, and
# makes a baseline of its own; this version (scanner.deb) is installed over it and runs again,
# with that baseline. Only fixed lines come out: "LAB: nightly check NAME passed|failed" and
# "LAB: nightly note NAME VALUE" (an exit status, a version).
if [ -n "${NIGHTLY_TEST:-}" ]; then
    check() { if [ "$2" = yes ]; then echo "LAB: nightly check $1 passed"; else echo "LAB: nightly check $1 failed"; fi; }
    holds() { if "$@"; then echo yes; else echo no; fi; }
    # what the service keeps between runs, all of it, as on a computer where it never ran
    fresh() { rm -rf /var/lib/scanner/* /var/log/scanner/* /var/cache/scanner/*; }
    # the newest report is whole JSON (and, with "compared", says it was compared with a baseline);
    # the summary says the scan was complete
    report_is() {
        python3 -I - "$1" <<'PY'
import glob, json, os, sys
reports = sorted(glob.glob("/var/log/scanner/report-*.json"), key=os.path.getmtime)
try:
    report = json.load(open(reports[-1]))
    ok = isinstance(report, dict) and (sys.argv[1] != "compared" or report.get("baseline_compared") is not None)
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
    }
    complete() {
        python3 -I - <<'PY'
import json, sys
try:
    summary = json.load(open("/var/cache/scanner/last-summary"))
    ok = summary.get("incomplete") is False and summary.get("verdict") in ("ok", "notice", "attention", "alarm")
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
    }
    # one run of the service, named NAME: it ends (0 or 1: nothing or a High finding), clears its
    # mark, leaves a report and a summary of a complete scan
    nightly() {
        rm -f /var/log/scanner/report-*.json
        systemctl reset-failed scanner-diff.service 2>/dev/null
        systemctl start scanner-diff.service
        status=$(systemctl show -p ExecMainStatus --value scanner-diff.service)
        case "$status" in "" | *[!0-9]*) status=none ;; esac
        echo "LAB: nightly note $1-status $status"
        case "$status" in 0 | 1) check "$1-ends" yes ;; *) check "$1-ends" no ;; esac
        check "$1-mark-cleared" "$(holds test ! -e /var/lib/scanner/scan-running)"
    }
    version() { dpkg-query -W -f='${Version}' scanner 2>/dev/null; }
    # The lab's own unit (lab-detonate.service) runs this script, which makes SUID files and lets
    # sudo keep LD_PRELOAD for the other tests, so the scanner rightly calls the unit Critical; a
    # person would hide that finding. Here, in this test's machine only, the Critical findings of a
    # scan before the first run are named (rule and title), and when the lab's unit is the only one,
    # and it names nothing but the unit, this script and the lab's settings as lab.py writes them
    # (the comparison too, if it is there), it is approved as the window approves a finding: rule,
    # title, severity and the fingerprints of its subjects, one entry. Otherwise nothing is.
    approve_lab_unit() {
        scan --output /root/nightly-before.json >/dev/null 2>&1
        python3 -I - <<'PY'
import hashlib, json, os, re

UNIT = "/etc/systemd/system/lab-detonate.service"
SCRIPT = "/usr/local/sbin/lab-detonate"
TITLE = "Locally created systemd unit: lab-detonate.service"
# what lab.py writes as this test's settings (nightly_test)
OPTIONS = b"NIGHTLY_TEST=1\nWAIT=0\nRUN_AS=anna\nONLY=any\n"


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()[:32]


def content(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


try:
    findings = [f for f in json.load(open("/root/nightly-before.json"))["findings"] if isinstance(f, dict)]
except Exception:
    findings = None
if findings is None:
    print("LAB: nightly approval none no-report")
    raise SystemExit
critical = [f for f in findings if f.get("severity") == "Critical"]
for f in critical:
    rule, title = f.get("rule"), f.get("title")
    rule = rule if isinstance(rule, str) and re.fullmatch(r"[A-Z0-9-]{1,40}", rule) else "odd"
    title = title if isinstance(title, str) and re.fullmatch(r"[A-Za-z0-9 .,:_/()+-]{1,160}", title) else "odd characters"
    print(f"LAB: nightly critical {rule} | {title}")
script, options, compare = content(SCRIPT), content("/run/lab/options"), content("/run/lab/compare.py")
needed = {UNIT, f"{UNIT}: ExecStart={SCRIPT}"} | ({f"{SCRIPT} content {fingerprint(script)}"} if script else set())
optional = set()
if options == OPTIONS:
    optional.add(f"/run/lab/options content {fingerprint(options)}")
if compare is not None:
    optional.add(f"/run/lab/compare.py content {fingerprint(compare)}")
whitelist = "/etc/scanner/whitelist.toml"
approved_before = (content(whitelist) or b"").count(b"[[approved_findings]]")
subjects = critical[0].get("subjects") if len(critical) == 1 else None
if (len(critical) == 1 and critical[0].get("rule") == "PERS-SYSTEMD-LOCAL" and critical[0].get("title") == TITLE
        and script and approved_before == 0 and isinstance(subjects, list) and all(isinstance(s, str) for s in subjects)
        and needed <= set(subjects) <= needed | optional):
    marks = ", ".join(f'"sha256:{fingerprint(s.encode())}"' for s in subjects)
    with open(whitelist, "a") as f:
        f.write(f'\n[[approved_findings]]\nrule = "PERS-SYSTEMD-LOCAL"\ntitle = "{TITLE}"\nseverity = "Critical"\nsubjects = [{marks}]\n')
    named = lambda prefix, data: fingerprint(data) if any(s.startswith(prefix) for s in subjects) else "-"
    print(f"LAB: nightly approval lab-unit {fingerprint(script)} {named('/run/lab/options ', options or b'')} {named('/run/lab/compare.py ', compare or b'')}")
else:
    print("LAB: nightly approval none")
PY
    }
    # exactly one approval in the whitelist, and it is the lab's unit's
    one_approval() {
        python3 -I - <<'PY'
import sys, tomllib
try:
    approved = tomllib.load(open("/etc/scanner/whitelist.toml", "rb")).get("approved_findings", [])
    ok = len(approved) == 1 and approved[0].get("rule") == "PERS-SYSTEMD-LOCAL" and approved[0].get("severity") == "Critical"
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
    }
    systemctl stop scanner-diff.timer 2>/dev/null
    fresh
    approve_lab_unit
    check approval-made "$(holds one_approval)"
    nightly first
    check first-report "$(holds report_is any)"
    check first-complete "$(holds complete)"
    check first-baseline "$(holds test -s /var/lib/scanner/baseline.json)"
    nightly second
    check second-report "$(holds report_is any)"
    check second-complete "$(holds complete)"
    check second-compared "$(holds report_is compared)"
    check approval-kept "$(holds one_approval)"
    # the upgrade: the version before this one, from a clean state, then this one over it
    fresh
    if apt-get install -y --allow-downgrades /run/lab/previous.deb >/dev/null 2>&1; then
        check previous-installs yes
        echo "LAB: nightly note previous-version $(version)"
    else
        check previous-installs no
    fi
    systemctl stop scanner-diff.timer 2>/dev/null
    nightly old
    check old-baseline "$(holds test -s /var/lib/scanner/baseline.json)"
    if apt-get install -y /run/lab/scanner.deb >/dev/null 2>&1; then
        check upgrade-installs yes
        echo "LAB: nightly note upgraded-version $(version)"
    else
        check upgrade-installs no
    fi
    systemctl stop scanner-diff.timer 2>/dev/null
    nightly upgraded
    check upgraded-report "$(holds report_is any)"
    check upgraded-complete "$(holds complete)"
    check upgraded-compared "$(holds report_is compared)"
    check upgraded-approval-kept "$(holds one_approval)"
    echo "LAB: done"
    finish
    exit 0
fi

# The test of how sudo reads its rules (LEXER_TEST in the options): one file at a time in
# /etc/sudoers.d, then `sudo -l -U anna` as root says what sudo made of it. The scanner's sudoers
# check assumes these readings (a comment that ends in a backslash continues nothing, a rule that
# ends in one is continued, tags after NOPASSWD, includes, `#` and a digit is a user id and not a
# comment). Only fixed lines come out:
# "LAB: lexer check NAME passed|failed".
if [ -n "${LEXER_TEST:-}" ]; then
    check() { if [ "$2" = yes ]; then echo "LAB: lexer check $1 passed"; else echo "LAB: lexer check $1 failed"; fi; }
    rule=/etc/sudoers.d/zz-lexer
    included=/var/lib/lexer-rules
    listing() { sudo -l -U anna 2>&1; }
    # name, whether the words must be there (yes) or must not be (no), the words
    expect() {
        out=$(listing)
        found=no
        case "$out" in *"$3"*) found=yes ;; esac
        if [ "$found" = "$2" ]; then check "$1" yes; else check "$1" no; fi
        rm -f "$rule" "$included"
    }
    put() { cat >"$1"; chmod 0440 "$1"; }
    rm -f "$rule" "$included"
    expect baseline-has-no-nopasswd no "NOPASSWD"
    # which version this is, and how visudo reads a comment that ends in a backslash (a note: it
    # says which sudo the checks below were made with)
    echo "LAB: lexer note sudo-version $(dpkg-query -W -f='${Version}' sudo 2>/dev/null)"
    put "$rule" <<'END'
# a comment that ends in a backslash \
this is not valid !!!
END
    if visudo -c -f "$rule" 2>&1 | grep -q ':2:'; then
        echo "LAB: lexer note visudo-comment-backslash separate"
    else
        echo "LAB: lexer note visudo-comment-backslash joined"
    fi
    rm -f "$rule"
    put "$rule" <<'END'
# a comment that ends in a backslash \
anna ALL=(ALL) NOPASSWD: ALL
END
    expect comment-backslash-rule yes "NOPASSWD: ALL"
    put "$rule" <<'END'
anna ALL=(ALL) \
 NOPASSWD: ALL
END
    expect rule-continued yes "NOPASSWD: ALL"
    put "$rule" <<'END'
anna ALL=(ALL) NOPASSWD : ALL
END
    expect nopasswd-space yes "NOPASSWD: ALL"
    put "$rule" <<'END'
anna ALL=(ALL) NOPASSWD:SETENV: ALL
END
    expect nopasswd-tags yes "SETENV"
    put "$rule" <<'END'
Defaults:anna !authenticate
END
    expect authenticate yes "!authenticate"
    put "$rule" <<'END'
Defaults env_keep -= "HOME", env_keep += "LD_PRELOAD"
END
    expect env-keep yes "LD_PRELOAD"
    printf 'anna ALL=(ALL) NOPASSWD: ALL\n' | put "$included"
    put "$rule" <<'END'
@include /var/lib/lexer-rules
END
    printf 'anna ALL=(ALL) NOPASSWD: ALL\n' | put "$included"
    expect include-at yes "NOPASSWD: ALL"
    printf 'anna ALL=(ALL) NOPASSWD: ALL\n' | put "$included"
    put "$rule" <<'END'
#include /var/lib/lexer-rules
END
    expect include-hash yes "NOPASSWD: ALL"
    put "$rule" <<'END'
# anna ALL=(ALL) NOPASSWD: ALL
END
    expect plain-comment-is-nothing no "NOPASSWD"
    # `#` followed by a digit is anna's user id: a rule for her, not a comment
    printf '#%s ALL=(ALL) NOPASSWD: ALL\n' "$(id -u anna)" | put "$rule"
    expect uid-rule yes "NOPASSWD: ALL"
    # what sudo grants, not only what it lists: does anna, an administrator with a password, get
    # root with a wrong one? (-S reads it from the pipe, -k forgets one given before)
    gets_root() {
        got=$(printf 'wrong\n' | runuser -u anna -- timeout 20 sudo -S -k -p '' /usr/bin/id -u 2>/dev/null)
        if [ "$got" = 0 ]; then found=yes; else found=no; fi
        if [ "$found" = "$2" ]; then check "$1" yes; else check "$1" no; fi
        rm -f "$rule" /etc/pam.d/lexer-pam
    }
    gets_root wrong-password-is-refused no
    # exempt_group: anna in the group users, as she may already be
    in_users=no
    id -nG anna | tr ' ' '\n' | grep -qx users && in_users=yes
    usermod -aG users anna
    printf 'Defaults exempt_group=users\n' | put "$rule"
    gets_root exempt-group yes
    [ "$in_users" = yes ] || gpasswd -d anna users >/dev/null 2>&1
    printf 'Defaults ! authenticate\n' | put "$rule"
    gets_root authenticate-with-a-space yes
    printf 'Defaults !!authenticate\n' | put "$rule"
    gets_root authenticate-twice-negated no
    printf 'auth sufficient pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n' >/etc/pam.d/lexer-pam
    printf 'Defaults pam_service=lexer-pam\n' | put "$rule"
    gets_root pam-service yes
    printf 'Cmnd_Alias LEXER_X = ALL\nanna ALL=(ALL) NOPASSWD: LEXER_X\n' | put "$rule"
    gets_root cmnd-alias yes
    printf 'Cmnd_Alias LEXER_X = LEXER_Y\nCmnd_Alias LEXER_Y = ALL\nanna ALL=(ALL) NOPASSWD: LEXER_X\n' | put "$rule"
    gets_root alias-through-alias yes
    printf 'anna ALL=NOPASSWD: /bin/ls : ALL=NOPASSWD: ALL\n' | put "$rule"
    gets_root second-list yes
    printf 'anna ALL=NOPASSWD: /bin/ls : ALL= ALL\n' | put "$rule"
    gets_root second-list-own-tags no
    printf 'anna ALL = (root) NOPASSWD: /bin/ls, PASSWD: ALL\n' | put "$rule"
    gets_root passwd-tag-asks-again no
    # does a userdb membership count on this Debian (libnss-systemd, nsswitch.conf asking systemd)?
    # A note in fixed words: the scanner's PERS-USERDB is High only where it does
    if grep -Eq '^(passwd|group):.*[[:space:]]systemd' /etc/nsswitch.conf; then nss=yes; else nss=no; fi
    echo "LAB: lexer note userdb-nss $nss"
    mkdir -p /etc/userdb
    : >/etc/userdb/bo:sudo.membership
    if id -nG bo 2>/dev/null | tr ' ' '\n' | grep -qx sudo; then member=effective; else member=ineffective; fi
    rm -f /etc/userdb/bo:sudo.membership
    echo "LAB: lexer note userdb-membership $member"
    # random PAM stacks, sudo rules, account lines, apt settings, /etc/environment and environment.d
    # files, judged by libpam, sudo, glibc, apt, pam_env, systemd and the scanner (guest-compare.py):
    # "LAB: lexer check compare-pam|compare-sudo|compare-mut|compare-passwd|compare-apt|compare-env|
    # compare-envd passed|failed" and numbers as notes
    python3 -I /run/lab/compare.py --lab 2>/dev/null || true
    echo "LAB: done"
    finish
    exit 0
fi

# The test of the scanner's pkexec helper (HELPER_TEST in the options), on one desktop: anna, an
# administrator, logs in by herself and starts the window in her session; the desktop's own
# polkit dialog asks for the password, which is typed into it with ydotool as a person would.
# Then bo, who is not an administrator, starts the window (on a screen of his own, without a
# session): he must get a plain no, a scan without root, and a note in the window that says why.
# After anna's scan her window hides one finding the way the "Hide" button does, through the change
# helper and the desktop's password dialog again: a SUID program the test puts in /usr/local/bin,
# whose name holds "$$", "${X}" and "${text with spaces}". The text that polkit hands the dialog,
# the helper's answer, the whitelist and the window's report are checked.
# Only fixed lines come out: "LAB: helper check NAME passed|failed".
if [ -n "${HELPER_TEST:-}" ]; then
    check() { if [ "$2" = yes ]; then echo "LAB: helper check $1 passed"; else echo "LAB: helper check $1 failed"; fi; }
    # what helps to tell why a check failed, in fixed words only
    note() { echo "LAB: helper note $1 $2"; }
    echo "LAB: helper test on $DESKTOP"
    # the window reads the lab's variables (SCANNER_LAB_REPORT, SCANNER_LAB_HIDE) only where this
    # mark of root's is (src/gui/scan.rs, LAB_MARK): only this machine makes it, no package does
    install -o root -g root -m 0644 /dev/null /etc/scanner-lab-machine
    session_started || true
    # the session's display, from the desktop's own program (anna's, as the kernel shows it)
    shell=$(pgrep -u anna -x "$marker" | head -n 1)
    setenv=""
    for key in DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS XDG_SESSION_TYPE XDG_CURRENT_DESKTOP; do
        value=$(tr '\0' '\n' <"/proc/$shell/environ" 2>/dev/null | sed -n "s/^$key=//p" | head -n 1)
        [ -z "$value" ] || setenv="$setenv --setenv=$key=$value"
    done
    rm -f /home/anna/lab-window.json /home/anna/lab-window.note
    # the finding to hide; the dollar signs are part of the name
    hide_name='lab-hide-me $$ ${X} ${text with spaces}'
    install -m 4755 -o root -g root /usr/bin/true "/usr/local/bin/$hide_name"
    # what polkit hands the desktop's dialog to show (the system bus, read as root)
    dbus-monitor --system "type='method_call',interface='org.freedesktop.PolicyKit1.AuthenticationAgent',member='BeginAuthentication'" >/root/lab-polkit.txt 2>/dev/null &
    monitor=$!
    session_type=$(tr '\0' '\n' <"/proc/$shell/environ" 2>/dev/null | sed -n 's/^XDG_SESSION_TYPE=//p' | head -n 1)
    case "$session_type" in x11 | wayland) note session "$session_type" ;; *) note session other ;; esac
    anna_uid=$(id -u anna)
    as_anna_bus() {
        runuser -u anna -- env XDG_RUNTIME_DIR="/run/user/$anna_uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$anna_uid/bus" "$@"
    }
    # the desktop's polkit agent: the program that shows the password dialog
    agent_of() {
        for pair in kde:polkit-kde-authentication-agent gnome-agent:polkit-gnome-authentication-agent \
            xfce:xfce-polkit lxqt:lxqt-policykit mate:polkit-mate lxpolkit:lxpolkit gnome-shell:gnome-shell; do
            if pgrep -u anna -f "${pair#*:}" >/dev/null; then
                echo "${pair%%:*} $(pgrep -u anna -f "${pair#*:}" | head -n 1)"
                return
            fi
        done
        echo "none 0"
    }
    # give the dialog the keyboard: under X11 by its window, under KDE's Wayland through KWin
    focus_dialog() {
        if [ "$session_type" = x11 ] && [ "$agent_pid" != 0 ]; then
            for window in $(as_anna_bus env DISPLAY="${display:-:0}" XAUTHORITY="$xauthority" xdotool search --onlyvisible --pid "$agent_pid" 2>/dev/null); do
                as_anna_bus env DISPLAY="${display:-:0}" XAUTHORITY="$xauthority" xdotool windowactivate --sync "$window" 2>/dev/null && { echo given; return; }
            done
            echo failed
        elif [ "$session_type" = wayland ] && [ "$agent" = kde ]; then
            printf '%s\n' 'for (const w of workspace.windowList()) {' \
                '  if (String(w.resourceClass).indexOf("polkit") >= 0 || String(w.resourceName).indexOf("polkit") >= 0) { workspace.activeWindow = w; }' \
                '}' >/tmp/lab-focus.js
            chmod 0644 /tmp/lab-focus.js
            id=$(as_anna_bus busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting loadScript ss /tmp/lab-focus.js lab-focus 2>/dev/null | sed -n 's/^i \([0-9]*\)$/\1/p')
            if [ -n "$id" ] && as_anna_bus busctl --user call org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script run >/dev/null 2>&1; then
                sleep 1
                as_anna_bus busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting unloadScript s lab-focus >/dev/null 2>&1
                echo asked
            else
                echo failed
            fi
        else
            echo none
        fi
    }
    display=$(tr '\0' '\n' <"/proc/$shell/environ" 2>/dev/null | sed -n 's/^DISPLAY=//p' | head -n 1)
    xauthority=$(tr '\0' '\n' <"/proc/$shell/environ" 2>/dev/null | sed -n 's/^XAUTHORITY=//p' | head -n 1)
    # the window as anna, in her user manager, as a launcher in the desktop starts it
    # shellcheck disable=SC2086
    systemd-run --user --machine=anna@.host --collect --unit=lab-scanner-window $setenv \
        --setenv=SCANNER_LAB_REPORT=/home/anna/lab-window.json --setenv=SCANNER_LAB_HIDE=lab-hide-me /usr/bin/scanner --gui
    # the desktop's dialog: wait for pkexec, then type anna's password where the dialog has focus
    ydotoold >/dev/null 2>&1 &
    dialog=no
    typed=0
    last=0
    root_window=no
    waited=0
    while [ $waited -lt 900 ] && [ ! -s /home/anna/lab-window.json ]; do
        # pkexec waits while the desktop's dialog is up (once for the scan, once for hiding); type
        # again if it is still waiting 20 s later (the dialog may not have had the focus yet), at
        # most 8 times
        if pgrep -x pkexec >/dev/null; then
            dialog=yes
            if [ $typed -lt 8 ] && [ $((waited - last)) -ge 20 -o $typed = 0 ]; then
                sleep 4
                set -- $(agent_of)
                agent=$1
                agent_pid=$2
                [ $typed != 0 ] || note agent "$agent"
                note focus "$(focus_dialog)"
                # slowly, as a person types: some dialogs lose keys typed at full speed
                YDOTOOL_SOCKET=/tmp/.ydotool_socket ydotool type --key-delay 40 --key-hold 20 --file /root/lab-anna-password
                YDOTOOL_SOCKET=/tmp/.ydotool_socket ydotool key 28:1 28:0
                typed=$((typed + 1))
                last=$waited
                echo "LAB: the password was typed into the dialog ($typed)"
            fi
        fi
        # no process of the window may run as root; the helper (--scan-helper=…) does
        if ps -eo user=,args= | awk '$1 == "root" && $2 == "/usr/bin/scanner" && $0 !~ /--scan-helper=/' | grep -q .; then
            root_window=yes
        fi
        sleep 2
        waited=$((waited + 2))
    done
    # what the window said, for the person who reads why a check failed (its own messages, as text)
    as_anna_bus journalctl --user -u lab-scanner-window --no-pager 2>&1 | tail -n 40 | sed 's/^/LAB: window said: /'
    as_anna_bus systemctl --user status lab-scanner-window --no-pager 2>&1 | head -n 12 | sed 's/^/LAB: window state: /'
    # still waiting for the password at the end: the dialog never took it
    if pgrep -x pkexec >/dev/null; then note pkexec-left yes; else note pkexec-left no; fi
    as_root=no
    grep -Eq '"running_as_root": *true' /home/anna/lab-window.json 2>/dev/null && as_root=yes
    logged=no
    journalctl -t scanner-helper --no-pager 2>/dev/null | grep -q "request=scan mode=read caller_uid=$(id -u anna) done" && logged=yes
    check password-dialog $dialog
    if [ -s /home/anna/lab-window.json ]; then check window-report yes; else check window-report no; fi
    [ $as_root = yes ] && [ $logged = yes ] && check root-scan yes || check root-scan no
    # judged on its own: a root process of the window, whether a report came or not
    if [ $root_window = no ]; then check window-not-root yes; else check window-not-root no; fi

    # hiding a finding through the whole chain: the dialog showed the change with the name as it is
    kill "$monitor" 2>/dev/null
    hide_text=no
    grep -F 'org.scanner.helper.change' /root/lab-polkit.txt >/dev/null 2>&1 \
        && grep -F 'Hide the finding of the rule ' /root/lab-polkit.txt >/dev/null 2>&1 \
        && grep -F "$hide_name" /root/lab-polkit.txt >/dev/null 2>&1 && hide_text=yes
    check hide-dialog-text $hide_text
    # the helper took the change: what the dialog showed is what it compared
    hide_done=no
    journalctl -t scanner-helper --no-pager 2>/dev/null \
        | grep -q "request=approve-finding mode=change caller_uid=$anna_uid done" && hide_done=yes
    check hide-helper-done $hide_done
    # and the result: in root's whitelist, gone from the window's report, and the window says so
    hide_result=no
    if grep -F "$hide_name" /etc/scanner/whitelist.toml >/dev/null 2>&1 \
        && [ -s /home/anna/lab-window.json ] \
        && ! jq -e --arg name "$hide_name" '[.findings[] | select(.title | contains($name))] | length > 0' /home/anna/lab-window.json >/dev/null 2>&1 \
        && grep -Fq 'status: The finding is hidden' /home/anna/lab-window.note 2>/dev/null; then
        hide_result=yes
    fi
    check hide-result $hide_result
    rm -f "/usr/local/bin/$hide_name"

    # a changed kernel module is Critical, seen through the helper's sandbox (which no longer hides
    # /usr/lib/modules), and no module file is called missing for being out of sight. The helper is
    # asked as root, as pkexec does it, with debsums as the tool; the module is changed by one byte
    # and put back as it was.
    kernel_module=no
    ko=$(find "/usr/lib/modules/$(uname -r)" -name '*.ko*' -type f 2>/dev/null | head -n 1)
    if [ -n "$ko" ] && command -v debsums >/dev/null 2>&1; then
        cp -p "$ko" /root/lab-ko-original
        printf 'x' >>"$ko"
        printf '%s' '{"request":"scan","modules":[],"tools":["debsums"],"deep_pid_scan":false}' \
            | PKEXEC_UID=0 timeout 1500 /usr/bin/scanner --scan-helper=read >/root/lab-ko-reply.json 2>/dev/null
        cat /root/lab-ko-original >"$ko"
        if jq -e --arg ko "$ko" '[.report.findings[] | select(.rule == "EXT-DEBSUMS-CHANGED" and .severity == "Critical" and (.title | contains($ko)))] | length > 0' /root/lab-ko-reply.json >/dev/null 2>&1 \
            && ! jq -e '[.report.findings[] | select(.rule == "EXT-DEBSUMS-MISSING" and (.title | contains("/usr/lib/modules/")))] | length > 0' /root/lab-ko-reply.json >/dev/null 2>&1; then
            kernel_module=yes
        fi
    fi
    check kernel-module $kernel_module

    # every change the helper can make, in its sandbox, as pkexec starts it: each with the text the
    # dialog would have shown (the words and a hash of the request; src/helper/mod.rs, describe)
    if python3 -I - <<'END'; then change_requests=yes; else change_requests=no; fi
import hashlib, json, os, pathlib, shutil, subprocess, sys, tomllib
whitelist = pathlib.Path("/etc/scanner/whitelist.toml")
def ask(request, words):
    text = json.dumps(request, ensure_ascii=False, separators=(",", ":"))
    shown = f"{words} [{hashlib.sha256(text.encode()).hexdigest()[:32]}]"
    done = subprocess.run(["/usr/bin/scanner", "--scan-helper=change", "--described=" + shown], input=text.encode(),
                          capture_output=True, timeout=300, env={**os.environ, "PKEXEC_UID": "0"})
    try:
        good = json.loads(done.stdout).get("ok") is True
    except ValueError:
        good = False
    return good
results = []
# the finding anna hid is the one to show again
hidden = tomllib.loads(whitelist.read_text()).get("approved_findings", [])
results.append(len(hidden) > 0)
for entry in hidden[:1]:
    results.append(ask({"request": "unapprove-finding", "rule": entry["rule"], "title": entry["title"]},
                       f'Stop hiding the finding of the rule {entry["rule"]}: "{entry["title"]}"'))
results.append(ask({"request": "hide-rule", "rule": "INT-CLOCK", "confirm_rule_id": None}, "Hide EVERY finding of the rule INT-CLOCK"))
results.append("INT-CLOCK" in whitelist.read_text())
results.append(ask({"request": "show-rule", "rule": "INT-CLOCK"}, "Show the findings of the rule INT-CLOCK again"))
results.append(ask({"request": "untrust-listen-process", "name": "lab-none"}, "Stop trusting the listening ports of lab-none"))
results.append(ask({"request": "show-finding", "key": "INT-CLOCK|lab"}, "Show the finding INT-CLOCK|lab again"))
# a changed whitelist, as the nightly run finds it, and saying that the change is known
shutil.copyfile(whitelist, "/var/lib/scanner/whitelist-last-night.toml")
with whitelist.open("a") as file:
    file.write("# the lab was here\n")
digest = hashlib.sha256(whitelist.read_bytes()).hexdigest()
results.append(ask({"request": "acknowledge-watch", "rule": "CFG-WHITELIST-CHANGED", "sha256": digest},
                   f"Say that the change CFG-WHITELIST-CHANGED is known (file {digest[:12]})"))
results.append(pathlib.Path("/var/lib/scanner/whitelist-last-night.toml").read_bytes() == whitelist.read_bytes())
results.append(ask({"request": "show-everything"}, "Show everything that was hidden again"))
# and one whose text is another request's is refused
results.append(not ask({"request": "hide-rule", "rule": "INT-CLOCK", "confirm_rule_id": None}, "Show everything that was hidden again "[:-1] + "!"))
print("LAB: helper note change-requests " + "".join("1" if r else "0" for r in results))
sys.exit(0 if all(results) else 1)
END
    check change-requests $change_requests

    # bo: not an administrator, no session of his own
    Xvfb :98 -screen 0 1360x900x24 -nolisten tcp >/dev/null 2>&1 &
    sleep 3
    rm -f /home/bo/lab-window.json /home/bo/lab-window.note
    runuser -u bo -- env HOME=/home/bo USER=bo DISPLAY=:98 LANG=C.UTF-8 SCANNER_LAB_REPORT=/home/bo/lab-window.json \
        timeout 900 dbus-run-session -- /usr/bin/scanner --gui >/dev/null 2>&1
    refused=no
    grep -Eq '"running_as_root": *false' /home/bo/lab-window.json 2>/dev/null && refused=yes
    journalctl -t scanner-helper --no-pager 2>/dev/null | grep -q "caller_uid=$(id -u bo) done" && refused=no
    check non-admin-refused $refused
    says=no
    grep -Eq 'Not scanned as administrator: (not allowed|no administrator password)' /home/bo/lab-window.note 2>/dev/null && says=yes
    check window-says-why $says
    echo "LAB: done"
    finish
    exit 0
fi

if [ -n "${DESKTOP_CLEAN:-}" ]; then
    phase=/var/lib/lab-desktop-phase
    if [ ! -f "$phase" ]; then
        echo "LAB: desktop $DESKTOP, first start"
        session_started || true
        scan --output /root/direct.json
        echo "LAB: scan right away ended with $?"
        send DIRECT /root/direct.json
        echo 2 >"$phase"
        sync
        echo "LAB: restarting"
        systemctl reboot
        sleep 120
        echo b >/proc/sysrq-trigger
    fi
    echo "LAB: desktop $DESKTOP, after a restart"
    session_started || true
    scan --output /root/reboot.json
    echo "LAB: scan after a restart ended with $?"
    send REBOOT /root/reboot.json
    waiting=$(apt-get -s upgrade | grep -c '^Inst ' || true)
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-download -o Dpkg::Options::=--force-confold
    echo "LAB: apt-get upgrade ended with $? and installed $waiting updates"
    # services restarted by the updates settle
    sleep "$WAIT"
    scan --output /root/upgrade.json
    echo "LAB: scan after apt-get upgrade ended with $?"
    send UPGRADE /root/upgrade.json
    echo "LAB: done"
    finish
    exit 0
fi

if [ -z "${CLEAN:-}" ]; then
    # unpacked where only root looks, to see what there is before anything is done with it
    unpacked=/root/lab-unpacked
    mkdir -p "$unpacked"
    cp /run/lab/sample/* "$unpacked/"
    cd "$unpacked" || finish
    # sample collections hand out password-protected archives (the usual password: infected)
    for archive in ./*.zip ./*.7z; do
        [ -f "$archive" ] || continue
        7z x -y -pinfected "$archive" && rm -f "$archive"
    done
    cd /
    found=0
    for file in "$unpacked"/*; do
        [ -f "$file" ] || continue
        echo "LAB: file $(sha256sum "$file" | cut -c1-64) is $(kind "$file")"
        if wanted "$file"; then found=1; fi
    done
    if [ $found = 0 ]; then
        echo "LAB: nothing to run"
        finish
        exit 0
    fi
fi

if [ "$DESKTOP" != none ]; then
    i=0
    while [ $i -lt 60 ] && ! loginctl list-sessions --no-legend | grep -q anna; do sleep 5; i=$((i + 1)); done
    sleep 60
fi

# the ordinary programs run as the user would: as anna, from her home folder, the desktop ones
# with a session bus of their own as a desktop gives them
as_anna() { runuser -u anna -- env "HOME=$home" USER=anna LANG=C.UTF-8 "$@"; }
start_anna() { runuser -u anna -- env "HOME=$home" USER=anna LANG=C.UTF-8 DISPLAY=:99 setsid -f "$@" </dev/null >/dev/null 2>>/root/lab-errors; }
if [ -n "${CLEAN:-}" ]; then
    # a screen for the programs that want one, there before the first scan: it is the lab's, not
    # the program's
    start_anna Xvfb :99 -screen 0 1280x800x24 -nolisten tcp
    sleep 3
fi

# a real sample's timeline starts before the first scan, so that the scans are the same with it
[ -n "${CLEAN:-}" ] || timeline_start
scan --output /root/before-report.json --baseline-save /root/before.json
echo "LAB: scan before the sample ended with $?"

install -d -o anna -g anna "$downloads"
touch /root/lab-started
if [ -n "${CLEAN:-}" ]; then
    echo "LAB: clean program $CLEAN"
    cp /run/lab/sample/* "$downloads/" 2>/dev/null
    chown -R anna:anna "$downloads"
    file=$(ls "$downloads" | head -n 1)
    apps=$home/.local/share/apps
    as_anna mkdir -p "$apps"
    case "$CLEAN" in
    kdenlive)
        as_anna mkdir -p "$home/Applications"
        as_anna cp "$downloads/$file" "$home/Applications/$file"
        as_anna chmod +x "$home/Applications/$file"
        start_anna dbus-run-session -- "$home/Applications/$file"
        ;;
    vscode)
        as_anna tar -xzf "$downloads/$file" -C "$apps"
        start_anna dbus-run-session -- "$apps/VSCode-linux-x64/code" --disable-gpu
        ;;
    firefox)
        as_anna tar -xJf "$downloads/$file" -C "$apps"
        start_anna dbus-run-session -- "$apps/firefox/firefox" about:blank
        ;;
    miniforge)
        as_anna bash "$downloads/$file" -b -p "$home/miniforge3" >/dev/null
        start_anna "$home/miniforge3/bin/python3" -m http.server --bind 127.0.0.1 8000
        ;;
    node)
        as_anna mkdir -p "$home/.nvm/versions/node"
        as_anna tar -xJf "$downloads/$file" -C "$home/.nvm/versions/node"
        folder=$(ls "$home/.nvm/versions/node" | head -n 1)
        as_anna mv "$home/.nvm/versions/node/$folder" "$home/.nvm/versions/node/v-current"
        start_anna "$home/.nvm/versions/node/v-current/bin/node" -e "require('http').createServer((q, s) => s.end('ok')).listen(3000, '127.0.0.1')"
        ;;
    caddy)
        as_anna mkdir -p "$home/go/bin"
        as_anna tar -xzf "$downloads/$file" -C "$home/go/bin" caddy
        start_anna "$home/go/bin/caddy" file-server --listen 127.0.0.1:8080 --root "$home/go"
        ;;
    selfupdate)
        # an application that updates itself: the next version is put beside it and the old one
        # removed while it still runs, holding a port on this computer only
        updater=$home/.local/share/updater
        as_anna mkdir -p "$updater/app-1.2"
        as_anna cp /usr/bin/python3 "$updater/app-1.2/app"
        start_anna "$updater/app-1.2/app" -m http.server --bind 127.0.0.1 8123
        sleep 10
        as_anna mkdir -p "$updater/app-1.3"
        as_anna cp "$updater/app-1.2/app" "$updater/app-1.3/app"
        as_anna rm -rf "$updater/app-1.2"
        ;;
    *)
        echo "LAB: no such program to start"
        ;;
    esac
else
    mv "$unpacked"/* "$downloads/"
    cd "$downloads" || finish
    chown -R anna:anna "$downloads"
    userhome=$(getent passwd "$RUN_AS" | cut -d: -f6)
    for file in "$downloads"/*; do
        [ -f "$file" ] && wanted "$file" && chmod +x "$file"
    done
    # what the sample makes counts from here: the copy the lab put in the download folder does not
    touch /root/lab-started
    # every process before the start, so that a root process that is new afterwards is seen,
    # whatever its parent (summarize.py, sample_had_root); the lab's own listing is a child of this shell
    echo "LAB: lab shell $$"
    echo "LAB: processes before:"
    ps -eo user=,pid=,ppid=
    timeline_mark
    for file in "$downloads"/*; do
        [ -f "$file" ] && wanted "$file" || continue
        echo "LAB: starting $(sha256sum "$file" | cut -c1-64) as $RUN_AS"
        runuser -u "$RUN_AS" -- env "HOME=$userhome" "USER=$RUN_AS" setsid -f "$file" </dev/null >/dev/null 2>>/root/lab-errors
    done
    cd /
fi
sleep "$WAIT"
timeline_end
# what the sample did, for the one who reads the log: also what the scanner may not mention
echo "LAB: what the program complained about:"
head -c 2000 /root/lab-errors | tr -c '[:print:]\n' '?'
echo "LAB: crashes the kernel saw:"
dmesg | grep -E "segfault|traps:|Out of memory" | tail -n 5
echo "LAB: files made or changed since the start:"
# each list is cut to what a person reads, and the log says when it was (with the whole count)
listed() { # name shown file
    total=$(wc -l < "$3")
    [ "$total" -gt "$2" ] && echo "LAB: cut: $1 $2 of $total"
    rm -f "$3"
}
find / -xdev -cnewer /root/lab-started \( -type f -o -type l \) ! -path '/var/log/*' ! -path '/var/lib/systemd/*' ! -path /root/lab-errors 2>/dev/null > /run/lab-files
head -n 60 /run/lab-files | tr -c '[:print:]\n' '?'
listed files 60 /run/lab-files
echo "LAB: processes and sockets after $WAIT s:"
ps -eo user,pid,ppid,cmd --forest > /run/lab-processes
tail -n 40 /run/lab-processes
listed processes 40 /run/lab-processes
ss -tunap > /run/lab-sockets
head -n 60 /run/lab-sockets
listed sockets 60 /run/lab-sockets
echo "LAB: all processes after:"
ps -eo user=,pid=,ppid= > /run/lab-all
head -n 5000 /run/lab-all
listed "all processes" 5000 /run/lab-all

scan --output /root/after-report.json --baseline-compare /root/before.json
echo "LAB: scan after the sample ended with $?"
send BEFORE /root/before-report.json
send REPORT /root/after-report.json
echo "LAB: done"
finish
