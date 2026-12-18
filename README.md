# scanner – read-only intrusion and backdoor scanner for Debian 13 ("Trixie")

[![CI](https://github.com/mobado/scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/mobado/scanner/actions/workflows/ci.yml)

`scanner` checks a Debian 13 computer for signs that someone has broken in or left a backdoor,
and it only reads: it never changes, stops or removes anything.

## Quick start

**1. Install it from the project's apt repository.** Then updates arrive with your other
updates. First fetch the signing key and look at it:

```sh
mkdir scanner-key && cd scanner-key
wget https://mobado.github.io/scanner/scanner-archive-keyring.gpg \
     https://mobado.github.io/scanner/scanner.sources
gpg --show-keys scanner-archive-keyring.gpg
```

Go on only if the fingerprint it shows is this one (spaces make no difference):

```
66F2 096F E223 0C40 254A 5A4A AAEF E49F 16B8 644A
```

```sh
sudo install -m 0644 scanner-archive-keyring.gpg /usr/share/keyrings/
sudo install -m 0644 scanner.sources /etc/apt/sources.list.d/
sudo apt update
sudo apt install scanner
```

Each new version reaches the repository as soon as it is built.

Other ways to install, and how to check what you downloaded, are in
[docs/install.md](docs/install.md).

**2. Open the window.** Choose *Scanner* in your applications menu, or type `scanner`. Your
desktop's own password dialog asks for an administrator's password, because only an
administrator can see everything. The window itself keeps running as you; only a small helper
scans as root. Then press *Full scan + save report*.

**3. Read the result.** The top line gives a verdict in plain words. Each finding has a level:

| Level | What it means | What to do |
|---|---|---|
| **Critical** | A strong sign of an intrusion, often several signs about the same program. | Disconnect the computer from the network. Do not restart it or delete anything yet. Follow the steps in the finding, and get help if you need it. |
| **High** | Something that intruders do, and that ordinary programs seldom do. | Read the finding and check what it names. If it is yours, hide it (see below). |
| **Medium** | Unusual, and often normal on a desktop. | Have a look when you have time. |
| **Low** and **Info** | Ordinary activity, shown so that you know what is there. | Nothing, unless it surprises you. |

**4. When something shows up**, open it. It says in plain words what was found and why it
matters. It also lists commands to check it yourself, each with a *Copy* button. If the finding
is about something you know (a program you installed, a port you opened), *Hide this finding*
keeps it out of later scans. It comes back if it changes.

## What the nightly scan does

The package sets this up by itself:

* Every night a read-only scan runs as root, with the deep check for hidden processes.
* Its first complete run saves the **baseline**, and every later scan points at what changed since.
* The full reports are kept in `/var/log/scanner/` (the newest 90; only root can read them).
* A short summary with numbers only is kept in `/var/cache/scanner/last-summary`.
* Your desktop shows a notification when a scan found High or Critical things, or did not finish.
* If you install an alert program at `/etc/scanner/alert`, it is run after such a night. It can
  send an e-mail or ping a service outside the computer.
* It watches its own whitelist and baseline. A change made any other way than through the window
  or a package upgrade is reported every night, and no baseline is saved, until you have looked at
  it and acknowledged it: "Acknowledge" in the window, or `sudo scanner --acknowledge-watch` (it lists what it approves and asks first).

Details are in [docs/nightly.md](docs/nightly.md).

## Learn more

* [What it checks](docs/what-it-checks.md): the modules, and when a finding becomes Critical.
* [Every rule](docs/CHECKS.md), one by one.
* [Installing, checking and building](docs/install.md), including releases.
* [Using it](docs/usage.md): the command line, the window, the whitelist and the baseline.
* [The nightly scan](docs/nightly.md): the timer, the summary, alerts and notifications.
* [Architecture](docs/architecture.md): how the source is laid out.
* [Testing, contributing and limitations](docs/development.md).
* [The offline lab](scripts/offline-lab/README.md): trying the scanner against real malware.
* [What changed](CHANGELOG.md) between versions.

Licensed under the **GNU General Public License v3.0**; see [LICENSE](LICENSE).
