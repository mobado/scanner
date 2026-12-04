# Design note: privilege separation for the window

Status: **approved and implemented in 0.32.0** (`src/helper.rs`, `packaging/deb/`). Where the
implementation differs from the proposal, "As implemented" at the end says so.

## Today

`scanner` (the window) asks for root by restarting **itself** as root (`src/elevate.rs`):
`sudo -v` asks for the password, in the terminal or in a small password window of our own
(the program acts as sudo's `SUDO_ASKPASS`), and then `sudo -n -- env DISPLAY=… scanner …`
starts the whole window again as root.

That has three problems:

* **The whole window runs as root**: egui, the font loading, the clipboard, file dialogs, the
  X11 or Wayland connection. A bug in any of them, or in a library they load, runs with root's
  rights. A window that runs as root on the user's X11 display can also be reached by every other
  program on that display.
* **Our own password window** asks for the user's password. Users cannot tell it from a fake
  one, and it is code of ours that handles the password.
* Root's window writes files (reports, exports) with root as their owner in the user's folders.

## Threat model

What we protect: root on the computer, and the user's password.

* **A program of the user's, already compromised** (malware without root): it can read and
  change anything the user can, inject input into the user's X11 session, and run programs as
  the user. It must not get root through the scanner, and must not learn the password.
* **A local user without admin rights** must not be able to use the scanner to read files only
  root can read (shadow, other users' keys), or to write anywhere as root.
* Not in scope: an attacker who already has root (the scanner reports on that, it cannot stop
  it), or one who can change the scanner's own files in `/usr`.

## Proposed flow

1. **The window always runs as the logged-in user**, also when started from the menu by an
   admin. It never restarts itself as root.
2. **The scan runs in a root helper**: the same binary in an internal mode,
   `scanner --scan-helper`, started with `pkexec`. It reads one request on stdin, writes one
   reply as JSON on stdout and exits. It opens no window, reads no environment of the caller
   (pkexec clears it), and writes no file except the ones a request names below.
3. **pkexec and a polkit policy** ask for the password, with the desktop's own dialog (KDE,
   GNOME, Xfce, Cinnamon, MATE and LXQt each bring a polkit agent):
   `packaging/deb/` installs
   `/usr/share/polkit-1/actions/org.scanner.helper.policy` with one action,
   `org.scanner.helper.run`, for `/usr/libexec/scanner/scan-helper` (a small wrapper that
   execs `/usr/bin/scanner --scan-helper`), with `auth_admin_keep` for active sessions and
   `auth_admin` otherwise (no access for inactive or remote sessions). `auth_admin_keep` lets a
   second scan within a few minutes go without the password.
4. **The askpass window is removed** when pkexec and a polkit agent are there. In a terminal
   without a desktop, `sudo` stays as the fallback (`scanner --cli`); its password is then typed
   in the terminal, never in a window of ours.

## The helper's requests

Narrow, each validated before anything runs. A request is one JSON object; anything else,
an unknown field or a value out of range is refused with an error reply and nothing is done.

| request | what it does | validated |
|---|---|---|
| `scan` | runs the scan and returns the report as JSON | modules from the fixed list, booleans for deep scan and external tools, a baseline to compare with only from `/var/lib/scanner/` (by name, no path) |
| `save-whitelist` | writes `/etc/scanner/whitelist.toml` | the new text is parsed as the whitelist (unknown keys refused), at most 1 MiB; written whole (temporary file, `rename`), mode 0644, root:root; the old file is kept as `.bak` |
| `nightly-report` | returns the newest nightly report from `/var/lib/scanner/` | no arguments; the file is read as root and returned as JSON; size limited |
| `save-baseline` | saves the baseline of the last scan in `/var/lib/scanner/` | a name of `[a-z0-9-]{1,40}`; the report it is made from is the helper's own, not one sent by the window |

The window writes exports and reports in the user's folders itself, as the user.

The report travels from root to the user. It holds what root could see (for example the names of
files only root can list), which is what the scan is for, and it never holds secret values
(that rule of the scanner stays). The window shows it; it does not hand it to other programs.

## Effects on the code

* `src/elevate.rs`: `relaunch_with_sudo` and the askpass window go; a `helper` module starts
  `pkexec /usr/libexec/scanner/scan-helper`, writes the request and reads the reply, with a time
  limit, and reports "not allowed" or "no polkit agent" plainly. `spawn_with_sudo` stays for the
  terminal fallback.
* `src/main.rs`: the `--scan-helper` mode, accepted only when the real user id is 0 and stdin is
  not a terminal; it refuses every other flag.
* `src/gui.rs`: "Restart with sudo" becomes "Scan as administrator"; saving the whitelist in
  `/etc` and opening the nightly report go through the helper.
* `packaging/deb`: the policy file, the wrapper, and `policykit-1` (or `polkitd` + `pkexec`) in
  `Recommends`; the CLI keeps working without them.

## Tests

* Unit tests of the request parser: unknown fields, wrong types, names with `/`, `..`, spaces,
  oversized text, a whitelist with unknown keys: each refused, nothing written.
* The helper in a temporary root (as the other tests do) for `save-whitelist` and
  `nightly-report`.
* In the offline lab, on KDE, GNOME and Xfce: the window starts as the user, the desktop's own
  password dialog appears, a scan as root comes back, the whitelist is saved, and no process of
  the window runs as root (`ps` while it runs).

## Decisions

1. `auth_admin_keep` is used: a second scan within a few minutes needs no password.
2. A user who is not an administrator can still start the window and scan without root, with a
   note that root sees more.

## As implemented

* The window asks for the administrator scan at its first scan, and again with *Scan as
  administrator*. When the helper is refused or cannot be asked, the window scans without root
  and says why. It does not ask again by itself.
* The password window of our own and the restart with sudo remain only where `pkexec` or the
  wrapper is missing (the package recommends `pkexec` and `polkitd`). In a terminal, sudo asks
  in the terminal as before.
* `nightly-report` takes no argument at all; a request with an extra field is refused.
* `save-baseline` scans the core modules itself and saves that.
* The window reads the whitelist itself (everyone may read it); only writing it goes through
  the helper. Writing is refused when anyone but root could change a folder on the way.
* `tests/helper_checks.rs` covers the request parser, writing the whitelist, the nightly report
  and baselines in a temporary root, and the policy and wrapper in the package. The lab run on
  KDE, GNOME and Xfce has not been done yet.
