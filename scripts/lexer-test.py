"""Does sudo's and PAM's own parser read comments and backslashes the way the scanner assumes?

Run it with `python3 -I scripts/lexer-test.py` on a Debian computer with sudo and libpam. What the
scanner assumes (checked in tests/checks/login_rules_checks.rs) and what to expect here:

* sudoers: a comment line ending in `\\` continues nothing (the next line is an error: line 2); a rule
  ending in `\\` is continued; `NOPASSWD : ALL` and `NOPASSWD:SETENV: ALL` parse; `#1000 ALL=...`
  is a rule for user id 1000, not a comment: it parses, and a bad line after `#1000 ALL=(ALL) \\`
  is read as the rule's command ("expected a fully-qualified path name", not "syntax error").
* PAM: `auth optional pam_permit.so # \\` and a following `auth required pam_deny.so` are two lines
  (result 7, authentication failure, not 0); `auth \\` + `required pam_deny.so` is one line (7);
  `[success=1 ...]` on pam_permit jumps over pam_deny (0, success).
* PAM, the four backdoors PERS-PAM-BYPASS finds (tests/checks/pam_bypass_checks.rs), with a wrong password:
  each lets the login through (0), while Debian's own common-auth does not (7). pam_deny stands in
  for pam_unix with a wrong password: both return PAM_AUTH_ERR, so the control reads the same
  answer, and nothing is written to the system's log of failed logins. These run as the user who
  runs the script, since pam_shells and pam_localuser look at the account.
* PAM, controls in brackets as libpam reads them (tests/checks/pam_bypass_checks.rs, with pam_deny
  for pam_unix and a wrong password): spaces around `=`, the module right after `]`, and the first
  of two `default`s each let the login through (0); a jump of 0 or one that is too large, names
  or actions in capitals, `\\]`, `okay` and `successx` make the bracket fail to parse (7).
* PAM, the other errors of a module that proves who logs in (pam_debug gives each one): a jump on
  `maxtries`, `authinfo_unavail`, `user_unknown`, `cred_err`, `service_err` or `try_again` lets the
  login through (0); `service_err=done` ends the stack with that error (3); Debian's line and the
  sss profile's (`new_authtok_reqd=done`) do not (7). `new_authtok_reqd=1` does (0), but a module
  gives that only after the right password, so the scanner does not count it.
* PAM, control words in any case: `SUFFICIENT`, `Sufficient`, `REQUIRED` and `REQUISITE` are the
  words in small letters (0 where they let a wrong password in, 7 for Debian's stack in capitals),
  and `default=1` without brackets is read as `[default=1]` (0).
* PAM, any word in brackets: the type, the control and the module may each stand in brackets
  (`auth sufficient [pam_localuser.so]` lets a wrong password in: 0); a space inside the brackets
  is part of the module's name, which then is not found (7).

Nothing here changes the computer: visudo -c -f only parses a file of ours, and libpam is given a
service file from a private folder (pam_start_confdir) with only pam_permit, pam_deny and pam_debug
in it.
"""
import ctypes
import ctypes.util
import os
import subprocess
import sys
import tempfile

work = tempfile.mkdtemp(prefix="lexers-")


def visudo(name, text):
    path = os.path.join(work, name)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o440)
    r = subprocess.run(["/usr/sbin/visudo", "-c", "-f", path], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().replace(path, "<file>")


print("== sudoers (visudo -c -f)")
cases = {
    # the second line is invalid on purpose: an error on line 2 means it was read as its own line
    "comment_backslash_then_bad_line": "# an ordinary comment \\\nthis is not valid !!!\n",
    "comment_backslash_then_rule": "# an ordinary comment \\\nalice ALL=(ALL) NOPASSWD: ALL\n",
    "rule_continued": "alice ALL=(ALL) \\\n NOPASSWD: ALL\n",
    "rule_continued_bad": "alice ALL=(ALL) \\\n this is not valid !!!\n",
    "nopasswd_space_colon": "alice ALL=(ALL) NOPASSWD : ALL\n",
    "nopasswd_tags": "alice ALL=(ALL) NOPASSWD:SETENV: ALL\n",
    "defaults_minus_plus": 'Defaults env_keep -= "HOME", env_keep += "LD_PRELOAD"\n',
    "defaults_scoped_authenticate": "Defaults:alice !authenticate\n",
    "include_directive": "#include /nonexistent/file\n",
    "hash_uid_rule": "#1000 ALL=(ALL) ALL\n",
    "hash_uid_nopasswd": "#1000 ALL=(ALL) NOPASSWD: ALL\n",
    # a rule, so the backslash continues it: the second line is read as the rule's command
    "hash_uid_continued_bad": "#1000 ALL=(ALL) \\\n this is not valid !!!\n",
}
for name, text in cases.items():
    code, out = visudo(name, text)
    print(f"-- {name}: exit {code}\n   " + out.replace("\n", "\n   "))

print("\n== PAM (libpam, service files in a private folder)")
libname = ctypes.util.find_library("pam")
if not libname:
    print("libpam not found")
    sys.exit(0)
pam = ctypes.CDLL(libname)


class Conv(ctypes.Structure):
    _fields_ = [("conv", ctypes.c_void_p), ("data", ctypes.c_void_p)]


pam.pam_start_confdir.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(Conv),
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_void_p),
]
pam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
pam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
pam.pam_strerror.restype = ctypes.c_char_p
pam.pam_strerror.argtypes = [ctypes.c_void_p, ctypes.c_int]


def pam_run(name, text, user=b"nobody"):
    confdir = os.path.join(work, "pam.d")
    os.makedirs(confdir, exist_ok=True)
    with open(os.path.join(confdir, name), "w") as f:
        f.write(text)
    handle = ctypes.c_void_p()
    conv = Conv(None, None)
    rc = pam.pam_start_confdir(name.encode(), user, ctypes.byref(conv), confdir.encode(), ctypes.byref(handle))
    if rc != 0:
        return f"pam_start failed {rc}"
    rc = pam.pam_authenticate(handle, 0)
    msg = pam.pam_strerror(handle, rc).decode()
    pam.pam_end(handle, rc)
    return f"{rc} ({msg})"


pam_cases = {
    # two lines: optional permit then required deny -> deny. One joined line -> permit alone -> success.
    "comment_backslash_two_lines": "auth optional pam_permit.so # \\\nauth required pam_deny.so\n",
    "plain_two_lines": "auth optional pam_permit.so\nauth required pam_deny.so\n",
    # a real continuation joins the two halves into one valid line -> deny
    "continuation_joins": "auth \\\nrequired pam_deny.so\n",
    # a comment line ending in a backslash, then a real line
    "comment_line_backslash": "# just a comment \\\nauth required pam_deny.so\n",
    # a # in the middle of a line cuts the rest, including a trailing backslash
    "hash_mid_line": "auth required pam_deny.so # note \\\n",
    # a service that does not exist falls back to "other" (deny): shows what an unread file looks like
    "unknown_service_control": "auth required pam_permit.so\n",
    "bad_line": "auth \n",
    "success_jump": "auth [success=1 default=ignore] pam_permit.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
}
for name, text in pam_cases.items():
    print(f"-- {name}: {pam_run(name, text)}")

import pwd

me = pwd.getpwuid(os.getuid()).pw_name.encode()
# pam_deny in the first line of each stands in for pam_unix given a wrong password (PAM_AUTH_ERR)
DEBIAN = "auth [success=1 default=ignore] pam_deny.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
bypass_cases = {
    "debian_common_auth_wrong_password": DEBIAN,
    # 1: a failed password jumps over pam_deny
    "bypass_failure_jumps_over_deny": DEBIAN.replace("default=ignore", "default=1"),
    # 2: pam_deny is gone
    "bypass_deny_removed": DEBIAN.replace("auth requisite pam_deny.so\n", ""),
    # 3 and 4: a module every account passes, sufficient, first
    "bypass_sufficient_shells": "auth sufficient pam_shells.so\n" + DEBIAN,
    "bypass_sufficient_localuser": "auth sufficient pam_localuser.so\n" + DEBIAN,
}
print("\n== PAM backdoors (wrong password; expect 7 for Debian's stack, 0 for each backdoor)")
for name, text in bypass_cases.items():
    print(f"-- {name}: {pam_run(name, text, me)}")

# Debian's common-auth with another control on its first line, pam_deny standing in for pam_unix
# with a wrong password; the control is written as it stands, so the module can follow "]" directly
def with_control(control):
    return f"auth {control}pam_deny.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"


control_cases = {
    "spaces_around_equals": ("[success = 1 default = 1] ", 0),
    "module_right_after_bracket": ("[success=1 default=1]", 0),
    "tabs_around_equals": ("[success\t=\t1 default\t=1]\t", 0),
    "spaces_inside_brackets": ("[ success=1  default  =  1 ] ", 0),
    "first_default_counts": ("[default=1 default=ignore] ", 0),
    "spaces_debian": ("[success = 1 default = ignore] ", 7),
    "second_default_counts_not": ("[default=ignore default=1] ", 7),
    "jump_of_zero": ("[success=1 default=0] ", 7),
    "capitals": ("[SUCCESS=1 DEFAULT=1] ", 7),
    "escaped_bracket": ("[success=1 default=1\\]] ", 7),
    "okay": ("[success=1 default=okay] ", 7),
    "successx": ("[successx=1 default=1] ", 7),
    "trailing_x": ("[default=1x] ", 7),
    "jump_too_large": ("[success=1 default=99999999999] ", 7),
}
print("\n== PAM controls as libpam reads them (wrong password; the number after each is what to expect)")
for name, (control, expected) in control_cases.items():
    print(f"-- {name}: {pam_run(name, with_control(control), me)}   expect {expected}")

# pam_debug answers what it is told (auth=maxtries ...) in place of pam_unix, pam_sss or pam_u2f
def with_error(control, error):
    return f"auth {control}pam_debug.so auth={error}\nauth requisite pam_deny.so\nauth required pam_permit.so\n"


error_cases = {
    "maxtries_jumps": ("[success=1 maxtries=1 default=ignore] ", "maxtries", 0),
    "authinfo_unavail_jumps": ("[authinfo_unavail=1 default=ignore] ", "authinfo_unavail", 0),
    "user_unknown_jumps": ("[success=1 user_unknown=1 default=ignore] ", "user_unknown", 0),
    "cred_err_jumps": ("[success=1 cred_err=1 default=ignore] ", "cred_err", 0),
    "service_err_jumps": ("[success=1 service_err=1 default=ignore] ", "service_err", 0),
    "try_again_jumps": ("[success=1 try_again = 1 default=ignore]", "try_again", 0),
    "service_err_done": ("[success=1 service_err=done default=ignore] ", "service_err", 3),
    "debian_maxtries": ("[success=1 default=ignore] ", "maxtries", 7),
    "sss_profile_authinfo_unavail": ("[success=1 new_authtok_reqd=done default=ignore] ", "authinfo_unavail", 7),
    "new_authtok_reqd_jumps": ("[success=1 new_authtok_reqd=1 default=ignore] ", "new_authtok_reqd", 0),
}
print("\n== PAM, every error a control names (the number after each is what to expect)")
for name, (control, error, expected) in error_cases.items():
    print(f"-- {name}: {pam_run(name, with_error(control, error), me)}   expect {expected}")

# libpam compares the control words without regard to case (strcasecmp), and reads any other
# control as pairs, with brackets or without
case_cases = {
    "sufficient_in_capitals": ("auth SUFFICIENT pam_localuser.so\n" + DEBIAN, 0),
    "sufficient_mixed_case": ("auth Sufficient pam_localuser.so\n" + DEBIAN, 0),
    "required_in_capitals_permit": ("auth REQUIRED pam_permit.so\n", 0),
    "requisite_in_capitals_deny": ("auth REQUISITE pam_deny.so\nauth required pam_permit.so\n", 7),
    "pairs_without_brackets": (with_control("default=1 "), 0),
    "debian_in_capitals": (DEBIAN.replace("requisite", "REQUISITE").replace("required", "Required"), 7),
}
print("\n== PAM, control words in any case (the number after each is what to expect)")
for name, (text, expected) in case_cases.items():
    print(f"-- {name}: {pam_run(name, text, me)}   expect {expected}")

# libpam reads every word of a line by _pam_StrTok: the type, the control and the module may each
# stand in brackets, and the text inside is the word as it stands
bracket_word_cases = {
    "module_in_brackets": ("auth sufficient [pam_localuser.so]\n" + DEBIAN, 0),
    "module_in_brackets_with_argument": ("auth sufficient [pam_permit.so] debug\nauth required pam_deny.so\n", 0),
    "control_word_in_brackets": ("auth [sufficient] [pam_localuser.so]\n" + DEBIAN, 0),
    "type_in_brackets": ("[auth] sufficient pam_localuser.so\n" + DEBIAN, 0),
    "module_right_after_pairs": ("auth [success=done default=done][pam_localuser.so]\n" + DEBIAN, 0),
    "module_with_a_space_in_brackets": ("auth sufficient [pam_localuser.so ]\n" + DEBIAN, 7),
}
print("\n== PAM, any word in brackets (the number after each is what to expect)")
for name, (text, expected) in bracket_word_cases.items():
    print(f"-- {name}: {pam_run(name, text, me)}   expect {expected}")
