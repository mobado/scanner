# The repository's signing key: primary key offline, signing subkey in CI

This is a guide for the owner. Nothing in it is done by CI or by an agent: you make and keep the
keys yourself. The workflow (`.github/workflows/apt-repo.yml`) is prepared for it and keeps working
exactly as today until you change the two settings named in step 5.

## Today

* One key, `66F2 096F E223 0C40 254A 5A4A AAEF E49F 16B8 644A` (ed25519), that both certifies and
  signs. It runs out on **29 November 2029**.
* Its secret part is the secret `APT_SIGNING_KEY` of the `github-pages` environment, and every
  installed scanner trusts it through `/usr/share/keyrings/scanner-archive-keyring.gpg`, which the
  package ships (`packaging/deb/scanner-archive-keyring.gpg`).
* Whoever gets that secret can sign a repository that every installed scanner accepts, until 2029,
  and you could not even revoke it without the same key.

## The goal

* The **primary key** stays offline. It only certifies: it makes, extends and revokes subkeys.
* CI holds only a **signing subkey** that runs out after two years and is extended every year.
  If it leaks, you revoke it with the primary key and make a new one; the primary key and its
  fingerprint, which the README and installed computers know, stay the same.

## What the workflow already does

* It signs with exactly the key it is told to, with gpg's `!`: the primary key while the
  repository variable `APT_SIGNING_SUBKEY` is empty (today), or that subkey once you set it. Without
  this, gpg would choose a new subkey by itself as soon as the key had one.
* It refuses an `APT_SIGNING_SUBKEY` that is not a signing subkey of the primary key.
* Before publishing, it checks the signature with the key that **every** package in the repository
  ships (the five newest). So a subkey that the installed packages do not know yet is never used to
  publish: the run fails and the repository stays as it was.
* It prints which key signed (`Signing with ...`) and warns 90 days before that key runs out.

## Steps

Do steps 1 to 3 and 5 to 6 on a computer that is not connected to the network (for instance
Debian started from a USB stick), with the primary key's secret part.

**0. Do you have the primary key's secret part outside GitHub?** A secret cannot be read back from
GitHub. If you do not have a copy, you cannot add a subkey: you would need a new key, and a
transition where the package ships both keys for a while. Ask for that as a separate change before
you start; the steps below assume that you have the key.

**1. A revocation certificate and a backup.**

```sh
gpg --output scanner-revoke.asc --gen-revoke 66F2096FE2230C40254A5A4AAAEFE49F16B8644A
gpg --armor --export-secret-keys 66F2096FE2230C40254A5A4AAAEFE49F16B8644A > scanner-primary-secret.asc
```

Keep both on two encrypted USB sticks in two places, and the revocation certificate on paper too.

**2. The signing subkey.**

```sh
gpg --quick-add-key 66F2096FE2230C40254A5A4AAAEFE49F16B8644A ed25519 sign 2y
gpg --list-keys --with-subkey-fingerprints 66F2096FE2230C40254A5A4AAAEFE49F16B8644A
```

Write down the new subkey's fingerprint (the line under `sub ... [S]`): it is called `SUBKEY` below.

**3. The public key with the subkey, for the package.**

```sh
gpg --export 66F2096FE2230C40254A5A4AAAEFE49F16B8644A > scanner-archive-keyring.gpg
```

This file is public. Give it to the project: it replaces `packaging/deb/scanner-archive-keyring.gpg`
in the next version. The fingerprint in the README stays the same.

**4. Wait until the installed computers have it.** Release versions as usual. CI keeps signing with
the primary key from GitHub, so nothing changes for anyone yet. Wait until the five versions in the
repository all ship the new file, and some weeks more: a computer that has not updated since then
will stop accepting the repository once the subkey signs, and needs the new key by hand
(docs/install.md).

**5. Switch CI to the subkey.**

```sh
gpg --armor --export-secret-subkeys 'SUBKEY!' > scanner-ci-subkey.asc
```

The `!` exports only that subkey's secret part; the primary key's secret part is not in the file.
On GitHub:

* Settings → Environments → `github-pages`: replace the secret `APT_SIGNING_KEY` with the contents
  of `scanner-ci-subkey.asc` (and `APT_SIGNING_PASSPHRASE` with its passphrase, if it has one).
* Settings → Secrets and variables → Actions → Variables: add `APT_SIGNING_SUBKEY` = `SUBKEY`
  (the fingerprint, without spaces).
* Run the workflow by hand: `gh workflow run apt-repo.yml --repo mobado/scanner`. Its log says
  `Signing with SUBKEY`. If it fails, nothing was published: empty the variable and put the
  primary key back into the secret (from step 1) to sign as before, and ask what went wrong.

Then delete `scanner-ci-subkey.asc` from the offline computer.

**6. The primary key offline.** Remove it from every computer that is online
(`gpg --delete-secret-keys 66F2096FE2230C40254A5A4AAAEFE49F16B8644A` there), and keep it only on the
USB sticks from step 1.

## Every year

On the offline computer, extend the subkey by a year, and give the project the public key again,
as in step 3:

```sh
gpg --quick-set-expire 66F2096FE2230C40254A5A4AAAEFE49F16B8644A 2y SUBKEY
gpg --export 66F2096FE2230C40254A5A4AAAEFE49F16B8644A > scanner-archive-keyring.gpg
```

The secret in GitHub stays as it is. The extension counts only on computers whose package ships the
new public key, which is why the subkey runs for two years and is extended after one: there is a
year for the new file to reach them. The workflow warns 90 days before the key it signs with runs
out.

Extend the primary key the same way long before 29 November 2029
(`gpg --quick-set-expire 66F2096FE2230C40254A5A4AAAEFE49F16B8644A 3y`), and ship the public key.

## If the subkey leaks

On the offline computer: revoke it (`gpg --edit-key 66F2096FE2230C40254A5A4AAAEFE49F16B8644A`,
`key N`, `revkey`, `save`), make a new one (step 2), and give the project the public key (step 3).
Computers stop trusting the leaked subkey when their package brings the revocation; until then it
is still accepted, so release the new version at once.
