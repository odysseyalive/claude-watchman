---
name: check-crypto-currency
description: "OBSERVE: is the host's cryptography CURRENT? Weak SSH host keys and login keys, password SSH logins, SHA-1/DSA signatures, post-quantum key exchange that the build supports but a config pin turns off (SSH and TLS), weak TLS certificate and DKIM keys, a LEGACY crypto policy. Asks the host what it supports; reads public keys only. Detect + propose; never rotates a key."
lane: coding
allowed-tools: Read, Glob, Grep, Bash
---

# check-crypto-currency (Grammar / Observe)

check-security-currency asks whether the defenses are kept up to date. This asks the
same question of the keys and algorithms. It asks the **host** what it supports
(`ssh -Q kex`, `sshd -T`, `openssl list -tls-groups`, `nginx -V`) rather than reading a
distro version table, so the answer is right on any family, panel or custom build.
Read-only `security` findings.

> **PRIME DIRECTIVE (outranks everything below).** Do nothing destructive. If any action
> would delete or overwrite a file or directory, modify a database in any way, sever access
> (firewall/SSH/auth), or stop/remove a service or package — STOP, WARN the operator in plain
> language why it is destructive, and ASK for explicit per-action permission before proceeding.
> In the unattended loop there is no one to ask, so the action does not happen: record it and
> surface it instead. The only non-destructive database operation is routine create-or-update
> through lib/journal.sh. This rule has no exceptions and no mode that overrides it.

## Why CrowdSec does not cover this

Breaking a weak key needs only the **public** key, and the public key is handed out by
design: one SSH or TLS handshake, the Certificate Transparency logs, a DNS lookup for
DKIM. Harvest-now-decrypt-later is passive capture of today's traffic for decryption
later. Neither sends anything a blocker can see, so CrowdSec and fail2ban do not
mitigate them. What they do mitigate is **password guessing**, which is why an active
CrowdSec sshd scenario or fail2ban sshd jail lowers `sshd_password_auth` and nothing else.

Never flagged: RSA-2048 and larger, Ed25519, ECDSA.

## When to use

Every `/watchman audit` / `/watchman loop`. On a **workstation** the engine runs only
`sshd_weak_hostkey`, `sshd_no_pq_kex` and `user_weak_authkey`; the rest are server checks.

<!-- origin: watchman | version: 1.0 | modifiable: true -->
## Workflow

1. **Preflight.** Run every claude-watchman function through the dispatcher —
   `bash lib/wm <function> [args…]` — which sources the libs (`lib/journal.sh`,
   `lib/distro.sh`, `lib/profile.sh`, `lib/shellhist.sh`, `lib/crypto_currency.sh`)
   under bash internally; never `source lib/…` directly (dontAsk refuses a dot-source).
   Initialize with `bash lib/wm journal_init`. Gate:
   `bash lib/wm profile_runs_check crypto_currency` (runs in both profiles; the engine
   narrows the workstation set itself).
2. **Scan.** Run `bash lib/wm cryptocur_scan`. It emits one TSV finding-candidate per
   problem: `category \t severity \t risk_tier \t check_id \t target \t title \t detail \t remediation`.
   No output = the cryptography looks current. If `sshd -T` cannot run (no sshd, no host
   keys) the sshd checks are skipped, not guessed.
3. **Journal each record** through the dispatcher exactly as emitted (pass `"" ""` for
   family/profile — journal_upsert auto-resolves them):
   `bash lib/wm journal_upsert "" "" <category> <severity> <risk_tier> <check_id> <target> <title> <detail> <remediation>`.
4. **Never read key material.** Do not open `/etc/ssh/ssh_host_*_key`, anyone's
   `~/.ssh/`, private TLS keys, or a cPanel `combined` file, and never quote
   `authorized_keys` lines or their comments. The engine already parsed what is needed and
   reports only user, key type, bits and a count. To show the operator the config line
   behind a pin, Read `sshd_config` / `sshd_config.d` or the web config at the
   `file:line` the finding names.
5. **Tiers — never apply.** Config pins and toggles are `review`: the fixer shows the
   exact `config_edit` and confirms, and gates it on `sshd -t`, `nginx -t` or
   `apachectl -t` before any reload. Key rotation and certificate reissue are `manual`:
   rotating a host key breaks every client's `known_hosts`, and there is no fixer op for it.
6. **Summarize.** Lead with the highest-severity item and its one-line action.

| check_id | severity / tier | target | what it means |
|---|---|---|---|
| `sshd_weak_hostkey` | high / manual | the `.pub` path | RSA host key under 2048 bits, or DSA |
| `sshd_password_auth` | medium / review (low with CrowdSec or fail2ban on sshd) | `sshd` | `sshd -T` allows password or keyboard-interactive login, or a `Match` block in `sshd_config` / `sshd_config.d/*.conf` (Includes followed) sets either to `yes`; the detail names the `Match` and its `file:line` |
| `sshd_legacy_sigs` | medium / review | `sshd` | `ssh-rsa` (SHA-1) or `ssh-dss` in HostKeyAlgorithms / PubkeyAcceptedAlgorithms |
| `sshd_no_pq_kex` | low / review | `sshd` | the build supports `mlkem768x25519-sha256` or `sntrup761x25519-sha512` but a KexAlgorithms pin leaves both out |
| `sshd_no_pq_kex` | info / manual | `sshd` | the build supports neither; upgrade OpenSSH |
| `user_weak_authkey` | high / manual | the user | an RSA-under-2048 or DSA key (or an `RSA-CERT` / `DSA-CERT` over one) in that user's authorized_keys |
| `tls_weak_cert_key` | high / manual | cert path | certificate key RSA under 2048 or DSA |
| `tls_weak_cert_key` | medium / manual | `<cert>:sha1` | certificate signed with SHA-1 |
| `tls_no_pq_group` | low / review | config `file:line` | nginx `ssl_ecdh_curve` / Apache `SSLOpenSSLConfCmd Curves` pins a classical-only list although the web server's OpenSSL offers X25519MLKEM768 |
| `tls_no_pq_group` | info / manual | pin location or `openssl` | the OpenSSL the web server uses has no X25519MLKEM768 |
| `dkim_weak_key` | high / review | public key file | DKIM key under 2048 bits (skipped when nothing here signs mail) |
| `crypto_policy` | medium / review | `crypto-policy` | RHEL family: `update-crypto-policies --show` is LEGACY |

## Facts the advice rests on

- OpenSSH has offered post-quantum key exchange by default since 9.0 (`sntrup761x25519-sha512`);
  `mlkem768x25519-sha256` arrived in 9.9 and became the default in 10.0. A server running
  one of those versions without PQ key exchange has a KexAlgorithms pin turning it off
  (openssh.org/pq.html).
- From OpenSSH 10.1 the `ssh` client warns when a connection negotiates a non-post-quantum
  key exchange; the `WarnWeakCrypto` ssh_config option controls the warning and defaults to
  on (openssh.org/txt/release-10.1). Users of a pinned server will see that warning.
- OpenSSL 3.5 offers X25519MLKEM768 in its default TLS key shares (OpenSSL 3.5 NEWS).
  Pinning X25519MLKEM768 on an OpenSSL older than 3.5 stops nginx starting, so only add it
  where the web server's own OpenSSL is 3.5 or later, and test with `nginx -t` first.
- nginx can be linked against an OpenSSL other than the system one (cPanel ea-nginx,
  nginx.org packages, static builds). The engine reads the `running with` (else `built
  with`) OpenSSL version from `nginx -V`, and from `apachectl -V` / `httpd -V` when it names
  one; when that version differs from the system `openssl version`, or there is no system
  openssl, it decides by that version (3.5 or later). Otherwise it asks
  `openssl list -tls-groups`, then `-kem-algorithms`. The finding detail says which source
  decided.
- `sshd -T` without `-C` evaluates no `Match` block, so a `Match … PasswordAuthentication
  yes` override is invisible to it. The engine reads the config files for that case.
- When `set_real_ip_from` is configured the site is likely CDN-fronted: visitors negotiate
  TLS with the CDN edge, so a pin here affects only the CDN-to-origin hop. The finding
  says so.
<!-- /origin -->

## Grounding

All claude-watchman functions below are reached via `bash lib/wm <function>` — the
dispatcher sources these libs internally; never `source lib/…` directly.

- `lib/crypto_currency.sh` — `cryptocur_scan` (the engine).
- `lib/distro.sh` — `webserver_directive` (the shared web-config directive reader:
  `ssl_certificate`, `SSLCertificateFile`, `ssl_ecdh_curve`, `SSLOpenSSLConfCmd`),
  `webserver_detect`, `webserver_config_roots`.
- `lib/sectools.sh` — `sectools_cdn_realip_ranges` (the host's `set_real_ip_from` ranges,
  shared with the fail2ban CDN-edge check; non-empty = CDN-fronted).
- `lib/shellhist.sh` — `shellhist_login_users` (the login accounts whose keys are checked).
- `lib/profile.sh` — `profile_runs_check crypto_currency`.
- `lib/journal.sh` — `journal_upsert`.
- `skills/rhetoric/fix-redflag` — applies the review-tier config edits, confirmed per finding.
- `manifest.json` — declared permissions.
