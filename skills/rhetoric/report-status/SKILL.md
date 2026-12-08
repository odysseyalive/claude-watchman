---
name: report-status
description: "EXPRESS: a human-readable summary of journal state — open, regressed, fixed, ignored — leading with what matters most. Read-only."
lane: coding
allowed-tools: Read, Glob, Grep, Bash
---

# report-status (Rhetoric / Express)

Turns the journal into something a person can act on. Reads the journal and prints
a plain-language summary, led by the `prioritize-redflags` ranking. Strictly
read-only — it makes no changes and sends no mail (that is `send-report`).

> **PRIME DIRECTIVE (outranks everything below).** Do nothing destructive. If any action
> would delete or overwrite a file or directory, modify a database in any way, sever access
> (firewall/SSH/auth), or stop/remove a service or package — STOP, WARN the operator in plain
> language why it is destructive, and ASK for explicit per-action permission before proceeding.
> In the unattended loop there is no one to ask, so the action does not happen: record it and
> surface it instead. The only non-destructive database operation is routine create-or-update
> through lib/journal.sh. This rule has no exceptions and no mode that overrides it.

## When to use

`/watchman report`, and as the body builder for `send-report`.

<!-- origin: watchman | version: 1.0 | modifiable: true -->
## Workflow

1. **Preflight.** Run every claude-watchman function through the dispatcher — `bash lib/wm <function> [args…]` — which sources the libs under bash internally; never `source lib/…` directly (dontAsk refuses a dot-source). Initialize with `bash lib/wm journal_init`.
2. **Read** the journal through `lib/journal.sh` only, plus the host facts:
   - `bash lib/wm host_summary` — hostname, fqdn, local IP, OS, kernel, uptime, load, cores,
     memory, root disk, local time zone (`tz`), family, profile. Local reads only.
   - `bash lib/wm journal_recent_runs 1` — the last run; its `started_at` is the scan time.
   - `bash lib/wm journal_open_detail` — every **open**/**regressed** finding with detail,
     remediation and first/last-seen dates, regressed first, then by severity.
   - `bash lib/wm journal_metric_recent lynis_hardening_index` — the current index and the
     one before it (newest first), for the trend.
   - `bash lib/wm journal_count_open`, `bash lib/wm journal_count_regressed`, and
     `bash lib/wm journal_list fixed` / `journal_list ignored` for the **fixed**/**ignored** tally.
   Group by status: **regressed** first (loudest), then **open** by priority, then a tally
   of **fixed**/**ignored**.
3. **Order the action items.** An action item is an open/regressed finding whose severity
   is not `info`. Use the `prioritize-redflags` ranking when one was emitted this session;
   otherwise order by severity (critical, high, medium, low) and, within a severity,
   regressed before open, then most recently seen. (`journal_open_detail` lists every
   regressed row first; re-sort it, so a regressed low never outranks a new high.)
   Number them 1, 2, 3… — the number is the item's name for the rest of the
   report. `info` findings are never action items; they go under "Also noted".
4. **Explain in plain language.** For each surfaced finding: what it is, why it
   matters, its risk tier, and the suggested remediation — no jargon dumps. Technical
   detail stays in (the operator may need it), but every technical term is explained in
   everyday words the first time it appears (e.g. "SSH, the remote-login service",
   "CVE, a publicly catalogued security flaw", "Lynis, the security-audit scanner
   watchman runs"). Write for a capable reader who is not a security specialist.
5. **Lead with the trend.** Include the latest `lynis_hardening_index` and its
   direction since last run (up / down / unchanged, with both numbers), and the
   regression count.
6. **Lay it out summary-first, in this order.** This layout is the ONE definition of the
   report: `/watchman report`, the end of `/watchman audit`, and the `send-report` email
   body all render it, so change it here and nowhere else.

   a. **Header** — the server's name and local IP (`hostname` / `fqdn`, `ip`); the scan
      date and time from the last run's `started_at`, which is stored in UTC: convert it
      to the machine's local time with the `tz` offset and show the zone (e.g.
      "Tue 8 Dec 2026, 3:17 AM PST"); then the profile, family and OS. If no run is
      recorded yet, say "no completed scan recorded yet" in place of the time.
   b. **Server stats** — uptime; load average against core count, explained once ("load
      1.7 on 4 cores: the processor is about 40% busy on average"); memory used/total;
      root disk used; the Lynis hardening index (a 0–100 score of how locked-down the
      system is; higher is better) with its direction since last run; open and regressed
      counts.
   c. **At a glance** — one numbered line per action item, in the step 3 order:
      `N. [SEVERITY] Title — one short plain-language clause`. Mark regressed items
      "(came back after being fixed)". If there are no action items, say so in one line.
   d. **One section per action item** — headed with the SAME number and title as its
      at-a-glance line, then these fixed labels in this order:
      - **What we found** — the finding in plain words, from `detail`.
      - **Why it matters** — the real-world consequence: what an attacker could do, what
        could break, what could be lost.
      - **How urgent** — severity and risk tier translated: severity is how bad it is if
        left alone (critical/high: act soon; medium: plan it in; low: when convenient);
        risk tier is how safe the fix is to apply (`safe`: routine, low-risk change;
        `review`: a person should look at the exact change first; `manual`: needs a
        person's judgement, never applied automatically). Note regressed status and how
        long it has been open (`discovered_at`) and when it was last confirmed (`last_seen_at`).
      - **What to do** — the suggested fix from `remediation`, in plain terms, and who runs
        it: fixes are applied with `watchman fix` from the shell; this report changes nothing.
      - **Technical detail** — finding id, category, check details, paths, ports,
        addresses, versions, exact commands — the specifics an administrator needs,
        with terms explained.
   e. **Also noted** — `info` findings, one line each, flagged as advice rather than alerts.
   f. **Fixed and ignored** — the tally (fixed N, ignored N), naming any fixed since the
      previous run if the run summary says so.
   g. **Trend** — the Lynis index direction, the regression count, and in a sentence
      whether things are improving, steady, or worsening across recent runs.
7. **Plain text only.** The email goes out as `text/plain` (`lib/smtp.sh`), so the same text
   must read well in a terminal and a mail client: no markdown syntax (no `#`, `**`, backticks
   or tables). Headings are a line of text underlined with `=` (top-level) or `-` (item
   sections); bullets are `-`; at-a-glance items are numbered `1.`; wrap prose near 78
   columns; label lines read `What we found:` and so on. Skeleton:

   ```
   WATCHMAN SECURITY REPORT
   ========================
   Server:   web01 (web01.example.com), 203.0.113.10
   Scanned:  Tue 8 Dec 2026, 3:17 AM PST
   Profile:  server (debian, Ubuntu 24.04 LTS)

   SERVER STATS
   ------------
   - Uptime: ...
   - Lynis hardening index: 74 (unchanged since last run)

   AT A GLANCE
   -----------
   1. [HIGH] Title (came back after being fixed) — one short clause
   2. ...

   1. Title
   --------
   What we found:  ...
   Why it matters: ...
   How urgent:     ...
   What to do:     ...
   Technical detail: ...
   ```
8. **Output text** suitable for a terminal and for the email body. Change nothing.
<!-- /origin -->

## Grounding

- `lib/journal.sh` — `journal_open_detail`, `journal_recent_runs`, `journal_metric_recent`, `journal_list`, `journal_count_open`, `journal_count_regressed` (all read-only, reached via `bash lib/wm <function>`).
- `lib/distro.sh` — `host_summary` (read-only host facts for the header and stats; reached via `bash lib/wm host_summary`).
- `prioritize-redflags` — supplies the ordering.
- `send-report` — wraps this output for email; `/watchman audit` renders it at the end of an audit.
