#!/usr/bin/env bash
# lib/smtp.sh — the ONLY code that reads SMTP credentials and dispatches mail.
#
# Just as lib/journal.sh is the sole gate to findings.db, this is the sole gate to
# the SMTP secrets. Skills never read credentials directly — they call the
# send-report skill, which calls send_report() here. Credentials live ONLY in the
# gitignored .env at the repo root (never watchman.conf, never hardcoded). See
# CLAUDE.md "Mail dispatch".
#
# Transport: wraps `msmtp` (a small sendmail-compatible client install.sh adds as
# a dependency). Credentials are passed without writing a world-readable
# ~/.msmtprc: we build a mode-600 temp config and remove it after sending.
#
# Graceful degradation: if .env is missing or SMTP_PASS is blank, mail is treated
# as UNCONFIGURED — send_report logs and returns success-ish (skips) rather than
# crashing the loop. A monitoring tool must never die because mail is not set up.

_SMTP_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WATCHMAN_ROOT="${WATCHMAN_ROOT:-$(cd "$_SMTP_LIB_DIR/.." && pwd)}"
SMTP_ENV_FILE="${SMTP_ENV_FILE:-$WATCHMAN_ROOT/.env}"

# Load .env into the environment (only the keys we use). Returns 1 if unreadable.
_smtp_load_env() {
    [[ -r "$SMTP_ENV_FILE" ]] || return 1
    # Read KEY=VALUE lines safely: ignore comments/blank, strip optional quotes.
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        key="${line%%=*}"; val="${line#*=}"
        key="$(printf '%s' "$key" | tr -d '[:space:]')"
        # strip surrounding single/double quotes if present
        val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
        case "$key" in
            SMTP_HOST|SMTP_PORT|SMTP_USER|SMTP_PASS|REPORT_EMAIL)
                printf -v "$key" '%s' "$val"; export "${key?}" ;;
        esac
    done < "$SMTP_ENV_FILE"
    return 0
}

# Most recipients one report goes to. REPORT_EMAIL holds 1..SMTP_MAX_RECIPIENTS
# addresses separated by commas (spaces around the commas allowed).
SMTP_MAX_RECIPIENTS=4

# Parse REPORT_EMAIL into the SMTP_RECIPIENTS array: split on commas, trim each
# entry, drop empty ones, keep only plain addresses (exactly one @; no whitespace,
# CR/LF or other control characters, quotes, angle brackets or commas, so an entry
# can never inject a header), and keep the first SMTP_MAX_RECIPIENTS. Skipped
# entries are named on stderr, once per REPORT_EMAIL value (smtp_send_test and
# send_report both check configuration, so the warning would otherwise repeat).
# Returns 0 if at least one valid address remains.
_smtp_parse_recipients() {
    SMTP_RECIPIENTS=()
    local rest="${REPORT_EMAIL:-}," entry
    local -a invalid=() extra=()
    while [[ "$rest" == *,* ]]; do
        entry="${rest%%,*}"; rest="${rest#*,}"
        entry="${entry#"${entry%%[![:space:]]*}"}"
        entry="${entry%"${entry##*[![:space:]]}"}"
        [[ -z "$entry" ]] && continue
        if [[ "$entry" == *[[:space:][:cntrl:]\"\'\<\>]* \
              || ! "$entry" =~ ^[^@]+@[^@]+$ ]]; then
            invalid+=("$entry")
        elif (( ${#SMTP_RECIPIENTS[@]} >= SMTP_MAX_RECIPIENTS )); then
            extra+=("$entry")
        else
            SMTP_RECIPIENTS+=("$entry")
        fi
    done
    if (( ${#invalid[@]} + ${#extra[@]} )) && [[ "${_SMTP_WARNED_FOR:-}" != "${REPORT_EMAIL:-}" ]]; then
        _SMTP_WARNED_FOR="${REPORT_EMAIL:-}"
        local e
        for e in "${invalid[@]}"; do
            printf 'smtp: REPORT_EMAIL: skipping invalid address %q\n' "$e" >&2
        done
        if (( ${#extra[@]} )); then
            echo "smtp: REPORT_EMAIL: more than $SMTP_MAX_RECIPIENTS addresses — skipping ${extra[*]}" >&2
        fi
    fi
    (( ${#SMTP_RECIPIENTS[@]} > 0 ))
}

# The recipients as one display string, "a, b, c" (for the To: header and messages).
_smtp_recipient_list() {
    local IFS=','
    local joined="${SMTP_RECIPIENTS[*]}"
    printf '%s' "${joined//,/, }"
}

# 0 = configured (host/user/pass present and at least one valid recipient), 1 = not.
smtp_is_configured() {
    _smtp_load_env || return 1
    [[ -n "${SMTP_HOST:-}" && -n "${SMTP_USER:-}" && -n "${SMTP_PASS:-}" ]] || return 1
    _smtp_parse_recipients
}

# send_report SUBJECT [BODY_FILE]
#   Reads BODY_FILE (or stdin if omitted) as the message body and emails it, as ONE
#   message, to every address in REPORT_EMAIL (up to four, comma-separated).
#   Degrades gracefully when unconfigured.
send_report() {
    local subject="$1" body_file="${2:-}"
    if ! smtp_is_configured; then
        echo "smtp: mail unconfigured (.env missing, SMTP_PASS blank, or no valid REPORT_EMAIL) — skipping dispatch." >&2
        return 0   # not an error: the loop continues
    fi
    if ! command -v msmtp >/dev/null 2>&1; then
        echo "smtp: msmtp not installed — skipping dispatch. Install it via the resolver (pkg_install msmtp)." >&2
        return 0
    fi

    local port="${SMTP_PORT:-587}" tls_line="tls on" tls_starttls="tls_starttls on"
    [[ "$port" == "465" ]] && tls_starttls="tls_starttls off"   # implicit TLS

    # System CA bundle via the distro resolver (the path differs per family — the
    # Debian one does not exist on RHEL/macOS). When smtp.sh was sourced standalone
    # (bin/watchman testmail), pull in the resolver rather than duplicating its path
    # list here. No bundle found → omit tls_trust_file and let msmtp's built-in
    # default apply rather than pointing TLS at a missing file.
    # shellcheck source=lib/distro.sh
    declare -F ca_bundle_path >/dev/null || source "$_SMTP_LIB_DIR/distro.sh"
    local trust trust_line=""
    trust="$(ca_bundle_path || true)"
    [[ -n "$trust" ]] && trust_line="tls_trust_file $trust"

    # The whole send runs in a subshell that owns the mode-600 temp config: its EXIT
    # trap (with INT/TERM routed through exit) removes the password-bearing file on
    # success, failure, and interrupt alike — and no trap leaks into the sourcing
    # shell (a RETURN trap set here would re-fire, with cfg unbound, on the next
    # `source` completion in this process).
    local rc=0
    (
        cfg="$(mktemp)" || exit 1
        chmod 600 "$cfg"
        trap 'rm -f "$cfg"' EXIT
        trap 'exit 130' INT TERM
        cat >"$cfg" <<EOF
account watchman
host ${SMTP_HOST}
port ${port}
auth on
user ${SMTP_USER}
password ${SMTP_PASS}
from ${SMTP_USER}
${tls_line}
${tls_starttls}
${trust_line}
account default : watchman
EOF
        {
            printf 'From: %s\n' "$SMTP_USER"
            printf 'To: %s\n' "$(_smtp_recipient_list)"
            printf 'Subject: %s\n' "$subject"
            printf 'Content-Type: text/plain; charset=UTF-8\n\n'
            if [[ -n "$body_file" && -r "$body_file" ]]; then cat "$body_file"; else cat; fi
        } | msmtp --file="$cfg" -- "${SMTP_RECIPIENTS[@]}"
    ) || rc=$?

    if (( rc != 0 )); then
        echo "smtp: msmtp exited $rc — report not delivered." >&2
        return "$rc"
    fi
    echo "smtp: report sent to $(_smtp_recipient_list)" >&2
}

# smtp_send_test — send a fixed test message to prove the .env credentials and the
# msmtp transport actually deliver, end to end. This is the plumbing-verification
# path behind `watchman testmail`, so it does NOT degrade silently the way
# send_report does for the loop: an operator running a test wants a loud, explicit
# result. Unconfigured or msmtp-missing is a FAILURE here (returns non-zero with a
# pointer to the fix), not a quiet skip.
#
# Read-only: it sends one email and writes nothing to the system or the journal.
smtp_send_test() {
    if ! smtp_is_configured; then
        cat >&2 <<EOF
smtp: mail is NOT configured — cannot send a test.
      Fill in $SMTP_ENV_FILE: SMTP_HOST, SMTP_USER, SMTP_PASS, REPORT_EMAIL
      (1 to 4 addresses, comma-separated).
      (Copy .env.example to .env if you have not yet.)
EOF
        return 1
    fi
    if ! command -v msmtp >/dev/null 2>&1; then
        echo "smtp: msmtp is not installed — cannot send a test. Install it (pkg_install msmtp)." >&2
        return 1
    fi

    local host="${HOSTNAME:-$(hostname 2>/dev/null || echo unknown)}"
    local rcpts
    rcpts="$(_smtp_recipient_list)"
    echo "smtp: sending test to ${rcpts} via ${SMTP_HOST}:${SMTP_PORT:-587} ..." >&2

    local body
    body="claude-watchman test email from ${host}.

If you are reading this, SMTP delivery works: .env credentials authenticated
to ${SMTP_HOST} and msmtp delivered to ${rcpts}. No findings are attached —
this is only a transport check.

Reports will arrive here when the loop's delta crosses a notify threshold."

    if printf '%s\n' "$body" | send_report "claude-watchman: test email from ${host}"; then
        echo "smtp: test sent — check the inbox of ${rcpts} (and spam folder)." >&2
        return 0
    fi
    echo "smtp: test FAILED to send (see the msmtp error above)." >&2
    return 1
}
