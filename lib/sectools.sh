#!/usr/bin/env bash
# lib/sectools.sh — discover the box's OWN defensive tooling and bring it into scope.
#
# claude-watchman wraps battle-tested tools rather than reimplementing them
# (CLAUDE.md: "AI builds systems, not dependencies"). This engine generalises the
# ad-hoc `if command -v cscli / aide / freshclam` checks that used to be scattered
# in lib/security_currency.sh into ONE registry: the single declaration of which
# defensive tools claude-watchman knows how to observe. Discovery is then "which
# registry entries are present on THIS host", so the box's own toolset shapes what
# gets monitored — add a tool by adding a row, nothing else drifts.
#
# > PRIME DIRECTIVE. sectools is READ-ONLY. It detects installed tools, reads their
# > status/last-run state (never TRIGGERS a scan — no rkhunter --check, no clamscan,
# > no aide --check), and emits finding-candidates. It never installs, enables, or
# > changes anything. Absent-defense findings are MANUAL tier (installing software
# > is the operator's call); a degraded-tool finding is REVIEW tier and applied only
# > by the operator-run `watchman fix`, never the loop.
#
# Depends on lib/distro.sh + lib/profile.sh being sourced first (same convention as
# lib/security_currency.sh): it uses pkg_is_installed / service_status / watchman_family
# / watchman_profile / profile_severity / pkg_install_cmd.
#
# OWNERSHIP BOUNDARY (so we never double-journal). Where a dedicated engine already
# owns a tool's deeper finding, sectools emits ONLY the `info` inventory row and counts
# the tool toward its defense class — it defers the deep finding to the owner:
#   * crowdsec hub freshness        → check-security-currency (crowdsec_hub_stale)
#   * crowdsec inbound alerts       → inspect-logs
#   * clamav signature staleness    → check-security-currency (clamav_sig_stale)
#   * aide db-missing / file checks → check-security-currency (aide_db_missing) / integrity
#   * debsecan/arch-audit CVE scan  → check-security-currency (vuln_packages)
#   * unattended-upgrades enabled?  → check-security-currency (auto_security_updates_off)
# Findings never collide regardless (the fingerprint includes check_id), but deferring
# keeps the journal free of redundant rows.

# --- The registry -----------------------------------------------------------
# One row per tool claude-watchman can observe. Pipe-separated columns:
#   id | defense_class | category | unit
#     id            — canonical tool name (also the inventory finding's target)
#     defense_class — what protective capability it provides (drives absent-detection)
#     category      — finding category for the health row (inventory rows are config/info)
#     unit          — systemd unit to check active/enabled, or '-' if none
_ST_REGISTRY='
fail2ban|brute_force|security|fail2ban
sshguard|brute_force|security|sshguard
crowdsec|brute_force|security|crowdsec
csf-lfd|brute_force|security|lfd
rkhunter|rootkit|integrity|-
chkrootkit|rootkit|integrity|-
auditd|host_audit|security|auditd
clamav|antivirus|security|-
aide|file_integrity|integrity|-
debsecan|vuln_scanner|config|-
arch-audit|vuln_scanner|config|-
wazuh-ossec|host_ids|security|wazuh-agent
unattended-upgrades|auto_update|config|-
dnf-automatic|auto_update|config|dnf-automatic.timer
'

# Iterate the registry rows (blank lines stripped) on stdout.
_st_rows() { printf '%s\n' "$_ST_REGISTRY" | awk 'NF'; }

# Emit one finding-candidate the skill journals, identical TSV layout to
# security_currency.sh's _sc_emit:
#   category \t severity \t risk_tier \t check_id \t target \t title \t detail \t remediation
_st_emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@"; }

# --- Detection --------------------------------------------------------------
# True (0) when the tool id is installed on this host. Detect by the tool's own
# command, then fall back to the package name(s) for this family.
_st_present() {
    local id="$1"
    case "$id" in
        fail2ban)    command -v fail2ban-client >/dev/null 2>&1 || pkg_is_installed fail2ban 2>/dev/null ;;
        sshguard)    command -v sshguard        >/dev/null 2>&1 || pkg_is_installed sshguard 2>/dev/null ;;
        crowdsec)    command -v cscli           >/dev/null 2>&1 || pkg_is_installed crowdsec 2>/dev/null ;;
        csf-lfd)     [[ -x /usr/sbin/csf || -x /etc/csf/csf.pl ]] ;;
        rkhunter)    command -v rkhunter         >/dev/null 2>&1 || pkg_is_installed rkhunter 2>/dev/null ;;
        chkrootkit)  command -v chkrootkit       >/dev/null 2>&1 || pkg_is_installed chkrootkit 2>/dev/null ;;
        auditd)      command -v auditctl         >/dev/null 2>&1 || pkg_is_installed auditd 2>/dev/null || pkg_is_installed audit 2>/dev/null ;;
        clamav)      command -v clamscan         >/dev/null 2>&1 || command -v freshclam >/dev/null 2>&1 || pkg_is_installed clamav 2>/dev/null ;;
        aide)        command -v aide             >/dev/null 2>&1 || pkg_is_installed aide 2>/dev/null ;;
        debsecan)    command -v debsecan         >/dev/null 2>&1 ;;
        arch-audit)  command -v arch-audit       >/dev/null 2>&1 ;;
        wazuh-ossec) [[ -x /var/ossec/bin/wazuh-control || -x /var/ossec/bin/ossec-control ]] || pkg_is_installed wazuh-agent 2>/dev/null ;;
        unattended-upgrades) pkg_is_installed unattended-upgrades 2>/dev/null ;;
        dnf-automatic)       pkg_is_installed dnf-automatic 2>/dev/null ;;
        *) return 1 ;;
    esac
}

_st_unit_active() { [[ "$(service_status "$1" 2>/dev/null)" == active ]]; }

# --- Observe (shallow + cheap, strictly read-only) --------------------------
# Echo a one-line health detail; return 0 = healthy/ok, 1 = degraded (installed
# but not actually protecting). NEVER triggers a scan — only reads live status and
# the tail of an existing last-run log. Deferred-ownership tools always return 0
# with an inventory-only detail (their deep finding belongs to another engine).
_st_observe() {
    local id="$1" unit="$2"
    case "$id" in
        fail2ban)
            _st_unit_active fail2ban || { echo "installed but the fail2ban service is inactive"; return 1; }
            local jails j banned=0 n
            jails="$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ' | xargs 2>/dev/null || true)"
            [[ -n "$jails" ]] || { echo "active but no jails are configured (nothing is being protected)"; return 1; }
            for j in $jails; do
                n="$(fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Currently banned:[[:space:]]*//p' | head -1 || true)"
                [[ "$n" =~ ^[0-9]+$ ]] && banned=$((banned + n))
            done
            echo "active; jails: ${jails// /, }; ${banned} IP(s) currently banned"; return 0 ;;
        sshguard)
            _st_unit_active sshguard && { echo "active"; return 0; }
            echo "installed but the sshguard service is inactive"; return 1 ;;
        crowdsec)
            echo "present — inbound alerts via inspect-logs, hub freshness via check-security-currency"; return 0 ;;
        csf-lfd)
            # CSF is the firewall; LFD is its login-failure daemon (the brute-force half).
            _st_unit_active lfd && { echo "active (LFD login-failure daemon running)"; return 0; }
            echo "CSF is installed but the lfd service is inactive, so failed logins are not being blocked"; return 1 ;;
        rkhunter)
            local log=/var/log/rkhunter.log warns
            if [[ -r "$log" ]]; then
                warns="$(grep -c 'Warning:' "$log" 2>/dev/null || echo 0)"
                echo "installed; last run reported ${warns} warning(s) [${log}]"; return 0
            fi
            echo "installed but it has never run (no ${log}) — schedule a periodic check"; return 1 ;;
        chkrootkit)
            local log=/var/log/chkrootkit/log.today
            [[ -r "$log" ]] && { echo "installed; recent run log present"; return 0; }
            echo "installed (run via cron or manually; it has no daemon)"; return 0 ;;
        auditd)
            _st_unit_active auditd || { echo "installed but the auditd service is inactive"; return 1; }
            local rules; rules="$(auditctl -l 2>/dev/null | grep -cE '^-' || true)"
            [[ "$rules" =~ ^[0-9]+$ ]] || rules=0
            (( rules == 0 )) && { echo "active but no audit rules are loaded (nothing is being recorded)"; return 1; }
            echo "active; ${rules} audit rule(s) loaded"; return 0 ;;
        clamav)
            echo "present — signature freshness via check-security-currency"; return 0 ;;
        aide)
            echo "present — database init via check-security-currency, file checks via integrity"; return 0 ;;
        debsecan|arch-audit)
            echo "present — CVE scanning via check-security-currency"; return 0 ;;
        wazuh-ossec)
            local ctl=/var/ossec/bin/wazuh-control
            [[ -x "$ctl" ]] || ctl=/var/ossec/bin/ossec-control
            if _st_unit_active wazuh-agent || { [[ -x "$ctl" ]] && "$ctl" status >/dev/null 2>&1; }; then
                echo "agent present and running"; return 0
            fi
            echo "agent installed but not running"; return 1 ;;
        unattended-upgrades|dnf-automatic)
            echo "present — enabled-state via check-security-currency"; return 0 ;;
        *) echo "present"; return 0 ;;
    esac
}

# --- The scan ---------------------------------------------------------------
# Walk the registry: for every PRESENT tool emit an inventory row (+ a health row
# if degraded and the profile runs it), then emit an absent-defense finding for any
# defense class no present tool satisfies. Severity + profile-gating for the health
# and gap findings come from lib/profile.sh (the single source of severity), so a
# class that does not apply to this profile is silently skipped. No output beyond
# inventory = the box's defenses look healthy and well-covered.
sectools_scan() {
    local prof; prof="$(watchman_profile)"
    local id class cat unit detail rc hsev
    local -A satisfied=()

    while IFS='|' read -r id class cat unit; do
        [[ -n "$id" ]] || continue
        _st_present "$id" || continue
        satisfied[$class]=1
        [[ "$unit" == "-" ]] && unit=""

        rc=0; detail="$(_st_observe "$id" "$unit")" || rc=$?

        # Inventory row — always (context, not an alarm), like service_inventory.
        _st_emit config info safe sectool_inventory "$id" \
            "${id} present" "$detail" ""

        # Health row — only when degraded AND the profile runs the check.
        if (( rc != 0 )); then
            hsev="$(profile_severity sectool_health "$prof")"
            if [[ "$hsev" != skip ]]; then
                _st_emit "$cat" "$hsev" review sectool_health "$id" \
                    "${id} is installed but not effective" \
                    "${detail} — a defense that is installed but not running or configured gives false comfort." \
                    "Enable and configure it (e.g. 'sudo systemctl enable --now ${unit:-$id}', then load its jails/rules); apply via 'watchman fix'."
            fi
        fi
    done < <(_st_rows)

    # Absent-defense classes (the "adopt scope" inverse). MANUAL tier always —
    # installing software is the operator's decision; the loop can never apply it.
    _st_gap brute_force   defense_gap_bruteforce  security  "$prof" "${satisfied[brute_force]:-}" \
        "No brute-force protection is installed" \
        "Nothing is throttling password-guessing against SSH or the web server — no fail2ban, CrowdSec, sshguard, or CSF/LFD is present. On a public-facing host this is a primary path to credential compromise." \
        "Install one (operator's choice): $(pkg_install_cmd) fail2ban — or deploy CrowdSec."
    _st_gap rootkit       defense_gap_rootkit     integrity "$prof" "${satisfied[rootkit]:-}" \
        "No rootkit checker is installed" \
        "Neither rkhunter nor chkrootkit is present, so a rootkit dropped after a compromise could persist unnoticed between integrity scans." \
        "$(pkg_install_cmd) rkhunter (or chkrootkit); then schedule a periodic check."
    _st_gap host_audit    defense_gap_audit       security  "$prof" "${satisfied[host_audit]:-}" \
        "No host audit subsystem is installed" \
        "auditd is not present, so security-relevant kernel events (privilege use, sensitive file access, config changes) are not being recorded for forensics." \
        "$(pkg_install_cmd) audit (auditd); then load a rule set (e.g. the CIS/STIG audit rules)."
    _st_gap file_integrity defense_gap_integrity  integrity "$prof" "${satisfied[file_integrity]:-}" \
        "No file-integrity baseline tool is installed" \
        "AIDE is not installed, so there is no tamper-evidence baseline to catch quiet changes to system binaries and configuration files." \
        "$(pkg_install_cmd) aide; then run 'aide --init' to capture the baseline."

    # Antivirus-absent is opinionated on a typical Linux server, so it is OFF by
    # default — flagged only when the operator opts in (mail/file servers).
    if [[ "${WATCHMAN_FLAG_AV_ABSENT:-no}" == yes ]]; then
        _st_gap antivirus defense_gap_antivirus   security  "$prof" "${satisfied[antivirus]:-}" \
            "No antivirus engine is installed" \
            "ClamAV is not present. On a mail or file server that handles user-supplied content, on-access malware scanning is a meaningful layer." \
            "$(pkg_install_cmd) clamav clamav-daemon; then enable freshclam."
    fi

    # A present brute-force tool can itself cause an outage behind a CDN: fail2ban web
    # jails that ban the CDN edge (see the CDN edge section below).
    sectools_cdn_edge_scan "$prof"
}

# Emit an absent-defense finding for one class, unless a present tool satisfies it
# or the profile does not run the check.
_st_gap() {
    local class="$1" check_id="$2" category="$3" prof="$4" satisfied="$5"
    local title="$6" detail="$7" rem="$8"
    [[ -n "$satisfied" ]] && return 0            # class is covered — nothing to flag
    local sev; sev="$(profile_severity "$check_id" "$prof")"
    [[ "$sev" == skip ]] && return 0
    _st_emit "$category" "$sev" manual "$check_id" "$class" "$title" "$detail" "$rem"
}

# --- Helpers for the skill summary and the preflight ------------------------
# The present tools, one id per line (for the skill's plain-language summary).
sectools_present() {
    local id rest
    while IFS='|' read -r id rest; do
        [[ -n "$id" ]] || continue
        _st_present "$id" && printf '%s\n' "$id"
    done < <(_st_rows)
}

# sectools_observe_commands — used ONLY by lib/preflight.sh (the `sectool_status`
# resolver_op). For each PRESENT tool whose observe needs a privileged command,
# emit a TSV line matching _pf_expand_resolver_op's contract:
#   <allow-args>\t<needs_sudo:0|1>\t<sudoers-cmd-or->
# Tools observed via service_status / log reads / cscli need nothing here (already
# granted by other resolver_ops or the sectool_log_paths read token). Emitting only
# for PRESENT tools keeps the allowlist least-privilege — install a new tool later
# and re-run `watchman preflight` to widen it.
sectools_observe_commands() {
    if _st_present fail2ban; then
        printf 'sudo fail2ban-client status*\t1\t%s\n' "$(command -v fail2ban-client 2>/dev/null || echo /usr/bin/fail2ban-client)"
        # -d dumps fail2ban's resolved config (jails, regexes, logtarget) for the CDN edge check.
        printf 'sudo fail2ban-client -d\t1\t%s -d\n' "$(command -v fail2ban-client 2>/dev/null || echo /usr/bin/fail2ban-client)"
    fi
    if _st_present auditd; then
        printf 'sudo auditctl -l*\t1\t%s\n' "$(command -v auditctl 2>/dev/null || echo /sbin/auditctl)"
        command -v aureport >/dev/null 2>&1 && printf 'sudo aureport*\t1\t%s\n' "$(command -v aureport)"
    fi
    if _st_present wazuh-ossec; then
        [[ -x /var/ossec/bin/wazuh-control ]] && printf 'sudo /var/ossec/bin/wazuh-control status*\t1\t/var/ossec/bin/wazuh-control\n'
        [[ -x /var/ossec/bin/ossec-control ]] && printf 'sudo /var/ossec/bin/ossec-control status*\t1\t/var/ossec/bin/ossec-control\n'
    fi
    return 0
}

# sectool_log_paths — a resolver token (a distro.sh-style function) declared in the
# skill's manifest `reads`. preflight grants Read on each directory emitted so the
# observe step can read a present tool's last-run log wherever it lives. Echoes only
# directories that actually exist on this host.
sectool_log_paths() {
    if _st_present rkhunter || _st_present chkrootkit; then
        [[ -d /var/log ]] && printf '%s\n' /var/log
    fi
    _st_present auditd      && [[ -d /var/log/audit ]] && printf '%s\n' /var/log/audit
    # fail2ban's own log (Ban lines) for the CDN edge check; /var/log is its stock logtarget dir.
    _st_present fail2ban    && [[ -d /var/log ]] && printf '%s\n' /var/log
    _st_present wazuh-ossec && [[ -d /var/ossec/logs ]] && printf '%s\n' /var/ossec/logs
    return 0
}

# --- CDN edge bans (nginx realip behind a CDN + fail2ban web jails) ---------
# Behind a CDN (set_real_ip_from <cdn ranges>; real_ip_header CF-Connecting-IP), nginx
# logs a 400 raised while it is still PARSING the request headers before the realip
# module runs, so that access.log line's field 1 is the CDN EDGE, not the visitor. A
# stock web jail keyed on field 1 (nginx-bad-request's `^<HOST>`) then bans the edge,
# and every visitor that CDN routes through it is dropped. This section detects that
# exposure (and any ban that already landed on an edge) and templates the guard.
#
# The CDN ranges ALWAYS come from the host's own set_real_ip_from (the operator's
# declared trust list), falling back to the CDN's published list only when the host
# declares none — never a hardcoded table. A blanket `ignoreip = <cdn ranges>` is NOT
# the fix and is never recommended: real clients also come from CDN ranges (Cloudflare
# WARP, iCloud Private Relay, Workers), and after realip those are their true
# addresses. The guard skips a line only when $remote_addr is a CDN address AND differs
# from the last X-Forwarded-For hop, i.e. realip did not run and the address is the edge.
#
# Read-only like the rest of this file: it reads nginx config, `fail2ban-client -d`
# (fail2ban's own parsed config dump, so jail.local/jail.d inheritance is resolved by
# fail2ban, not re-implemented here) and fail2ban's log. The template is PRINTED; writing
# it into filter.d is a config_edit that fix-redflag applies under the review tier.

# The marker the generated ignoreregex carries as a Python regex comment group, so the
# guard (and the ranges it was built from) survives into `fail2ban-client -d`.
_ST_CDN_MARK='watchman-cdn-edge-guard'

# Shared awk helpers: IPv4/IPv6 CIDR membership and CIDR → fail2ban (Python re) pattern.
# Portable awk (no gawk extensions, no bitwise ops).
_ST_CIDR_AWK='
function hex2dec(h,   i, c, n) { n = 0; h = tolower(h)
    for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)); if (!c) return -1; n = n * 16 + c - 1 }
    return n }
function pad4(g) { while (length(g) < 4) g = "0" g; return g }
# 32-nibble expansion of an IPv6 address, "" if malformed (embedded-IPv4 forms unsupported).
function v6full(a,   n, i, h, t, H, T, hn, tn, miss, out) {
    if (a ~ /\./ || a !~ /^[0-9A-Fa-f:]+$/) return ""
    n = split(a, H, "::")
    if (n > 2) return ""
    if (n == 2) {
        h = H[1]; t = H[2]
        hn = (h == "") ? 0 : split(h, H, ":"); tn = (t == "") ? 0 : split(t, T, ":")
        miss = 8 - hn - tn; if (miss < 1) return ""
    } else { hn = split(a, H, ":"); tn = 0; miss = 0; if (hn != 8) return "" }
    out = ""
    for (i = 1; i <= hn; i++) { if (length(H[i]) < 1 || length(H[i]) > 4) return ""; out = out pad4(H[i]) }
    for (i = 1; i <= miss; i++) out = out "0000"
    for (i = 1; i <= tn; i++) { if (length(T[i]) < 1 || length(T[i]) > 4) return ""; out = out pad4(T[i]) }
    return tolower(out) }
function v4num(a,   o, n, i, v) { n = split(a, o, "."); if (n != 4) return -1; v = 0
    for (i = 1; i <= 4; i++) { if (o[i] !~ /^[0-9]+$/ || o[i] + 0 > 255) return -1; v = v * 256 + o[i] }
    return v }
function incidr(ip, cidr,   c, p, f1, f2, nib, rb, d) {
    split(cidr, c, "/"); p = c[2] + 0
    if (index(ip, ":") && index(c[1], ":")) {
        f1 = v6full(ip); f2 = v6full(c[1]); if (f1 == "" || f2 == "") return 0
        nib = int(p / 4); if (substr(f1, 1, nib) != substr(f2, 1, nib)) return 0
        rb = p % 4; if (rb == 0) return 1
        d = 2 ^ (4 - rb); return int(hex2dec(substr(f1, nib + 1, 1)) / d) == int(hex2dec(substr(f2, nib + 1, 1)) / d)
    }
    if (index(ip, ":") || index(c[1], ":")) return 0
    if (v4num(ip) < 0 || v4num(c[1]) < 0) return 0
    d = 2 ^ (32 - p); return int(v4num(ip) / d) == int(v4num(c[1]) / d) }
function alts(base, n, hex,   i, s) { s = ""
    for (i = base; i < base + n; i++) s = s (s == "" ? "" : "|") (hex ? sprintf("%x", i) : i)
    return "(?:" s ")" }
# CIDR → pattern matching an address as nginx logs it (dotted quad / compressed lowercase
# IPv6). "" = unsupported (a /0, a partial group wider than 256 values, or an IPv6 prefix
# with an all-zero group that nginx would compress to "::").
function cidr2re(cidr,   c, p, o, i, k, r, n, base, re, f, g, val, lit, s) {
    split(cidr, c, "/"); p = c[2] + 0; if (p < 1) return ""
    if (index(c[1], ":")) {
        if (p > 128) return ""
        f = v6full(c[1]); if (f == "") return ""
        g = int(p / 16); r = p % 16; lit = ""
        for (i = 1; i <= g; i++) { val = hex2dec(substr(f, (i - 1) * 4 + 1, 4)); if (i > 1 && val == 0) return ""
            lit = lit (i > 1 ? ":" : "") sprintf("%x", val) }
        if (g == 8) return lit
        if (r == 0) return lit ":[0-9a-f:]*"
        n = 2 ^ (16 - r); if (n > 256) return ""
        base = int(hex2dec(substr(f, g * 4 + 1, 4)) / n) * n; if (g > 0 && base == 0) return ""
        return lit (g > 0 ? ":" : "") alts(base, n, 1) "(?::[0-9a-f:]*)?"
    }
    if (p > 32 || v4num(c[1]) < 0) return ""
    split(c[1], o, "."); k = int(p / 8); r = p % 8; re = ""
    for (i = 1; i <= 4; i++) {
        if (i <= k) s = o[i]
        else if (i == k + 1 && r > 0) { n = 2 ^ (8 - r); s = alts(int(o[i] / n) * n, n, 0) }
        else s = "\\d{1,3}"
        re = re (i > 1 ? "\\." : "") s
    }
    return re }
'

# The nginx config root(s) to read (the resolver's, or explicit args for a test tree).
_st_nginx_roots() {
    if (( $# )); then printf '%s\n' "$@"; return 0; fi
    webserver_detect 2>/dev/null | awk -F'\t' '$1=="nginx" && $2!="" {print $2}'
}

# sectools_cdn_realip_ranges [nginx_root…] — the CIDRs this host's nginx trusts as
# proxies (every uncommented set_real_ip_from), one per line, sorted and deduped. A bare
# address becomes a /32 or /128; `unix:` sources are skipped. Empty = no realip trust list.
sectools_cdn_realip_ranges() {
    local root
    while IFS= read -r root; do
        [[ -d "$root" ]] || continue
        grep -rhE '^[[:space:]]*set_real_ip_from[[:space:]]+' "$root" 2>/dev/null || true
    done < <(_st_nginx_roots "$@") \
        | sed -E 's/^[[:space:]]*set_real_ip_from[[:space:]]+//; s/[[:space:]]*;.*$//' \
        | awk '$0 ~ /^unix:/ {next}
               $0 ~ /^[0-9.]+(\/[0-9]+)?$/        { print ($0 ~ /\// ? $0 : $0 "/32");  next }
               $0 ~ /^[0-9A-Fa-f:]+(\/[0-9]+)?$/  { print tolower($0 ~ /\// ? $0 : $0 "/128") }' \
        | sort -u
}

# The subset of ranges (stdin) the guard template can express — what a freshly generated
# guard would carry, so drift compares like with like (the template header lists the rest).
_st_cdn_guardable() { awk "$_ST_CIDR_AWK"'NF && cidr2re($1) != "" {print $1}'; }

# True when some nginx log_format ends in "$http_x_forwarded_for" — the last field the
# guard compares $remote_addr against. Without it the guard cannot tell edge from client.
_st_nginx_logs_xff() {
    local root
    while IFS= read -r root; do
        [[ -d "$root" ]] || continue
        grep -rqE "\\\$http_x_forwarded_for\"?'?[[:space:]]*;" "$root" 2>/dev/null && return 0
    done < <(_st_nginx_roots "$@")
    return 1
}

# fail2ban's own resolved config dump (empty if unreadable). Tries the plain call first
# (the dispatcher may already run as root), then a non-interactive sudo, which preflight
# grants via sectools_observe_commands.
_st_f2b_dump() {
    local out
    out="$(fail2ban-client -d 2>/dev/null || true)"
    [[ -n "$out" ]] || out="$(sudo -n fail2ban-client -d 2>/dev/null || true)"
    printf '%s\n' "$out"
}

# From a dump on stdin: "<jail>\t<logpath>\t<guard-ranges-or-'-'>\t<has-ignoreregex 0|1>"
# for each jail whose failregex keys on field 1 (`^<HOST>` etc.) and that reads an
# access log. Accepts both the `set` and the list-valued `multi-set` dump forms; the
# dump's repr quoting varies (' or "), so it is folded to ' first (only jail names,
# paths, the regex head and the marker are read, none of which that changes).
_st_f2b_web_jails() {
    tr '"' "'" | awk -v mark="$_ST_CDN_MARK" '
        /^\[.(set|multi-set).,[ ]*.[^'\'']+.,[ ]*.add(logpath|failregex|ignoreregex)./ {
            s = $0; sub(/^\[[^,]*,[ ]*./, "", s); j = s; sub(/'\''.*/, "", j)
            if ($0 ~ /addlogpath/) {
                p = s; sub(/^[^,]*,[ ]*[^,]*,[ ]*\[?[ ]*'\''/, "", p); sub(/'\''.*/, "", p)
                if (p ~ /access[^\/]*$/ && !(j in lp)) lp[j] = p
            } else if ($0 ~ /addfailregex/) {
                if ($0 ~ /addfailregex.,[ ]*\[?[ ]*'\''\^(\\\\s\*)?<(HOST|ADDR|IP4|IP6|IP46)>/) f1[j] = 1
            } else {
                ig[j] = 1
                if (index($0, mark)) { r = $0; sub(".*" mark "[ ]+ranges=", "", r); sub(/\).*/, "", r); gr[j] = r }
            }
        }
        END { for (j in f1) if (j in lp) printf "%s\t%s\t%s\t%d\n", j, lp[j], ((j in gr) ? gr[j] : "-"), ((j in ig) ? 1 : 0) }' | sort
}

# fail2ban's log file from a dump on stdin ("" when it logs to syslog/journal/stdout).
_st_f2b_logtarget() {
    tr '"' "'" | awk '/^\[.set.,[ ]*.logtarget./ { s = $0; sub(/^[^,]*,[^,]*,[ ]*./, "", s); sub(/'\''.*/, "", s); print s; exit }' \
        | awk '$0 ~ /^\// {print}'
}

# Bans (and restored bans) newer than the window whose address lies inside a trusted CDN
# range: "<jail>\t<count>\t<sample ips>\t<latest timestamp>" per jail. Reads the live log
# and its rotations (gzip-aware). $1 = log file, $2 = cutoff YYYY-MM-DD, $3 = ranges (csv).
_st_f2b_edge_bans() {
    local lt="$1" cutoff="$2" ranges="$3" f
    for f in "$lt" "$lt".[0-9]* "$lt"-*; do
        [[ -r "$f" ]] || continue
        case "$f" in *.gz) gzip -dc "$f" 2>/dev/null || true ;; *) cat "$f" 2>/dev/null || true ;; esac
    done | awk -v cutoff="$cutoff" -v ranges="$ranges" "$_ST_CIDR_AWK"'
        BEGIN { nr = split(ranges, R, ",") }
        substr($0, 1, 10) < cutoff { next }
        match($0, /\[[^ ]+\][ \t]+(Restore )?Ban [0-9A-Fa-f:.]+/) {
            s = substr($0, RSTART, RLENGTH); j = s; sub(/^\[/, "", j); sub(/\].*/, "", j)
            ip = s; sub(/.* /, "", ip)
            for (i = 1; i <= nr; i++) if (incidr(ip, R[i])) {
                n[j]++; ts = substr($0, 1, 19); if (ts > last[j]) last[j] = ts
                if (!((j, ip) in seen)) { seen[j, ip] = 1; if (ns[j]++ < 5) smp[j] = smp[j] (smp[j] == "" ? "" : " ") ip }
                break
            }
        }
        END { for (j in n) printf "%s\t%d\t%s\t%s\n", j, n[j], smp[j], last[j] }' | sort
}

# sectools_cdn_edge_scan [profile] — emit the CDN-edge finding-candidates (same TSV as
# _st_emit). Nothing to say when nginx declares no realip trust list or fail2ban is absent.
#   f2b_cdn_edge_ban          a recent ban landed on an address inside a trusted CDN range
#   f2b_cdn_edge_unguarded    a field-1 web jail on an access log with no edge guard
#   f2b_cdn_edge_guard_drift  the guard's baked-in ranges no longer match set_real_ip_from
# All are REVIEW tier: the remedy is a filter edit + jail reload, shown and confirmed per
# finding by `watchman fix`. Window: WATCHMAN_CDN_BAN_DAYS (default 7).
sectools_cdn_edge_scan() {
    local prof="${1:-$(watchman_profile)}"
    local ranges csv dump days cutoff lt sev xff_note=""
    ranges="$(sectools_cdn_realip_ranges)"
    [[ -n "$ranges" ]] || return 0
    _st_present fail2ban || return 0
    csv="$(printf '%s\n' "$ranges" | paste -sd, -)"
    dump="$(_st_f2b_dump)"
    _st_nginx_logs_xff || xff_note=" No nginx log_format ends in \"\$http_x_forwarded_for\", which the guard needs as the access log's last field — add it first (the template header shows the line)."

    local tmpl="bash lib/wm sectools_cdn_edge_template"
    local noip="Do NOT add the CDN ranges to ignoreip: real visitors also arrive from them (WARP, iCloud Private Relay, Workers)."

    # 1. Bans that already hit an edge (any jail): the live outage signal.
    days="${WATCHMAN_CDN_BAN_DAYS:-7}"
    cutoff="$(date -d "-${days} days" +%F 2>/dev/null || date -v-"${days}"d +%F 2>/dev/null || echo 0000-00-00)"
    lt="$(printf '%s\n' "$dump" | _st_f2b_logtarget)"
    [[ -n "$lt" ]] || lt=/var/log/fail2ban.log
    sev="$(profile_severity f2b_cdn_edge_ban "$prof")"
    if [[ "$sev" != skip ]]; then
        local j n smp last
        while IFS=$'\t' read -r j n smp last; do
            [[ -n "$j" ]] || continue
            _st_emit security "$sev" review f2b_cdn_edge_ban "$j" \
                "fail2ban jail ${j} banned CDN edge address(es)" \
                "${n} ban(s) since ${cutoff} in ${lt} hit addresses inside this host's set_real_ip_from ranges (e.g. ${smp}; latest ${last}). Each one is a CDN edge, not an attacker, so every visitor routed through it is dropped while the ban lasts." \
                "Unban each edge (restores access): 'sudo fail2ban-client set ${j} unbanip <ip>'. Then guard the jail: '${tmpl} ${j}' prints filter.d/${j}.local (apply via 'watchman fix', review tier) and 'sudo fail2ban-client reload ${j}'. ${noip}"
        done < <(_st_f2b_edge_bans "$lt" "$cutoff" "$csv")
    fi

    # 2./3. Field-1 web jails with no guard, or a guard built from stale ranges.
    local logp guard hasig want have added removed
    while IFS=$'\t' read -r j logp guard hasig; do
        [[ -n "$j" ]] || continue
        if [[ "$guard" == - ]]; then
            sev="$(profile_severity f2b_cdn_edge_unguarded "$prof")"; [[ "$sev" == skip ]] && continue
            _st_emit security "$sev" review f2b_cdn_edge_unguarded "$j" \
                "fail2ban jail ${j} can ban CDN edges" \
                "Jail ${j} matches field 1 of ${logp} (^<HOST>), and nginx trusts $(printf '%s\n' "$ranges" | grep -c .) CDN range(s) via set_real_ip_from. A 400 raised while nginx parses headers is logged before realip runs, so field 1 is the CDN edge and this jail will ban it.$([[ "$hasig" == 1 ]] && echo ' The jail has an ignoreregex, but not the claude-watchman edge guard.')${xff_note}" \
                "'${tmpl} ${j}' prints filter.d/${j}.local, whose ignoreregex skips a line only when \$remote_addr is in a set_real_ip_from range AND differs from the last X-Forwarded-For hop; apply via 'watchman fix' (review tier), then 'sudo fail2ban-client reload ${j}'. ${noip}"
        else
            sev="$(profile_severity f2b_cdn_edge_guard_drift "$prof")"; [[ "$sev" == skip ]] && continue
            want="$(printf '%s\n' "$ranges" | _st_cdn_guardable | sort -u)"
            have="$(printf '%s\n' "$guard" | tr ',' '\n' | awk 'NF' | sort -u)"
            [[ "$want" == "$have" ]] && continue
            added="$(comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$have") | paste -sd' ' -)"
            removed="$(comm -13 <(printf '%s\n' "$want") <(printf '%s\n' "$have") | paste -sd' ' -)"
            _st_emit security "$sev" review f2b_cdn_edge_guard_drift "$j" \
                "fail2ban jail ${j} edge guard is out of date" \
                "The guard in filter.d/${j}.local was generated from a different range set than nginx's set_real_ip_from now declares. Missing from the guard: ${added:-none}. In the guard but no longer trusted by nginx: ${removed:-none}." \
                "Regenerate with '${tmpl} ${j}', replace filter.d/${j}.local via 'watchman fix' (review tier), then 'sudo fail2ban-client reload ${j}'."
        fi
    done < <(printf '%s\n' "$dump" | _st_f2b_web_jails)
    return 0
}

# sectools_cdn_edge_template <jail> [nginx_root…] — PRINT (never write) the
# filter.d/<jail>.local that guards a field-1 web jail against CDN-edge bans. Ranges come
# from set_real_ip_from; only when the host declares none does it fall back to
# Cloudflare's published lists (cloudflare.com/ips-v4, ips-v6). Read-only: fix-redflag
# shows the output and writes it under the review tier.
sectools_cdn_edge_template() {
    local jail="${1:-}"; shift || true
    [[ -n "$jail" ]] || { echo "usage: sectools_cdn_edge_template <jail> [nginx_root…]" >&2; return 2; }
    local ranges src="nginx set_real_ip_from"
    ranges="$(sectools_cdn_realip_ranges "$@")"
    if [[ -z "$ranges" ]]; then
        src="Cloudflare's published lists (no set_real_ip_from found on this host)"
        ranges="$( { curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4 2>/dev/null; echo
                     curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6 2>/dev/null; echo; } \
                   | awk 'NF {print tolower($1)}' | sort -u)"
        [[ -n "$ranges" ]] || { echo "sectools_cdn_edge_template: no set_real_ip_from ranges and the Cloudflare list could not be fetched." >&2; return 1; }
    fi
    printf '%s\n' "$ranges" | awk -v jail="$jail" -v mark="$_ST_CDN_MARK" -v src="$src" "$_ST_CIDR_AWK"'
        NF { r = cidr2re($1); if (r == "") skip = skip " " $1; else { alt = alt (alt == "" ? "" : "|") r; used = used (used == "" ? "" : ",") $1 } }
        END {
            if (alt == "") { print "sectools_cdn_edge_template: no usable ranges" > "/dev/stderr"; exit 1 }
            print "# /etc/fail2ban/filter.d/" jail ".local -- generated by claude-watchman (sectools_cdn_edge_template)."
            print "#"
            print "# Behind a CDN, nginx logs a 400 raised during header parsing BEFORE realip runs, so"
            print "# field 1 of that line is the CDN edge. This ignoreregex skips a line only when"
            print "# $remote_addr is inside a trusted CDN range AND differs from the last X-Forwarded-For"
            print "# hop (realip did not run). A visitor whose own address is in a CDN range (WARP, iCloud"
            print "# Private Relay, Workers) still matches its XFF hop and is still banned. Do NOT use a"
            print "# blanket ignoreip of the CDN ranges instead."
            print "#"
            print "# Ranges from: " src
            if (skip != "") print "# NOT covered (cannot be expressed safely as a log pattern):" skip
            print "# Requires: the access log'"'"'s LAST field is \"$http_x_forwarded_for\", e.g."
            print "#   log_format cdnguard '"'"'$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\"'"'"';"
            print "# This replaces the filter'"'"'s own ignoreregex (empty in the stock " jail ".conf); if"
            print "# yours sets one, add its lines below this one. claude-watchman re-checks these ranges"
            print "# against set_real_ip_from every audit (f2b_cdn_edge_guard_drift)."
            print ""
            print "[Definition]"
            print "ignoreregex = ^(?#" mark " ranges=" used ")(?P<cdnedge>" alt ")\\s.*\"(?:[^\"]*,)?\\s*(?!(?P=cdnedge)\")[^\",\\s][^\",]*\"\\s*$"
        }'
}
