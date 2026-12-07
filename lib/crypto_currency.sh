#!/usr/bin/env bash
# lib/crypto_currency.sh — is the host's CRYPTOGRAPHY current?
#
# security_currency asks whether the defenses are kept up to date; this asks the same
# question of the keys and algorithms: weak host keys, weak login keys, weak certificate
# and DKIM keys, SHA-1 signatures, and whether the post-quantum key exchange the build
# already supports is actually in use. It asks the HOST what it supports (ssh -Q kex,
# sshd -T, openssl list -tls-groups, nginx -V) instead of a distro version table, so the answer is
# right on any family, panel or custom build.
#
# Why this is its own check and not something CrowdSec covers: breaking a weak key needs
# only the PUBLIC key (one handshake, a CT log, a DNS lookup), and harvest-now-decrypt-later
# is passive capture of today's traffic. Neither sends anything a blocker can see.
# CrowdSec mitigates password guessing, which is why it lowers sshd_password_auth only.
#
# Never flagged: RSA-2048 and larger, Ed25519, ECDSA.
#
# > PRIME DIRECTIVE. crypto_currency is READ-ONLY: it reads PUBLIC keys and effective
# > configuration and emits finding-candidates. It never reads a private key, never prints
# > key material or authorized_keys comments, never rotates a key, never edits a config.
# > Every finding is detect-and-propose; the operator applies it via `watchman fix`.

# Emit one finding-candidate the skill journals:
#   category \t severity \t risk_tier \t check_id \t target \t title \t detail \t remediation
_cc_emit() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@"; }

# Weak key test on "<bits> <TYPE>" as ssh-keygen -l / openssl report them.
# DSA at any size; RSA under 2048. Everything else (Ed25519, ECDSA, RSA-2048+) passes.
# A certificate (RSA-CERT, DSA-CERT) is judged by the key it certifies.
_cc_key_weak() {
    local bits="$1" type="${2^^}"
    type="${type%-CERT}"
    case "$type" in
        DSA|SSH-DSS) return 0 ;;
        RSA|SSH-RSA) [[ "$bits" =~ ^[0-9]+$ ]] && (( bits < 2048 )) ;;
        *) return 1 ;;
    esac
}

# One field of `sshd -T` (lowercase key), empty when sshd -T is unavailable.
_cc_sshd_field() { awk -v k="$1" '$1==k {sub(/^[^ ]+ /, ""); print; exit}' <<< "$_CC_SSHD_T"; }

# True when the comma list $1 contains any of the remaining arguments.
_cc_list_has() {
    local list=",$1," a; shift
    for a in "$@"; do [[ "$list" == *",$a,"* ]] && return 0; done
    return 1
}

# Key bits and type from `openssl x509|pkey -text` output on stdin: "<bits> <RSA|DSA|EC|…>".
# x509 names the algorithm; a bare `pkey -pubin -text` does not, so its field labels
# (Modulus = RSA, P = DSA, ASN1 OID = EC) stand in.
_cc_pubkey_info() {
    awk '/Public Key Algorithm:/ && !alg { alg=tolower($NF) }
         /^Modulus:/ && !alg { alg="rsa" }
         /^P:/ && !alg { alg="dsa" }
         /^ASN1 OID:/ && !alg { alg="ec" }
         /Public-Key: \(/ && !bits { b=$0; sub(/.*\(/, "", b); sub(/ bit.*/, "", b); bits=b }
         END { t="OTHER"
               if (alg ~ /rsa/) t="RSA"; else if (alg ~ /dsa/ && alg !~ /ecdsa/) t="DSA"
               else if (alg ~ /ec/) t="EC"
               print (bits ? bits : 0) " " t }'
}

# sshd_config lines that turn password logins back on inside a Match block, which
# `sshd -T` without -C never evaluates. Walks the main file, its Include targets
# (relative paths resolve against its directory) and <dir>/sshd_config.d/*.conf, once
# each. A Match ends at the next Match or the end of its file; an Include inside a
# Match carries that Match into the included file. Prints "file:line \t Match … \t directive".
_cc_sshd_match_pw() {
    local main="${CC_SSHD_CONFIG:-/etc/ssh/sshd_config}" f
    local -A walked=()
    _cc_smp_file() {
        local file="$1" ctx="$2" depth="$3" kind loc arg ctx_out inc f
        [[ -f "$file" && -r "$file" && -z "${walked[$file]:-}" ]] && (( depth < 8 )) || return 0
        walked[$file]=1
        while IFS=$'\t' read -r kind loc arg ctx_out; do
            case "$kind" in
                hit) printf '%s\t%s\t%s\n' "$loc" "$ctx_out" "$arg" ;;
                inc) for inc in $arg; do
                         [[ "$inc" == /* ]] || inc="${main%/*}/$inc"
                         for f in $inc; do _cc_smp_file "$f" "$ctx_out" $(( depth + 1 )); done
                     done ;;
            esac
        done < <(awk -v ctx="$ctx" -v fn="$file" '
            { line = $0; sub(/^[ \t]+/, "", line); sub(/[ \t]+#.*$/, "", line) }
            line == "" || line ~ /^#/ { next }
            { key = tolower(line); sub(/[ \t=].*/, "", key)
              val = line; sub(/^[^ \t=]+[ \t=]+/, "", val) }
            key == "match" { ctx = "Match " val; next }
            key == "include" { print "inc\t-\t" val "\t" ctx; next }
            ctx != "" && (key == "passwordauthentication" || key == "kbdinteractiveauthentication" \
                          || key == "challengeresponseauthentication") && tolower(val) == "yes" {
                print "hit\t" fn ":" NR "\t" key "=yes\t" ctx }' "$file" 2>/dev/null)
    }
    _cc_smp_file "$main" "" 0
    for f in "${main%/*}"/sshd_config.d/*.conf; do _cc_smp_file "$f" "" 0; done
    return 0
}

# "<major>.<minor>…" is OpenSSL 3.5 or later (the first with X25519MLKEM768).
_cc_ossl_has_pq() {
    local maj min
    IFS=. read -r maj min _ <<< "$1"
    [[ "$maj" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ ]] && (( maj > 3 || (maj == 3 && min >= 5) ))
}

# The OpenSSL version a web server binary reports in `-V` (stderr): the "running with"
# version when it names one, else the "built with" one. Empty when the binary names none.
_cc_bin_openssl() {
    local out
    out="$("$1" -V 2>&1 || true)"
    { grep -oE 'running with OpenSSL [0-9]+\.[0-9]+[0-9a-z.]*' <<< "$out" \
      || grep -oE 'built with OpenSSL [0-9]+\.[0-9]+[0-9a-z.]*' <<< "$out" || true; } \
      | head -1 | awk '{print $NF}'
}

# Scan everything and emit records (no output = the cryptography looks current).
cryptocur_scan() {
    local prof fam f line bits type
    prof="$(watchman_profile)"
    fam="$(watchman_family)"

    # Effective sshd config, once. Empty when sshd is absent or cannot start (no host
    # keys, broken config): then the sshd checks have nothing to judge and are skipped.
    _CC_SSHD_T=""
    command -v sshd >/dev/null 2>&1 && _CC_SSHD_T="$(sshd -T 2>/dev/null || true)"

    # 1. Host keys. Only the .pub halves are read.
    for f in /etc/ssh/ssh_host_*_key.pub; do
        [[ -f "$f" ]] || continue
        read -r bits type < <(ssh-keygen -lf "$f" 2>/dev/null | awk '{t=$NF; gsub(/[()]/, "", t); print $1, t}') || true
        [[ -n "${bits:-}" ]] || continue
        if _cc_key_weak "$bits" "$type"; then
            _cc_emit security high manual sshd_weak_hostkey "$f" \
                "Weak SSH host key ($type-$bits)" \
                "$f is $type-$bits. Its strength rests on the public key alone, which every client that connects receives, so it can be attacked offline. Rotating it changes the host fingerprint and every client's known_hosts entry, so plan the rollout." \
                "Generate an Ed25519 (or RSA-3072) host key, add its HostKey line, publish the new fingerprint to users, then retire $f. Test with 'sshd -t' before reloading."
        fi
    done

    if [[ -n "$_CC_SSHD_T" && "$prof" == server ]]; then
        # 2. Password logins. CrowdSec or fail2ban guarding sshd lowers this: they stop
        # password guessing, which is the risk here. sshd -T without -C skips Match blocks,
        # so a Match that turns passwords back on is read from the config files.
        local pa kb mloc mctx mdir mwhy=""
        pa="$(_cc_sshd_field passwordauthentication)"
        kb="$(_cc_sshd_field kbdinteractiveauthentication)"
        while IFS=$'\t' read -r mloc mctx mdir; do
            mwhy+=" $mdir under '$mctx' at $mloc."
        done < <(_cc_sshd_match_pw)
        if [[ "$pa" == yes || "$kb" == yes || -n "$mwhy" ]]; then
            local sev=medium guard=""
            if command -v cscli >/dev/null 2>&1 \
               && cscli scenarios list -o raw 2>/dev/null | grep -qiE 'ssh-(bf|slow-bf)'; then
                guard="A CrowdSec sshd scenario"
            elif command -v fail2ban-client >/dev/null 2>&1 \
               && fail2ban-client status 2>/dev/null | grep -qiE 'jail list:.*\bsshd\b'; then
                guard="A fail2ban sshd jail"
            fi
            [[ -n "$guard" ]] && sev=low
            _cc_emit security "$sev" review sshd_password_auth sshd \
                "SSH accepts password logins" \
                "sshd -T reports passwordauthentication=$pa, kbdinteractiveauthentication=$kb.$([[ -n "$mwhy" ]] && printf ' A Match block turns password login back on for the connections it matches:%s' "$mwhy") Passwords can be guessed online; keys cannot.$([[ -n "$guard" ]] && printf ' %s is active, which limits guessing, so this is lowered to low.' "$guard")" \
                "Once every account that logs in has a key, set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no' in sshd_config and remove any 'yes' override inside a Match block, run 'sshd -t', then reload sshd. Keep a second session open while testing."
        fi

        # 3. SHA-1 / DSA signature algorithms still accepted.
        local legacy=() fld a
        for fld in hostkeyalgorithms pubkeyacceptedalgorithms; do
            for a in ssh-rsa ssh-dss ssh-rsa-cert-v01@openssh.com ssh-dss-cert-v01@openssh.com; do
                _cc_list_has "$(_cc_sshd_field "$fld")" "$a" && legacy+=("$fld:$a")
            done
        done
        if (( ${#legacy[@]} )); then
            _cc_emit security medium review sshd_legacy_sigs sshd \
                "SSH still accepts SHA-1 or DSA signatures" \
                "Effective sshd config enables ${legacy[*]}. ssh-rsa signs with SHA-1 and ssh-dss is DSA; both were removed from OpenSSH's defaults and are only present because a config line adds them back." \
                "Remove ssh-rsa / ssh-dss from HostKeyAlgorithms and PubkeyAcceptedAlgorithms (or drop the override to use the defaults), run 'sshd -t', then reload sshd."
        fi
    fi

    # 4. Post-quantum key exchange (both profiles).
    if [[ -n "$_CC_SSHD_T" ]]; then
        local supported kex
        supported="$(ssh -Q kex 2>/dev/null | paste -sd, - || true)"
        kex="$(_cc_sshd_field kexalgorithms)"
        local pq=(mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com)
        if _cc_list_has "$supported" "${pq[@]}"; then
            if ! _cc_list_has "$kex" "${pq[@]}"; then
                _cc_emit security low review sshd_no_pq_kex sshd \
                    "SSH is not using the post-quantum key exchange it supports" \
                    "This OpenSSH build supports a hybrid post-quantum key exchange, but the effective KexAlgorithms ($kex) leaves it out, so sessions recorded today could be decrypted later by a quantum computer. A KexAlgorithms line in sshd_config pins the older list." \
                    "Remove the KexAlgorithms pin from sshd_config (the defaults include mlkem768x25519-sha256), run 'sshd -t', then reload sshd."
            fi
        else
            _cc_emit security info manual sshd_no_pq_kex sshd \
                "This OpenSSH build has no post-quantum key exchange" \
                "ssh -Q kex lists neither mlkem768x25519-sha256 nor sntrup761x25519-sha512. sntrup761x25519-sha512 is available from OpenSSH 9.0 and mlkem768x25519-sha256 from 9.9." \
                "Upgrade OpenSSH through the distribution when it ships 9.0 or later."
        fi
    fi

    # 5. Login keys in authorized_keys. Parsed here; only user, type, bits and a count
    # leave this function, never key text or comments.
    local akpat="" user home shell p
    local -A weak=()
    [[ -n "$_CC_SSHD_T" ]] && akpat="$(_cc_sshd_field authorizedkeysfile)"
    [[ -n "$akpat" && "$akpat" != none ]] || akpat=".ssh/authorized_keys .ssh/authorized_keys2"
    while IFS=$'\t' read -r user home shell; do
        [[ -n "$user" && -d "$home" ]] || continue
        weak=()
        for p in $akpat; do
            p="${p//%h/$home}"; p="${p//%u/$user}"; p="${p//%%/%}"
            [[ "$p" == /* ]] || p="$home/$p"
            [[ -f "$p" ]] || continue
            while read -r bits type; do
                _cc_key_weak "$bits" "$type" && weak["$type-$bits"]=$(( ${weak["$type-$bits"]:-0} + 1 ))
            done < <(ssh-keygen -lf "$p" 2>/dev/null | awk '{t=$NF; gsub(/[()]/, "", t); print $1, t}')
        done
        if (( ${#weak[@]} )); then
            local k summary=""
            for k in "${!weak[@]}"; do summary+="${summary:+, }${weak[$k]} x $k"; done
            _cc_emit security high manual user_weak_authkey "$user" \
                "$user can log in with a weak SSH key" \
                "authorized_keys for $user accepts: $summary. A key this weak can be broken from the public half, and the public half is not secret." \
                "Have $user generate an Ed25519 key (ssh-keygen -t ed25519), add it, confirm it works, then remove the weak entry from authorized_keys."
        fi
    done < <(shellhist_login_users)

    [[ "$prof" == server ]] || return 0

    # 6. TLS certificate keys and signatures. Public certificates only: a cPanel
    # 'combined' file also holds the private key, so its 'certificates' sibling is read.
    local -A seen=()
    local srv loc cert c info
    while IFS=$'\t' read -r srv loc cert; do
        cert="${cert%\"}"; cert="${cert#\"}"
        printf '%s\n' "$cert"
    done < <(webserver_directive ssl_certificate SSLCertificateFile) \
      | { cat; ls -1 /var/cpanel/ssl/apache_tls/*/certificates /home/*/var/*/ssl/*.crt 2>/dev/null || true; } \
      | while IFS= read -r cert; do
            [[ "$cert" == /* && "$cert" != *'$'* ]] || continue
            [[ "$cert" == */combined && -f "${cert%/combined}/certificates" ]] && cert="${cert%/combined}/certificates"
            [[ -f "$cert" ]] || continue
            c="$(realpath -e -- "$cert" 2>/dev/null || printf '%s' "$cert")"
            [[ -z "${seen[$c]:-}" ]] || continue
            seen[$c]=1
            info="$(openssl x509 -in "$c" -noout -text 2>/dev/null || true)"
            [[ -n "$info" ]] || continue
            read -r bits type < <(_cc_pubkey_info <<< "$info") || true
            if _cc_key_weak "$bits" "$type"; then
                _cc_emit security high manual tls_weak_cert_key "$c" \
                    "TLS certificate uses a weak $type-$bits key" \
                    "$c carries a $type-$bits public key. Anyone can fetch it from one handshake or the CT logs and attack it offline." \
                    "Reissue the certificate with an RSA-2048+ or ECDSA P-256 key, install it, test with 'nginx -t' / 'apachectl -t', then reload."
            fi
            if grep -m1 -E 'Signature Algorithm:' <<< "$info" | grep -qiE 'sha1With|dsaWithSHA1|ecdsa-with-SHA1'; then
                _cc_emit security medium manual tls_weak_cert_key "$c:sha1" \
                    "TLS certificate is signed with SHA-1" \
                    "$c has a SHA-1 signature, which browsers reject and which can be forged with a chosen-prefix collision." \
                    "Reissue the certificate (any current CA signs with SHA-256), install it, test the config, then reload."
            fi
        done

    # 7. Post-quantum TLS key exchange. Only a classical-only PIN is a finding: the
    # OpenSSL defaults already include the hybrid group where OpenSSL supports it.
    # nginx and apache can be linked against their own OpenSSL (cPanel ea-nginx, nginx.org
    # packages, static builds), so the version their -V reports decides when it differs
    # from the system openssl or there is none; otherwise the system openssl is asked.
    local sys_pq=no sys_ver="" groups s b v pins cdn
    local -A pq_of=() pq_src=()
    if command -v openssl >/dev/null 2>&1; then
        sys_ver="$(openssl version 2>/dev/null | awk '$1 == "OpenSSL" {print $2}' || true)"
        groups="$(openssl list -tls-groups 2>/dev/null | tr ':' '\n' || true)"
        groups+=$'\n'"$(openssl list -kem-algorithms 2>/dev/null || true)"
        grep -qE '^[[:space:]]*X25519MLKEM768([[:space:]]+@.*)?$' <<< "$groups" && sys_pq=yes
    fi
    for s in nginx apache; do
        case "$s" in
            nginx)  b="$(command -v nginx || true)" ;;
            apache) b="$(command -v apachectl || command -v apache2ctl || command -v httpd || true)" ;;
        esac
        v=""
        [[ -n "$b" ]] && v="$(_cc_bin_openssl "$b")"
        if [[ -n "$v" && "$v" != "$sys_ver" ]]; then
            pq_of[$s]=no
            _cc_ossl_has_pq "$v" && pq_of[$s]=yes
            pq_src[$s]="decided from '${b##*/} -V', which reports OpenSSL $v${sys_ver:+ while the system openssl is $sys_ver}"
        else
            pq_of[$s]=$sys_pq
            pq_src[$s]="decided from 'openssl list -tls-groups' / '-kem-algorithms'${v:+, the same OpenSSL $v that '${b##*/} -V' reports}"
        fi
    done
    pins="$( { webserver_directive ssl_ecdh_curve -
               webserver_directive - SSLOpenSSLConfCmd | awk -F'\t' 'tolower($3) ~ /^(curves|groups)[ \t]/'; } \
             | awk -F'\t' '{v=tolower($3); if (v ~ /mlkem/ || v == "auto") next; print}' || true)"
    cdn="$(sectools_cdn_realip_ranges 2>/dev/null | head -1 || true)"
    local note=""
    [[ -n "$cdn" ]] && note=" set_real_ip_from is configured, so this site looks CDN-fronted: visitors reach the CDN edge first and get post-quantum key exchange there if the CDN offers it; this pin affects only the CDN-to-origin hop."
    if [[ -n "$pins" ]]; then
        while IFS=$'\t' read -r srv loc line; do
            if [[ "${pq_of[$srv]:-$sys_pq}" == yes ]]; then
                _cc_emit security low review tls_no_pq_group "$loc" \
                    "Web server pins classical-only TLS key exchange" \
                    "$loc pins '$line', which leaves out X25519MLKEM768 although the OpenSSL $srv uses supports it (${pq_src[$srv]:-decided from 'openssl list -tls-groups'}).$note" \
                    "Remove the pin (or put X25519MLKEM768 first in it), test with 'nginx -t' / 'apachectl -t', then reload. Only add X25519MLKEM768 where the web server's own OpenSSL is 3.5 or later ('nginx -V', else 'openssl list -tls-groups'): pinning it on an older OpenSSL stops nginx starting."
            else
                _cc_emit security info manual tls_no_pq_group "$loc" \
                    "OpenSSL here has no post-quantum TLS group" \
                    "$loc pins '$line', and the OpenSSL $srv uses does not offer X25519MLKEM768 (added in OpenSSL 3.5), so no TLS key exchange here is post-quantum (${pq_src[$srv]:-decided from 'openssl list -tls-groups'}).$note" \
                    "Upgrade the OpenSSL $srv uses to 3.5 or later (the distribution's, or the web server package's own build), then remove the pin."
            fi
        done <<< "$pins"
    else
        local lacking=""
        while IFS= read -r s; do
            [[ "${pq_of[$s]:-$sys_pq}" == no ]] && lacking+=" $s: no X25519MLKEM768, ${pq_src[$s]:-decided from 'openssl list -tls-groups'}."
        done < <(webserver_directive ssl_certificate SSLCertificateFile | cut -f1 | sort -u)
        if [[ -n "$lacking" ]]; then
            _cc_emit security info manual tls_no_pq_group openssl \
                "OpenSSL here has no post-quantum TLS group" \
                "This host serves TLS, but the OpenSSL behind it does not offer X25519MLKEM768 (added in OpenSSL 3.5).$lacking$note" \
                "Upgrade the OpenSSL the web server uses to 3.5 or later (the distribution's, or the web server package's own build) when it ships."
        fi
    fi

    # 8. DKIM signing keys, from the PUBLIC key files only. Skipped when nothing here signs mail.
    if command -v opendkim >/dev/null 2>&1 || command -v rspamd >/dev/null 2>&1 \
       || command -v exim >/dev/null 2>&1 || command -v exim4 >/dev/null 2>&1 || [[ -d /var/cpanel/domain_keys ]]; then
        local pub b64
        for pub in /var/cpanel/domain_keys/public/* /etc/opendkim/keys/*.txt /etc/opendkim/keys/*/*.txt \
                   /etc/dkimkeys/*.txt /var/lib/rspamd/dkim/*.pub /etc/exim4/dkim/*.pub /etc/exim/dkim/*.pub; do
            [[ -f "$pub" ]] || continue
            if grep -q 'BEGIN PUBLIC KEY' "$pub" 2>/dev/null; then
                info="$(openssl pkey -pubin -in "$pub" -noout -text 2>/dev/null || true)"
            else
                # DNS TXT form (opendkim-genkey .txt, rspamd .pub): join the quoted pieces, take p=.
                b64="$(tr -d '\n' < "$pub" | { grep -oE '"[^"]*"' || true; } | tr -d '"\n \t' \
                       | { grep -oE '(^|;)p=[A-Za-z0-9+/=]+' || true; } | head -1)"
                b64="${b64#;}"; b64="${b64#p=}"
                [[ -n "$b64" ]] || continue
                info="$(printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$(fold -w64 <<< "$b64")" \
                        | openssl pkey -pubin -noout -text 2>/dev/null || true)"
            fi
            [[ -n "$info" ]] || continue
            read -r bits type < <(_cc_pubkey_info <<< "$info") || true
            if _cc_key_weak "$bits" "$type"; then
                _cc_emit security high review dkim_weak_key "$pub" \
                    "DKIM signing key is $type-$bits" \
                    "$pub is a $type-$bits DKIM key. The public half is published in DNS, so anyone can attack it offline and then sign mail as this domain." \
                    "Generate a 2048-bit key under a NEW selector, publish its TXT record, wait for DNS, switch the signer to it, then remove the old selector's record."
            fi
        done
    fi

    # 9. RHEL-family system crypto policy.
    if [[ "$fam" == rhel ]] && command -v update-crypto-policies >/dev/null 2>&1; then
        local pol; pol="$(update-crypto-policies --show 2>/dev/null || true)"
        if [[ "${pol%%:*}" == LEGACY ]]; then
            _cc_emit security medium review crypto_policy crypto-policy \
                "System crypto policy is LEGACY" \
                "update-crypto-policies reports '$pol'. LEGACY re-enables SHA-1 signatures and short RSA/DH keys for every library on the host (OpenSSL, GnuTLS, NSS, OpenSSH)." \
                "Find what needed LEGACY, then 'update-crypto-policies --set DEFAULT' and restart the affected services. Test SSH and TLS clients first."
        fi
    fi
    return 0
}
