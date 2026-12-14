#!/usr/bin/env bash
# install-acme-http01.sh — install the oh-my-acme HTTP-01 challenge endpoint.
#
# Usage:
#   install-acme-http01.sh <public-ip>
#
# Installs a standalone nginx server block that answers
#   http://<public-ip>/.well-known/acme-challenge/<token>
# from /var/lib/oh-my-acme/http01 and returns 404 for every other path whose
# Host is that IP. Use this on hosts where the bare IP does not serve content.
#
# If the host already serves content on the bare IP, merge
# nginx/acme-http01-location.conf into that server block instead; this script
# prints a warning when an existing :80 default_server is detected.
#
# Requires the agent config http01_webroot=/var/lib/oh-my-acme/http01 (see
# README.md). Idempotent; replaces the managed file after backup.
set -euo pipefail

PROG=${0##*/}
AGENT_CONFIG=/opt/oh-my-acme-agent/config.json
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TEMPLATE="$HERE/nginx/acme-http01-site.conf.template"
MANAGED=acme-http01.conf

# Webroot precedence: explicit WEBROOT env > agent config http01_webroot > default.
WEBROOT=${WEBROOT:-}
if [[ -z $WEBROOT && -f $AGENT_CONFIG ]] && command -v python3 >/dev/null; then
    WEBROOT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("http01_webroot",""))' "$AGENT_CONFIG" 2>/dev/null || true)
fi
WEBROOT=${WEBROOT:-/var/lib/oh-my-acme/http01}

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }
note() { printf '%s: %s\n' "$PROG" "$*"; }

usage() {
    cat >&2 <<EOF
Usage: $PROG <public-ip>

Installs an nginx HTTP-01 drop-in for the given IPv4 address.
Prepare the agent first (see README.md):
  install -d -o root -g root -m 0755 $WEBROOT
  add "http01_webroot": "$WEBROOT" to $AGENT_CONFIG
  systemctl restart oh-my-acme-agent

Environment:
  WEBROOT=/path   agent webroot; default: agent config http01_webroot,
                  else /var/lib/oh-my-acme/http01
EOF
    exit 64
}

[[ $EUID -eq 0 ]] || die "run as root"
[[ $# -eq 1 ]] && [[ $1 != -* ]] || usage
SERVER_IP=$1
[[ $SERVER_IP =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "expected an IPv4 address, got '$SERVER_IP'"
command -v nginx >/dev/null || die "nginx not found"
[[ -f $TEMPLATE ]] || die "template not found: $TEMPLATE"
[[ $WEBROOT == /* ]] || die "webroot must be an absolute path, got '$WEBROOT'"
[[ $WEBROOT != */ && $WEBROOT != *//* ]] || die "webroot must not have trailing or double slashes: '$WEBROOT'"
[[ $WEBROOT != */../* && $WEBROOT != */.. ]] || die "webroot must not contain '..': '$WEBROOT'"
[[ -L $WEBROOT ]] && die "webroot must not be a symlink: '$WEBROOT'"

if [[ -f $AGENT_CONFIG ]] && ! grep -q '"http01_webroot"' "$AGENT_CONFIG"; then
    note "WARNING: $AGENT_CONFIG has no http01_webroot; the agent will reject HTTP-01 (409)"
    note "         until it is configured (see README.md)."
fi

# Webroot must exist before nginx serves from it; agent tolerates pre-created
# plain directories (0755 root:root, no symlinks).
install -d -o root -g root -m 0755 "$WEBROOT"
chmod 0755 "$WEBROOT"
install -d -o root -g root -m 0755 "$WEBROOT/.well-known/acme-challenge"
chmod 0755 "$WEBROOT/.well-known" "$WEBROOT/.well-known/acme-challenge"

# Follow the layout this nginx actually includes.
if grep -Eqs '^[[:space:]]*include[[:space:]]+.*sites-enabled' /etc/nginx/nginx.conf; then
    TARGET=/etc/nginx/sites-available/$MANAGED
    LINK=/etc/nginx/sites-enabled/$MANAGED
else
    TARGET=/etc/nginx/conf.d/$MANAGED
    LINK=
fi

TS=$(date -u +%Y%m%dT%H%M%SZ)
BK=/var/backups/acme-http01-nginx-$TS
mkdir -p "$BK"
[[ -e $TARGET ]] && cp -a "$TARGET" "$BK/target.before"
[[ -n $LINK && -L $LINK ]] && cp -a "$LINK" "$BK/link.before"

rollback() {
    if [[ -e $BK/target.before ]]; then
        cp -a "$BK/target.before" "$TARGET"
    else
        rm -f "$TARGET"
    fi
    if [[ -n $LINK ]]; then
        if [[ -e $BK/link.before || -L $BK/link.before ]]; then
            cp -a "$BK/link.before" "$LINK"
        else
            rm -f "$LINK"
        fi
    fi
    nginx -t >/dev/null 2>&1 || true
    systemctl reload nginx >/dev/null 2>&1 || true
}

sed -e "s|__SERVER_IP__|$SERVER_IP|g" -e "s|__WEBROOT__|$WEBROOT|g" "$TEMPLATE" > "$TARGET"
chmod 644 "$TARGET"
[[ -n $LINK ]] && ln -sfn "$TARGET" "$LINK"

if ! nginx -t 2>"$BK/nginx-t.err"; then
    cat "$BK/nginx-t.err" >&2
    rollback
    die "nginx -t failed; configuration rolled back (backup: $BK)"
fi
systemctl reload nginx

# End-to-end local check against the block just installed.
if command -v curl >/dev/null; then
    token="__install_selftest__$(date +%s)__$$"
    challenge="$WEBROOT/.well-known/acme-challenge/$token"
    printf '%s' "$token" > "$challenge"
    chmod 644 "$challenge"
    body=$(curl -fsS -m 5 -H "Host: $SERVER_IP" \
        "http://127.0.0.1/.well-known/acme-challenge/$token" 2>/dev/null || true)
    rm -f "$challenge"
    if [[ $body != "$token" ]]; then
        rollback
        die "self-test failed (Host: $SERVER_IP); configuration rolled back (backup: $BK)"
    fi
    note "self-test OK via http://$SERVER_IP/.well-known/acme-challenge/"
else
    note "curl not found; skipped self-test"
fi

if nginx -T 2>/dev/null | grep -Eq 'listen[^;]*:?80[^;]*default_server'; then
    note "NOTE: an existing :80 default_server was detected."
    note "Requests with Host=$SERVER_IP now resolve to the ACME block and"
    note "non-challenge paths on the bare IP return 404. If the bare IP serves"
    note "content, merge nginx/acme-http01-location.conf into that server block"
    note "and remove this drop-in instead."
fi

note "installed $TARGET${LINK:+ ($LINK)}"
note "webroot $WEBROOT"
note "backup  $BK"
