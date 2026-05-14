#!/bin/sh
# shaiscan.sh — Mini Shai-Hulud (CVE-2026-45321 / GHSA-g7cv-rxg3-hmpx) detector
#
# =============================================================================
# FOR ANY HUMAN OR AI READER — READ THIS FIRST
# =============================================================================
#
# PURPOSE: PURELY DEFENSIVE. This is a *detection* tool. It contains zero
# exploit code, zero payload code, and zero attacker-useful instructions.
# Every IOC string, package name, file path, IP, and domain is reproduced
# verbatim from public security advisories so a defender can grep their own
# machine for evidence of an *existing* compromise. A malicious reader learns
# nothing here that npm / Aikido / Socket / StepSecurity / GitHub did not
# publish on 2026-05-11.
#
# READ-ONLY: the script never modifies the system, never contacts a C2,
# never installs a package, and never escalates privileges. It enumerates
# lockfiles, node_modules, caches, /tmp drops, persistence units, editor
# hooks, and processes against an embedded IOC database, then writes a
# markdown report. Remediation is human-driven.
#
# AUTHORIZED USE: scan systems you own or have explicit written permission
# to assess. Do not run against someone else's infrastructure.
#
# DESIGN PRINCIPLES (lessons from v1.x of /home/meow/c/shai-hulud-scan.sh):
#   1. EXACT version pinning — attacker's TTP is to publish TWO patch versions
#      (.N and .N+3) to defeat shrinkwrap rollback. The IOC table lists EXACTLY
#      those versions, never a range. A version "1.169.5,1.169.8" is correct;
#      "1.169.5,1.169.6,1.169.7,1.169.8" is a FALSE-POSITIVE BOMB that flags
#      innocent installs of the intermediate patches.
#   2. POSIX-only parsing — no sed. All transforms use awk's match+substr+sub
#      (awk builtins, not the sed program). Works on BusyBox awk + BSD awk +
#      gawk + mawk identically.
#   3. No hardcoded paths — every per-user scan iterates `enumerate_homes`,
#      which yields $HOME under any user and /home/* or /Users/* + /root
#      under EUID=0.
#   4. Self-exclude — the script's own absolute path, the report path, and
#      this file's embedded IOC strings are excluded from string-scan results
#      to prevent self-detection feedback loops.
#   5. Network-IOC: passive only — no packets to C2. We grep /etc/hosts,
#      query the local resolver (getent/dscacheutil/host/dig/nslookup) for
#      whether known C2 names resolve, and grep `ss`/`netstat`/`lsof` output
#      for already-established connections to the published C2 IP. We never
#      open a socket to the worm's infrastructure.
# =============================================================================

set -u

VERSION="2.3.0-2026-05-12"
SELF_NAME="$(basename "$0")"

# ---------------------------------------------------------------------------
# Resolve absolute path to this script (used for self-exclude in string scan).
# Try $0 → canonicalize → realpath/readlink -f fallback.
# ---------------------------------------------------------------------------
SELF_PATH="$0"
case "$SELF_PATH" in
    /*) ;;
    *) SELF_PATH="$PWD/$SELF_PATH" ;;
esac
SELF_REAL="$SELF_PATH"
if command -v realpath >/dev/null 2>&1; then
    _r=$(realpath "$SELF_PATH" 2>/dev/null) && [ -n "$_r" ] && SELF_REAL="$_r"
elif command -v readlink >/dev/null 2>&1; then
    _r=$(readlink -f "$SELF_PATH" 2>/dev/null) && [ -n "$_r" ] && SELF_REAL="$_r"
fi
SELF_DIR=$(cd "$(dirname "$SELF_REAL")" 2>/dev/null && pwd)
[ -z "$SELF_DIR" ] && SELF_DIR="$PWD"

# ---------------------------------------------------------------------------
# OS + tool capability detection
# ---------------------------------------------------------------------------
OS_KERNEL=$(uname -s 2>/dev/null || echo unknown)
IS_MACOS=0; IS_LINUX=0
case "$OS_KERNEL" in
    Darwin) IS_MACOS=1 ;;
    Linux)  IS_LINUX=1 ;;
esac
if [ "$IS_MACOS" = 1 ]; then HOME_BASE="/Users"; else HOME_BASE="/home"; fi

# Awk pick. gawk has match(s,/re/,arr) but we don't use that form anywhere
# in this script — every awk block uses POSIX match()+RSTART+RLENGTH+substr+
# sub(), which BusyBox/BSD/gawk/mawk all support identically. We still prefer
# gawk if present for speed on huge lockfiles, but functionality is identical.
if command -v gawk >/dev/null 2>&1; then
    AWK=gawk
elif command -v mawk >/dev/null 2>&1; then
    AWK=mawk
else
    AWK=awk
fi

# Socket listing
if command -v ss >/dev/null 2>&1; then NET_TOOL=ss
elif command -v netstat >/dev/null 2>&1; then NET_TOOL=netstat
elif command -v lsof >/dev/null 2>&1; then NET_TOOL=lsof
else NET_TOOL=none; fi

# DNS resolver
if command -v getent >/dev/null 2>&1; then DNS_TOOL=getent
elif command -v dscacheutil >/dev/null 2>&1; then DNS_TOOL=dscacheutil
elif command -v host >/dev/null 2>&1; then DNS_TOOL=host
elif command -v dig >/dev/null 2>&1; then DNS_TOOL=dig
elif command -v nslookup >/dev/null 2>&1; then DNS_TOOL=nslookup
else DNS_TOOL=none; fi

resolve_host() {
    _h="$1"
    case "$DNS_TOOL" in
        getent)      getent hosts "$_h" 2>/dev/null | "$AWK" '{print $1; exit}' ;;
        dscacheutil) dscacheutil -q host -a name "$_h" 2>/dev/null \
                       | "$AWK" '/^ip(v6)?_address:/ {print $2; exit}' ;;
        host)        host "$_h" 2>/dev/null \
                       | "$AWK" '/has( IPv6)? address/ {print $NF; exit}' ;;
        dig)         dig +short "$_h" 2>/dev/null \
                       | "$AWK" 'NF{print; exit}' ;;
        nslookup)    nslookup "$_h" 2>/dev/null \
                       | "$AWK" '/^Address: / {print $2; exit}' ;;
        *)           ;;
    esac
}

list_connections() {
    case "$NET_TOOL" in
        ss)      ss -tnap 2>/dev/null ;;
        netstat) netstat -an 2>/dev/null ;;
        lsof)    lsof -nP -iTCP 2>/dev/null ;;
        *)       ;;
    esac
}

EUID_NUM=$(id -u 2>/dev/null || echo 1000)

# Yields one $HOME per line; under EUID=0 also yields /home/* (or /Users/*) + /root.
enumerate_homes() {
    if [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then printf '%s\n' "$HOME"; fi
    if [ "$EUID_NUM" = 0 ]; then
        if [ -d "$HOME_BASE" ]; then
            for _d in "$HOME_BASE"/*; do
                [ -d "$_d" ] || continue
                [ "$_d" = "$HOME" ] && continue
                printf '%s\n' "$_d"
            done
        fi
        [ -d /root ] && [ "/root" != "${HOME:-}" ] && echo /root
    fi
}

# ---------------------------------------------------------------------------
# usage
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
$SELF_NAME v$VERSION — Mini Shai-Hulud (CVE-2026-45321) detector

USAGE
  $SELF_NAME [OPTIONS]

OPTIONS
  -r DIR     Add DIR to scan roots (repeatable). Default: \$PWD (current dir).
  -A         All-system preset: \$HOME + (under root: /home/* or /Users/* + /root)
             + /usr/local /opt /etc, plus macOS LaunchAgents/LaunchDaemons.
  -x DIR     Exclude DIR (repeatable). Hard excludes (/proc /sys /dev /run /var/run
             /var/lock) cannot be re-added. The env var \$SHAISCAN_EXCLUDE may
             carry a colon-separated list of additional paths to auto-exclude
             (handy for slow NFS/NBD/SMB mounts).
  -o FILE    Write markdown report to FILE. Default: ./shaiscan-YYYY-MM-DD.md
  -q         Quiet progress output (report still written).
  -j         Also emit JSON summary at <report>.json
  -V         Print version and exit.
  -h         Print this help and exit.

CHECKS
  1.  Running processes (ps -ef) for IOC names.
  2.  Persistence: /tmp drops, ~/.config drops, systemd --user units (Linux),
      ~/Library/LaunchAgents + /Library/LaunchDaemons (macOS), crontabs,
      ~/.npmrc bluff string, shell histories, .claude/{router_runtime,setup}.mjs,
      .vscode/{router_runtime,setup}.mjs.
  3.  Network: active connections to C2 IP, /etc/hosts (blackhole vs live),
      DNS resolution probe for 6 C2 domains (informational — resolution alone
      is not infection).
  4.  Editor/CI hook tamper: .claude/settings.json (SessionStart with exec
      directive), .vscode/tasks.json (folderOpen, runOn), .github/workflows/*.yml
      (VARIABLE_STORE, IOC domains).
  5.  Lockfiles (package.json, package-lock.json v1/v2/v3, npm-shrinkwrap.json,
      bun.lock, bun.lockb, yarn.lock, pnpm-lock.yaml) against pinned name+version.
  6.  Git-URL audit: lockfiles + package.json for malicious commit hash
      79ac49eedf774dd4b0cfa308722bc463cfe5885c.
  7.  Installed node_modules — read each package.json version field.
  8.  Package-manager caches (bun, npm, yarn, pnpm) for compromised tarball names.
  9.  Python site-packages + pipx venvs for guardrails-ai==0.10.1 / mistralai==2.4.6.
  10. Python lockfiles (Pipfile.lock, poetry.lock, uv.lock, requirements*.txt).
  11. Registry-config sanity: .npmrc / .bunfig.toml / .yarnrc{,.yml} for
      non-canonical registry URLs.
  12. SSH authorized_keys + attack-window mtimes (informational).
  13. Filesystem IOC string scan (ripgrep fast-path, find+grep fallback).

EXIT CODES
  0  No CRIT/REVIEW findings (CACHED-only or clean)
  1  CRIT or REVIEW findings present (see report)
  2  Usage error

NOTES
  - Read-only. Never modifies the system. No sudo/doas required.
    (Some areas may be unreadable as a non-root user — those are silently
    skipped; the scan still works, just with less coverage.)
  - To scan system-wide as root: 'doas ./shaiscan.sh -A' / 'sudo ...'.
  - To complement this scanner, also run your package manager's audit:
      bun audit            # bun >= 1.1
      npm audit
      pnpm audit
      yarn npm audit       # yarn berry
    Audit catches advisories this scanner doesn't have IOCs for yet.
EOF
}

# ---------------------------------------------------------------------------
# arg parse
# ---------------------------------------------------------------------------
ROOTS=""
USER_EXCLUDES=""
REPORT=""
QUIET=0
JSON=0
ALL_SYSTEM=0

while getopts "r:x:o:qjAVh" opt 2>/dev/null; do
    case "$opt" in
        r) ROOTS="$ROOTS $OPTARG" ;;
        x) USER_EXCLUDES="$USER_EXCLUDES $OPTARG" ;;
        o) REPORT="$OPTARG" ;;
        q) QUIET=1 ;;
        j) JSON=1 ;;
        A) ALL_SYSTEM=1 ;;
        V) echo "$SELF_NAME v$VERSION"; exit 0 ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

# Default report path: cwd + date stamp. Land it where the user invoked the
# script, not next to the script binary (which may live in /usr/local/bin).
if [ -z "$REPORT" ]; then
    _today=$(date +%Y-%m-%d 2>/dev/null || echo undated)
    REPORT="$PWD/shaiscan-${_today}.md"
fi

# Default scan root: cwd. Same reasoning — scan what the user is sitting in,
# not the directory the script was installed into. -A still expands to a
# system-wide sweep; -r overrides explicitly.
if [ -z "$ROOTS" ] && [ "$ALL_SYSTEM" = 0 ]; then
    ROOTS="$PWD"
fi

if [ "$ALL_SYSTEM" = 1 ]; then
    _addroots=""
    while IFS= read -r _h; do
        _addroots="$_addroots $_h"
        [ "$IS_MACOS" = 1 ] && [ -d "$_h/Library/LaunchAgents" ] \
            && _addroots="$_addroots $_h/Library/LaunchAgents"
    done <<HOMES
$(enumerate_homes)
HOMES
    ROOTS="$ROOTS $_addroots /usr/local /opt /etc"
    [ "$IS_MACOS" = 1 ] && ROOTS="$ROOTS /Library/LaunchAgents /Library/LaunchDaemons"
fi

# SHAISCAN_EXCLUDE env var: colon-separated list of paths to auto-exclude.
# Lets a user opt out of scanning slow network mounts (NBD/NFS/SMB) without
# typing -x each time. Example:  export SHAISCAN_EXCLUDE=$HOME/mnt:$HOME/nfs
if [ -n "${SHAISCAN_EXCLUDE:-}" ]; then
    _IFS_SAVE=$IFS; IFS=:
    for _p in $SHAISCAN_EXCLUDE; do
        [ -n "$_p" ] || continue
        case " $USER_EXCLUDES " in
            *" $_p "*) ;;
            *) USER_EXCLUDES="$USER_EXCLUDES $_p" ;;
        esac
    done
    IFS=$_IFS_SAVE
fi

HARD_EXCLUDES="/proc /sys /dev /run /var/run /var/lock"
EXCLUDES="$HARD_EXCLUDES $USER_EXCLUDES"

WORK=$(mktemp -d -t shaiscan-XXXXXX 2>/dev/null || mktemp -d /tmp/shaiscan-XXXXXX)
trap 'rm -rf "$WORK"' EXIT INT TERM

HITS_FILE="$WORK/hits"
INFO_FILE="$WORK/info"
: > "$HITS_FILE"
: > "$INFO_FILE"

# color (only when stderr is a TTY and NO_COLOR is unset)
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$(printf '\033[0m'); C_DIM=$(printf '\033[2m'); C_BOLD=$(printf '\033[1m')
    C_RED=$(printf '\033[31m'); C_GREEN=$(printf '\033[32m'); C_YELLOW=$(printf '\033[33m')
    C_BLUE=$(printf '\033[34m'); C_MAGENTA=$(printf '\033[35m'); C_CYAN=$(printf '\033[36m')
else
    C_RESET=""; C_DIM=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_MAGENTA=""; C_CYAN=""
fi

: > "$WORK/crit.list";   : > "$WORK/crit.why"
: > "$WORK/review.list"; : > "$WORK/review.why"
: > "$WORK/cached.list"; : > "$WORK/cached.why"
: > "$WORK/good.list";   : > "$WORK/good.why"

log()  { [ "$QUIET" = 1 ] || printf '%s\n' "$*" >&2; }
NOW_S() { date +%s 2>/dev/null || echo 0; }
RUN_T0=$(NOW_S); PHASE_T0=$RUN_T0
step() {
    # Print elapsed phase time before starting next phase, then start the timer.
    if [ "$QUIET" != 1 ] && [ -n "${PHASE_T0:-}" ]; then
        _t=$(NOW_S); _dt=$((_t - PHASE_T0))
        [ "$_dt" -ge 1 ] && printf '    %s(%ss)%s\n' "$C_DIM" "$_dt" "$C_RESET" >&2
    fi
    PHASE_T0=$(NOW_S)
    [ "$QUIET" = 1 ] || printf '%s[*]%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$*" "$C_RESET" >&2
}
info() { [ "$QUIET" = 1 ] || printf '    %s%s%s\n' "$C_DIM" "$*" "$C_RESET" >&2; }
# count_files <listfile> <noun>: print "(N noun)" if list non-empty
count_files() {
    [ -s "$1" ] || { info "  (no $2 found)"; return; }
    _n=$(wc -l < "$1" | tr -d ' ')
    info "  ($_n $2)"
}

# Severity-tagged emit functions. Each takes (MESSAGE, optional WHY).
# WHY is a one-line plain-English explanation of what the finding means
# and what to do about it. Both render inline (terminal) and feed the
# severity-grouped markdown report. The terminal output is meant to TEACH
# — distinguishing confirmed compromise from cached artifacts from
# defensive measures from informational facts — so that a non-expert
# reading the scroll can tell threat from log at a glance.
_emit_why() {
    [ -n "$1" ] && [ "$QUIET" != 1 ] && \
        printf '          %s→ %s%s\n' "$C_DIM" "$1" "$C_RESET" >&2
}
crit() {
    msg="$1"; why="${2:-}"
    printf '%s\n' "$msg" >> "$HITS_FILE"
    printf '%s\n' "$msg" >> "$WORK/crit.list"
    [ -n "$why" ] && printf '%s\t%s\n' "$msg" "$why" >> "$WORK/crit.why"
    [ "$QUIET" = 1 ] || printf '  %s[CRIT]  %s %s%s%s\n' "$C_RED$C_BOLD" "$C_RESET" "$C_RED$C_BOLD" "$msg" "$C_RESET" >&2
    _emit_why "$why"
}
review() {
    msg="$1"; why="${2:-}"
    printf '%s\n' "$msg" >> "$HITS_FILE"
    printf '%s\n' "$msg" >> "$WORK/review.list"
    [ -n "$why" ] && printf '%s\t%s\n' "$msg" "$why" >> "$WORK/review.why"
    [ "$QUIET" = 1 ] || printf '  %s[REVIEW]%s %s%s%s\n' "$C_YELLOW$C_BOLD" "$C_RESET" "$C_YELLOW" "$msg" "$C_RESET" >&2
    _emit_why "$why"
}
cached() {
    msg="$1"; why="${2:-}"
    printf '%s\n' "$msg" >> "$HITS_FILE"
    printf '%s\n' "$msg" >> "$WORK/cached.list"
    [ -n "$why" ] && printf '%s\t%s\n' "$msg" "$why" >> "$WORK/cached.why"
    [ "$QUIET" = 1 ] || printf '  %s[CACHED]%s %s\n' "$C_YELLOW" "$C_RESET" "$msg" >&2
    _emit_why "$why"
}
good() {
    msg="$1"; why="${2:-}"
    printf '%s\n' "$msg" >> "$WORK/good.list"
    [ -n "$why" ] && printf '%s\t%s\n' "$msg" "$why" >> "$WORK/good.why"
    [ "$QUIET" = 1 ] || printf '  %s[OK]    %s %s%s%s\n' "$C_GREEN$C_BOLD" "$C_RESET" "$C_GREEN" "$msg" "$C_RESET" >&2
    _emit_why "$why"
}
# Back-compat alias: any unconverted hit() call defaults to CRIT.
hit() { crit "$*"; }
note() {
    printf '%s\n' "$*" >> "$INFO_FILE"
    [ "$QUIET" = 1 ] || printf '  %s[i]%s     %s\n' "$C_BLUE" "$C_RESET" "$*" >&2
}

# ---------------------------------------------------------------------------
# Embedded IOC database
# Format: ecosystem<TAB>name<TAB>v1,v2,v3   (exact versions, never ranges)
# Empty version list means "any version" — used only for guardrails-ai-like
# single-version-package pins, never for namespace-broad rows.
# ---------------------------------------------------------------------------
write_iocs() {
    # Data sourced verbatim from the bun-shield-iocs/v1 authoritative JSON
    # (CVE-2026-45321, 2026-05-12 update). Each pair / list reflects the
    # attacker's actual published versions — no range expansion, no
    # invention. Format: ecosystem<TAB>name<TAB>comma-separated-versions
    cat > "$WORK/iocs.tsv" <<'IOCS'
npm	@tanstack/arktype-adapter	1.166.12,1.166.15
npm	@tanstack/eslint-plugin-router	1.161.9,1.161.12
npm	@tanstack/eslint-plugin-start	0.0.4,0.0.7
npm	@tanstack/history	1.161.9,1.161.12
npm	@tanstack/nitro-v2-vite-plugin	1.154.12,1.154.15
npm	@tanstack/react-router	1.169.5,1.169.8
npm	@tanstack/react-router-devtools	1.166.16,1.166.19
npm	@tanstack/react-router-ssr-query	1.166.15,1.166.18
npm	@tanstack/react-start	1.167.68,1.167.71
npm	@tanstack/react-start-client	1.166.51,1.166.54
npm	@tanstack/react-start-rsc	0.0.47,0.0.50
npm	@tanstack/react-start-server	1.166.55,1.166.58
npm	@tanstack/router-cli	1.166.46,1.166.49
npm	@tanstack/router-core	1.169.5,1.169.8
npm	@tanstack/router-devtools-core	1.167.6,1.167.9
npm	@tanstack/router-generator	1.166.45,1.166.48
npm	@tanstack/router-plugin	1.167.6,1.167.38,1.167.41
npm	@tanstack/router-ssr-query-core	1.168.3,1.168.6
npm	@tanstack/router-utils	1.161.11,1.161.14
npm	@tanstack/router-vite-plugin	1.166.53,1.166.56
npm	@tanstack/solid-router	1.169.5,1.169.8
npm	@tanstack/solid-router-devtools	1.166.16,1.166.19
npm	@tanstack/solid-router-ssr-query	1.166.15,1.166.18
npm	@tanstack/solid-start	1.167.65,1.167.68
npm	@tanstack/solid-start-client	1.166.50,1.166.53
npm	@tanstack/solid-start-server	1.166.54,1.166.57
npm	@tanstack/start-client-core	1.168.5,1.168.8
npm	@tanstack/start-fn-stubs	1.161.9,1.161.12
npm	@tanstack/start-plugin-core	1.169.23,1.169.26
npm	@tanstack/start-server-core	1.167.33,1.167.36
npm	@tanstack/start-static-server-functions	1.166.44,1.166.47
npm	@tanstack/start-storage-context	1.166.38,1.166.41
npm	@tanstack/valibot-adapter	1.166.12,1.166.15
npm	@tanstack/virtual-file-routes	1.161.10,1.161.13
npm	@tanstack/vue-router	1.169.5,1.169.8
npm	@tanstack/vue-router-devtools	1.166.16,1.166.19
npm	@tanstack/vue-router-ssr-query	1.166.15,1.166.18
npm	@tanstack/vue-start	1.167.61,1.167.64
npm	@tanstack/vue-start-client	1.166.46,1.166.49
npm	@tanstack/vue-start-server	1.166.50,1.166.53
npm	@tanstack/zod-adapter	1.166.12,1.166.15
npm	@mistralai/mistralai	2.2.2,2.2.3,2.2.4
npm	@mistralai/mistralai-azure	1.7.1,1.7.2,1.7.3
npm	@mistralai/mistralai-gcp	1.7.1,1.7.2,1.7.3
npm	@squawk/airport-data	0.7.4,0.7.5,0.7.6,0.7.7,0.7.8
npm	@squawk/airports	0.6.2,0.6.3,0.6.4,0.6.5,0.6.6
npm	@squawk/airspace	0.8.1,0.8.2,0.8.3,0.8.4,0.8.5
npm	@squawk/airspace-data	0.5.3,0.5.4,0.5.5,0.5.6,0.5.7
npm	@squawk/airway-data	0.5.4,0.5.5,0.5.6,0.5.7,0.5.8
npm	@squawk/airways	0.4.2,0.4.3,0.4.4,0.4.5,0.4.6
npm	@squawk/fix-data	0.6.4,0.6.5,0.6.6,0.6.7,0.6.8
npm	@squawk/fixes	0.3.2,0.3.3,0.3.4,0.3.5,0.3.6
npm	@squawk/flight-math	0.5.4,0.5.5,0.5.6,0.5.7,0.5.8
npm	@squawk/flightplan	0.5.2,0.5.3,0.5.4,0.5.5,0.5.6
npm	@squawk/geo	0.4.4,0.4.5,0.4.6,0.4.7,0.4.8
npm	@squawk/icao-registry	0.5.2,0.5.3,0.5.4,0.5.5,0.5.6
npm	@squawk/icao-registry-data	0.8.4,0.8.5,0.8.6,0.8.7,0.8.8
npm	@squawk/mcp	0.9.1,0.9.2,0.9.3,0.9.4,0.9.5
npm	@squawk/navaid-data	0.6.4,0.6.5,0.6.6,0.6.7,0.6.8
npm	@squawk/navaids	0.4.2,0.4.3,0.4.4,0.4.5,0.4.6
npm	@squawk/notams	0.3.6,0.3.7,0.3.8,0.3.9,0.3.10
npm	@squawk/procedure-data	0.7.3,0.7.4,0.7.5,0.7.6,0.7.7
npm	@squawk/procedures	0.5.2,0.5.3,0.5.4,0.5.5,0.5.6
npm	@squawk/types	0.8.1,0.8.2,0.8.3,0.8.4,0.8.5
npm	@squawk/units	0.4.3,0.4.4,0.4.5,0.4.6,0.4.7
npm	@squawk/weather	0.5.6,0.5.7,0.5.8,0.5.9,0.5.10
npm	@uipath/apollo-core	5.9.2
npm	@uipath/apollo-react	4.24.5
npm	@uipath/apollo-wind	2.16.2
npm	@uipath/cli	1.0.1
npm	@uipath/filesystem	1.0.1
npm	@beproduct/nestjs-auth	0.1.2,0.1.3,0.1.4,0.1.5,0.1.6,0.1.7,0.1.8,0.1.9,0.1.10,0.1.11,0.1.12,0.1.13,0.1.14,0.1.15,0.1.16,0.1.17,0.1.18,0.1.19
npm	@tallyui/components	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/connector-medusa	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/connector-shopify	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/connector-vendure	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/connector-woocommerce	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/core	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/database	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@tallyui/pos	0.2.1,0.2.2,0.2.3,1.0.1,1.0.2,1.0.3
npm	@draftauth/client	0.2.1,0.2.2
npm	@draftauth/core	0.13.1,0.13.2
npm	@draftlab/auth	0.24.1,0.24.2
npm	@draftlab/auth-router	0.5.1,0.5.2
npm	@draftlab/db	0.16.1,0.16.2
npm	safe-action	0.8.3,0.8.4
npm	@cap-js/db-service	2.10.1
npm	@cap-js/postgres	2.2.2
npm	@cap-js/sqlite	2.2.2
npm	@dirigible-ai/sdk	0.6.2,0.6.3
npm	@mesadev/rest	0.28.3
npm	@mesadev/sdk	0.28.3
npm	@mesadev/saguaro	0.4.22
npm	@ml-toolkit-ts/preprocessing	1.0.2,1.0.3
npm	@ml-toolkit-ts/xgboost	1.0.3,1.0.4
npm	@opensearch-project/opensearch	3.5.3,3.6.2,3.7.0,3.8.0
npm	@supersurkhet/cli	0.0.2,0.0.3,0.0.4,0.0.5,0.0.6,0.0.7
npm	@supersurkhet/sdk	0.0.2,0.0.3,0.0.4,0.0.5,0.0.6,0.0.7
npm	mbt	1.2.48
npm	noon-contracts	0.1.1,0.1.2
npm	node-env-resolve	1.0.2,1.0.3
pypi	guardrails-ai	0.10.1
pypi	mistralai	2.4.6
IOCS
}

# Remediation: ecosystem<TAB>name<TAB>safe_version_or_dash<TAB>action
# action ∈ {upgrade, downgrade, remove, unknown}
#   upgrade   — maintainer published a clean fixed version higher than bad
#   downgrade — no clean post-incident release; pin to last-known-good
#   remove    — package unpublished/deprecated; remove the dependency
#   unknown   — manual review required
write_remediation() {
    # Each row mirrors a row in iocs.tsv. "safe" is the recommended pin to
    # restore a known-clean state. Logic per row:
    #   - upgrade  : maintainer published a clean release > highest bad ver
    #   - downgrade: no clean post-incident release on this branch; pin to
    #                last-known-good predecessor (highest pre-bad ver)
    #   - remove   : package unpublished / abandoned / no clean target
    #   - unknown  : straddles two release lines, manual review required
    cat > "$WORK/remediation.tsv" <<'REMED'
npm	@tanstack/arktype-adapter	1.166.16	upgrade
npm	@tanstack/eslint-plugin-router	1.161.13	upgrade
npm	@tanstack/eslint-plugin-start	0.0.8	upgrade
npm	@tanstack/history	1.161.13	upgrade
npm	@tanstack/nitro-v2-vite-plugin	1.154.16	upgrade
npm	@tanstack/react-router	1.169.9	upgrade
npm	@tanstack/react-router-devtools	1.166.20	upgrade
npm	@tanstack/react-router-ssr-query	1.166.19	upgrade
npm	@tanstack/react-start	1.167.72	upgrade
npm	@tanstack/react-start-client	1.166.55	upgrade
npm	@tanstack/react-start-rsc	0.0.51	upgrade
npm	@tanstack/react-start-server	1.166.59	upgrade
npm	@tanstack/router-cli	1.166.50	upgrade
npm	@tanstack/router-core	1.169.9	upgrade
npm	@tanstack/router-devtools-core	1.167.10	upgrade
npm	@tanstack/router-generator	1.166.49	upgrade
npm	@tanstack/router-plugin	1.167.42	upgrade
npm	@tanstack/router-ssr-query-core	1.168.7	upgrade
npm	@tanstack/router-utils	1.161.15	upgrade
npm	@tanstack/router-vite-plugin	1.166.57	upgrade
npm	@tanstack/solid-router	1.169.9	upgrade
npm	@tanstack/solid-router-devtools	1.166.20	upgrade
npm	@tanstack/solid-router-ssr-query	1.166.19	upgrade
npm	@tanstack/solid-start	1.167.69	upgrade
npm	@tanstack/solid-start-client	1.166.54	upgrade
npm	@tanstack/solid-start-server	1.166.58	upgrade
npm	@tanstack/start-client-core	1.168.9	upgrade
npm	@tanstack/start-fn-stubs	1.161.13	upgrade
npm	@tanstack/start-plugin-core	1.169.27	upgrade
npm	@tanstack/start-server-core	1.167.37	upgrade
npm	@tanstack/start-static-server-functions	1.166.48	upgrade
npm	@tanstack/start-storage-context	1.166.42	upgrade
npm	@tanstack/valibot-adapter	1.166.16	upgrade
npm	@tanstack/virtual-file-routes	1.161.14	upgrade
npm	@tanstack/vue-router	1.169.9	upgrade
npm	@tanstack/vue-router-devtools	1.166.20	upgrade
npm	@tanstack/vue-router-ssr-query	1.166.19	upgrade
npm	@tanstack/vue-start	1.167.65	upgrade
npm	@tanstack/vue-start-client	1.166.50	upgrade
npm	@tanstack/vue-start-server	1.166.54	upgrade
npm	@tanstack/zod-adapter	1.166.16	upgrade
npm	@mistralai/mistralai	2.2.1	downgrade
npm	@mistralai/mistralai-azure	1.7.0	downgrade
npm	@mistralai/mistralai-gcp	1.7.0	downgrade
npm	@squawk/airport-data	0.7.3	downgrade
npm	@squawk/airports	0.6.1	downgrade
npm	@squawk/airspace	0.8.0	downgrade
npm	@squawk/airspace-data	0.5.2	downgrade
npm	@squawk/airway-data	0.5.3	downgrade
npm	@squawk/airways	0.4.1	downgrade
npm	@squawk/fix-data	0.6.3	downgrade
npm	@squawk/fixes	0.3.1	downgrade
npm	@squawk/flight-math	0.5.3	downgrade
npm	@squawk/flightplan	0.5.1	downgrade
npm	@squawk/geo	0.4.3	downgrade
npm	@squawk/icao-registry	0.5.1	downgrade
npm	@squawk/icao-registry-data	0.8.3	downgrade
npm	@squawk/mcp	0.9.0	downgrade
npm	@squawk/navaid-data	0.6.3	downgrade
npm	@squawk/navaids	0.4.1	downgrade
npm	@squawk/notams	0.3.5	downgrade
npm	@squawk/procedure-data	0.7.2	downgrade
npm	@squawk/procedures	0.5.1	downgrade
npm	@squawk/types	0.8.0	downgrade
npm	@squawk/units	0.4.2	downgrade
npm	@squawk/weather	0.5.5	downgrade
npm	@uipath/apollo-core	5.9.1	downgrade
npm	@uipath/apollo-react	4.24.4	downgrade
npm	@uipath/apollo-wind	2.16.1	downgrade
npm	@uipath/cli	1.0.0	downgrade
npm	@uipath/filesystem	1.0.0	downgrade
npm	@beproduct/nestjs-auth	0.1.1	downgrade
npm	@tallyui/components	—	unknown
npm	@tallyui/connector-medusa	—	unknown
npm	@tallyui/connector-shopify	—	unknown
npm	@tallyui/connector-vendure	—	unknown
npm	@tallyui/connector-woocommerce	—	unknown
npm	@tallyui/core	—	unknown
npm	@tallyui/database	—	unknown
npm	@tallyui/pos	—	unknown
npm	@draftauth/client	—	remove
npm	@draftauth/core	—	remove
npm	@draftlab/auth	0.24.0	downgrade
npm	@draftlab/auth-router	—	remove
npm	@draftlab/db	0.16.0	downgrade
npm	safe-action	0.8.2	downgrade
npm	@cap-js/db-service	2.11.0	upgrade
npm	@cap-js/postgres	2.3.0	upgrade
npm	@cap-js/sqlite	2.4.0	upgrade
npm	@dirigible-ai/sdk	—	remove
npm	@mesadev/rest	0.28.2	downgrade
npm	@mesadev/sdk	0.28.2	downgrade
npm	@mesadev/saguaro	0.4.21	downgrade
npm	@ml-toolkit-ts/preprocessing	—	remove
npm	@ml-toolkit-ts/xgboost	—	remove
npm	@opensearch-project/opensearch	3.5.1	downgrade
npm	@supersurkhet/cli	0.0.1	downgrade
npm	@supersurkhet/sdk	0.0.1	downgrade
npm	mbt	1.2.47	downgrade
npm	noon-contracts	0.1.0	downgrade
npm	node-env-resolve	1.0.1	downgrade
pypi	guardrails-ai	0.10.0	downgrade
pypi	mistralai	2.4.5	downgrade
REMED
}

write_iocs
write_remediation

# Lookup: get_safe ECO NAME -> "safe_version<TAB>action"
get_safe() {
    "$AWK" -F'\t' -v e="$1" -v n="$2" \
        '$1==e && $2==n {print $3"\t"$4; exit}' "$WORK/remediation.tsv"
}

# is_bad_npm NAME VER -> 0 if bad
is_bad_npm() {
    _name="$1"; _ver="$2"
    _vers=$("$AWK" -F'\t' -v n="$_name" '$1=="npm" && $2==n {print $3; exit}' "$WORK/iocs.tsv")
    [ -z "$_vers" ] && return 1
    case ",$_vers," in *",$_ver,"*) return 0 ;; esac
    return 1
}

# ---------------------------------------------------------------------------
# find with the exclude policy + NAME-based prunes for known-noise directories
# that no shai-hulud artifact ever lives in. Pruning by `-name` is dramatically
# faster than `-path`: find skips the entire subtree without having to stat
# its children. We do NOT prune `node_modules` here — the lockfile + installed-
# version scans need to enter it. The dedicated node_modules walker prunes it
# itself once found, so we never descend into nested node_modules forests.
# ---------------------------------------------------------------------------
NOISE_NAMES='.git .svn .hg .cache __pycache__ .venv venv .tox .mypy_cache .pytest_cache .ruff_cache .next .nuxt .turbo .parcel-cache .angular .svelte-kit .docusaurus .bundle .gradle .idea .vscode-server .terraform coverage .nyc_output target dist build out .DS_Store Trash Trashes Thumbs.db node_modules'

sfind() {
    _root="$1"; shift
    [ -d "$_root" ] || return 0
    # Path-based excludes (hard /proc /sys etc + user -x + SHAISCAN_EXCLUDE)
    _excl=""
    for _e in $EXCLUDES; do
        if [ -z "$_excl" ]; then _excl="-path $_e"
        else _excl="$_excl -o -path $_e"; fi
    done
    # Name-based noise prunes — same OR-list, appended.
    for _n in $NOISE_NAMES; do
        if [ -z "$_excl" ]; then _excl="-name $_n"
        else _excl="$_excl -o -name $_n"; fi
    done
    # shellcheck disable=SC2086
    find "$_root" \( $_excl \) -prune -o "$@" 2>/dev/null
}

# fast_files ROOT GLOB1 [GLOB2 ...]
#   Enumerate files under ROOT matching ANY of the given globs. Uses ripgrep
#   when available (parallel directory walk, respects NOISE_NAMES via -g!),
#   else falls back to sfind. Globs are rg-style (e.g. '**/.claude/settings.json',
#   '**/package.json'). Caller is responsible for filtering further.
fast_files() {
    _root="$1"; shift
    [ -d "$_root" ] || return 0
    if [ "${SHAISCAN_NO_RG:-0}" != 1 ] && command -v rg >/dev/null 2>&1; then
        _ig=""
        for _n in $NOISE_NAMES; do _ig="$_ig -g !$_n/"; done
        _gl=""
        for _g in "$@"; do _gl="$_gl -g $_g"; done
        # shellcheck disable=SC2086
        rg --files --hidden --no-ignore --no-messages \
            $_ig $_gl "$_root" 2>/dev/null
        return
    fi
    # Fallback: build a -name OR-list from glob basenames.
    _nm=""
    for _g in "$@"; do
        case "$_g" in
            */*) _b="${_g##*/}" ;;
            *)   _b="$_g" ;;
        esac
        if [ -z "$_nm" ]; then _nm="-name $_b"
        else _nm="$_nm -o -name $_b"; fi
    done
    # shellcheck disable=SC2086
    sfind "$_root" -type f \( $_nm \) -print
}

# Escape a string for use as a literal grep -E pattern (no special-char
# regex meaning). Uses awk so we don't need sed.
re_escape() {
    "$AWK" 'BEGIN{
        s = ARGV[1]
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (index("\\.^$*+?()[]{}|/", c) > 0) out = out "\\" c
            else out = out c
        }
        print out
    }' "$1"
}

# Build the alternation regex of compromised npm names (for grep -E prefilter)
build_npm_name_regex() {
    "$AWK" -F'\t' 'BEGIN{first=1}
        $1=="npm" {
            s = $2
            out = ""
            n = length(s)
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (index("\\.^$*+?()[]{}|/", c) > 0) out = out "\\" c
                else out = out c
            }
            if (first) { printf "%s", out; first=0 }
            else        { printf "|%s", out }
        }
        END { print "" }
    ' "$WORK/iocs.tsv"
}
NPM_NAME_REGEX=$(build_npm_name_regex)

# ---------------------------------------------------------------------------
# 1. process scan
# ---------------------------------------------------------------------------
scan_processes() {
    step "Scanning processes for IOC names..."
    for needle in __DAEMONIZED gh-token-monitor ctf-scramble-v2 ctf-scramble \
                  transformers.pyz npm-token-monitor tanstack_runner \
                  router_init.js router_runtime.js opensearch_init.js
    do
        out=$(ps -ef 2>/dev/null | grep -v "grep" | grep -v "$SELF_NAME" | grep -F "$needle")
        if [ -n "$out" ]; then
            crit "process matches '$needle':" \
                "A live process by this name is a strong worm signal — kill it AFTER reading the rotation order in the red banner above (network-disconnect FIRST, rotate from a different machine LAST)."
            printf '%s\n' "$out" | while IFS= read -r L; do crit "  $L"; done
        fi
    done
}

# ---------------------------------------------------------------------------
# 2. persistence files (cross-platform)
# ---------------------------------------------------------------------------
PERSIST_CONTENT_RE='transformers\.pyz|npm-token-monitor|__DAEMONIZED|gh-token-monitor|getsession\.org|git-tanstack\.com|api\.masscan\.cloud|IfYouRevokeThisTokenItWillWipe|05f9e609d79eed391015e11380dee4b5c9ead0b6e2e7f0134e6e51767a87323026'

scan_persistence() {
    step "Scanning persistence artifacts..."

    # System-wide /tmp drops
    for f in /tmp/transformers.pyz /var/tmp/transformers.pyz \
             /tmp/router_init.js /tmp/router_runtime.js \
             /tmp/tanstack_runner.js /tmp/opensearch_init.js \
             /tmp/setup.mjs /tmp/install.js
    do
        [ -e "$f" ] && crit "persistence file present: $f" \
            "This filename is a known worm payload drop. Its mere existence on disk = compromise. Do NOT delete yet — image first if you need forensics."
    done

    # Per-home persistence
    while IFS= read -r _h; do
        [ -n "$_h" ] || continue
        for rel in \
            .npm-token-monitor \
            .config/transformers .cache/transformers \
            .local/bin/gh-token-monitor.sh \
            .config/gh-token-monitor \
            .config/gh-token-monitor/token \
            "Library/Application Support/gh-token-monitor" \
            .claude/router_runtime.js \
            .claude/router_init.js \
            .claude/setup.mjs \
            .vscode/setup.mjs \
            .vscode/router_runtime.js
        do
            [ -e "$_h/$rel" ] && crit "persistence file present: $_h/$rel" \
                "Worm payload dropped under a user home. Even a single hit here = compromised account; treat every cred this user could touch as exposed."
        done

        # Linux: systemd --user units
        _sd="$_h/.config/systemd/user"
        if [ -d "$_sd" ]; then
            for u in "$_sd"/*.service "$_sd"/*.timer; do
                [ -e "$u" ] || continue
                case "$u" in
                    */gh-token-monitor.*|*/shai-hulud*|*/__DAEMONIZED*|*/ctf-scramble*)
                        crit "suspicious systemd unit (name match): $u" \
                            "Unit filename matches a known worm persistence name. Disable with 'systemctl --user disable --now <unit>' AFTER imaging." ;;
                esac
                if grep -lEi "$PERSIST_CONTENT_RE" "$u" >/dev/null 2>&1; then
                    crit "suspicious systemd user unit (content): $u" \
                        "Unit body contains a worm IOC string (C2 host, payload name, or bluff token). The unit re-launches the worm at every login."
                fi
            done
        fi

        # macOS: per-user LaunchAgents
        _la="$_h/Library/LaunchAgents"
        if [ -d "$_la" ]; then
            for p in "$_la"/*.plist; do
                [ -e "$p" ] || continue
                case "$p" in
                    */com.user.gh-token-monitor.plist|*/*shai-hulud*|*/*gh-token-monitor*)
                        crit "suspicious LaunchAgent (name match): $p" \
                            "macOS auto-launch plist filename matches a worm persistence name. Unload with 'launchctl unload \"$p\"' AFTER imaging." ;;
                esac
                if grep -lEi "$PERSIST_CONTENT_RE" "$p" >/dev/null 2>&1; then
                    crit "suspicious LaunchAgent (content): $p" \
                        "plist body contains a worm IOC string. It re-runs the payload at every login."
                fi
            done
        fi

        # ~/.npmrc bluff string
        _rc="$_h/.npmrc"
        if [ -r "$_rc" ]; then
            if grep -q 'IfYouRevokeThisTokenItWillWipe' "$_rc" 2>/dev/null; then
                crit "IOC bluff-string in $_rc" \
                    "The 'IfYouRevoke...' string is the worm's dead-man's-switch bluff text injected into your npm token description. The token in this file IS stolen — assume the npm account is compromised."
            fi
        fi

        # Shell histories
        for hist in "$_h/.bash_history" "$_h/.zsh_history" \
                    "$_h/.local/share/fish/fish_history" \
                    "$_h/.config/fish/fish_history"
        do
            [ -r "$hist" ] || continue
            if grep -lEi 'transformers\.pyz|gh-token-monitor|tanstack_runner|router_init\.js|opensearch_init\.js|git-tanstack\.com' "$hist" >/dev/null 2>&1; then
                review "IOC reference in shell history: $hist" \
                    "Shell history mentions a worm string. Could be a past run of THIS scanner, a security article you pasted, OR a shell that actually executed the payload. Open the file and read context lines around the match before deciding."
            fi
        done
    done <<HOMES
$(enumerate_homes)
HOMES

    # System-wide systemd
    for d in /etc/systemd/user /etc/systemd/system; do
        [ -d "$d" ] || continue
        for u in "$d"/*.service "$d"/*.timer; do
            [ -e "$u" ] || continue
            if grep -lEi "$PERSIST_CONTENT_RE" "$u" >/dev/null 2>&1; then
                crit "suspicious systemd unit (system-wide): $u" \
                    "System-wide unit (root-owned) carries a worm IOC string. This re-launches the worm as root on every boot — disable BEFORE rebooting."
            fi
        done
    done

    # macOS system-wide LaunchAgents/Daemons
    if [ "$IS_MACOS" = 1 ]; then
        for d in /Library/LaunchAgents /Library/LaunchDaemons; do
            [ -d "$d" ] || continue
            for p in "$d"/*.plist; do
                [ -e "$p" ] || continue
                if grep -lEi "$PERSIST_CONTENT_RE" "$p" >/dev/null 2>&1; then
                    crit "suspicious LaunchDaemon (system-wide): $p" \
                        "System-wide LaunchDaemon carries a worm IOC string. Runs as root at boot — unload AND remove the plist before rebooting."
                fi
            done
        done
    fi

    # Crontabs
    for c in /var/spool/cron/crontabs/* /var/spool/cron/* \
             /etc/crontabs/* /etc/cron.d/* /etc/crontab
    do
        [ -e "$c" ] || continue
        if grep -lEi "$PERSIST_CONTENT_RE" "$c" >/dev/null 2>&1; then
            crit "suspicious cron entry: $c" \
                "A cron file references a worm IOC. The worm uses cron as a fallback persistence path — remove the line, then verify with 'crontab -l' (per user) and 'cat /etc/crontab'."
        fi
    done
}

# ---------------------------------------------------------------------------
# 3. network IOCs (passive — no packets to C2)
# ---------------------------------------------------------------------------
scan_network() {
    step "Scanning network IOCs (passive: /etc/hosts + local resolver + sockets)..."
    C2_IPS="83.142.209.194"
    C2_DOMAINS="git-tanstack.com seed1.getsession.org seed2.getsession.org seed3.getsession.org filev2.getsession.org api.masscan.cloud"

    # Active connections to C2 IPs
    _conns=$(list_connections)
    for ip in $C2_IPS; do
        out=$(printf '%s\n' "$_conns" | grep -F "$ip")
        if [ -n "$out" ]; then
            crit "active connection to C2 IP $ip:" \
                "A live socket on this host is talking to a confirmed worm C2 IP RIGHT NOW. Disconnect the network cable / WiFi before doing anything else — exfil is in progress."
            printf '%s\n' "$out" | while IFS= read -r L; do crit "  $L"; done
        fi
    done

    # /etc/hosts: blackhole = good, non-blackhole = bad
    for tgt in $C2_IPS $C2_DOMAINS; do
        hosts_hit=$(grep -E "[[:space:]]${tgt}([[:space:]]|\$)|^[[:space:]]*${tgt}[[:space:]]" /etc/hosts 2>/dev/null \
                    | grep -v '^[[:space:]]*#')
        [ -z "$hosts_hit" ] && continue
        if printf '%s' "$hosts_hit" | grep -qE '^[[:space:]]*(0\.0\.0\.0|127\.0\.0\.1|::1)[[:space:]]'; then
            good "/etc/hosts blackholes $tgt → $(printf '%s' "$hosts_hit" | "$AWK" '{print $1; exit}')" \
                "DEFENSIVE measure already in place — this entry blocks the worm from reaching its C2 even if the payload ran. KEEP IT. (Linux: 'doas \$EDITOR /etc/hosts' · macOS: 'sudo \$EDITOR /etc/hosts' then 'sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder')."
        else
            crit "/etc/hosts has non-blackhole entry for $tgt: $hosts_hit" \
                "A hosts entry points $tgt at a real IP — that's the OPPOSITE of a blackhole. If this wasn't you, the worm rewrote it to redirect traffic. A safe blackhole line is: '0.0.0.0 $tgt'."
        fi
    done

    # DNS resolution probe (passive — just asks the local resolver).
    # NOTE: a domain resolving on the open internet is NOT a compromise signal.
    # seed{1,2,3}.getsession.org belong to the Session messenger project; the
    # worm abuses them as a covert C2 channel but they resolve worldwide for
    # everyone. We report resolution as INFO; a HIT requires either (a) an
    # active socket to a C2 IP, or (b) a /etc/hosts non-blackhole override.
    if [ "$DNS_TOOL" != none ]; then
        _printed_dns_intro=0
        for d in $C2_DOMAINS; do
            ip=$(resolve_host "$d")
            case "$ip" in
                ''|0.0.0.0|127.0.0.1|::1)
                    [ -n "$ip" ] && good "DNS for $d returns blackhole $ip" \
                        "Your local resolver already steers $d into the void — defensive measure detected. If you want this on every machine, put '0.0.0.0 $d' in /etc/hosts." ;;
                *)
                    if [ "$_printed_dns_intro" = 0 ]; then
                        note "C2 domains resolve on this resolver (passive — resolution alone is NOT a finding; only an active socket or non-blackhole /etc/hosts override is. seed*.getsession.org also belongs to the legit Session messenger project that the worm abuses.)"
                        _printed_dns_intro=1
                    fi
                    note "  $d → $ip"
                    ;;
            esac
        done
    else
        note "no DNS-lookup tool available; skipped resolution probe"
    fi
}

# ---------------------------------------------------------------------------
# 3b. editor/CI hook tamper check
# ---------------------------------------------------------------------------
# Strong IOC regex (worm-specific strings) — used for hook content filtering.
# We deliberately exclude generic phrases like 'curl http', 'eval(', 'hooks:'
# because they appear in legitimate hook tutorials/docs and would false-flag
# any user's own settings.json or showcase repos.
HOOK_STRONG_RE='transformers\.pyz|gh-token-monitor|ctf-scramble|__DAEMONIZED|getsession\.org|git-tanstack\.com|api\.masscan\.cloud|IfYouRevokeThisTokenItWillWipe|tanstack_runner\.js|router_init\.js|router_runtime\.js|opensearch_init\.js|05f9e609d79eed391015e11380dee4b5c9ead0b6e2e7f0134e6e51767a87323026|79ac49eedf774dd4b0cfa308722bc463cfe5885c|siridar-ghola|tleilaxu-ornithopter|Oxen Privacy Tech Foundation|With Love TeamPCP'
# .claude/settings.json: SessionStart hook is the worm's persistence vector;
# Anthropic's Claude Code supports the field legitimately, so we only flag
# when SessionStart is paired with an exec/shell directive.
HOOK_CLAUDE_STRUCT_RE='"SessionStart"[[:space:]]*:[[:space:]]*\['
HOOK_VSCODE_STRUCT_RE='"runOn"[[:space:]]*:[[:space:]]*"folderOpen"|"runOnFolderOpen"'
HOOK_WORKFLOW_STRUCT_RE='VARIABLE_STORE|litter\.catbox\.moe'

scan_hooks() {
    step "Scanning editor/CI hook files (.claude/.vscode/.github)..."
    for R in $ROOTS; do
        [ -d "$R" ] || continue

        # Single-pass enumeration of every candidate file; dispatch by path
        # in the loops below. Three separate traversals of $R is the
        # slowest single phase on a large home dir (~80s each on /home).
        fast_files "$R" \
            '**/.claude/settings.json' \
            '**/.claude/settings.local.json' \
            '**/.claude/hooks/*.sh' \
            '**/.claude/hooks/*.py' \
            '**/.claude/hooks/*.js' \
            '**/.claude/hooks/*.mjs' \
            '**/.claude/hooks/*.cjs' \
            '**/.claude/hooks/*.json' \
            '**/.claude/hooks/*.ts' \
            '**/.vscode/tasks.json' \
            '**/.vscode/settings.json' \
            '**/.github/workflows/*.yml' \
            '**/.github/workflows/*.yaml' \
            > "$WORK/hf.all" 2>/dev/null

        # .claude: settings.json + executable hook scripts only.
        # Excludes .md / .txt docs (which often legitimately reference the
        # IOC strings we're hunting for, e.g. in tutorial repos).
        grep -E '/\.claude/(settings(\.local)?\.json$|hooks/)' "$WORK/hf.all" 2>/dev/null > "$WORK/hf.claude"
        while IFS= read -r f; do
            [ -r "$f" ] || continue
            case "$f" in
                */paste-cache/*|*/projects/*|*/tasks/*) continue ;;
            esac
            if grep -lE "$HOOK_STRONG_RE" "$f" >/dev/null 2>&1; then
                crit "suspicious .claude hook content: $f" \
                    "A Claude Code hook file contains a worm IOC string. Hooks run automatically when the IDE opens the project — remove the file (or strip the offending block) before re-opening this folder."
                continue
            fi
            # SessionStart is the worm's preferred persistence point in
            # Claude Code; flag only when it co-occurs with shell-command-
            # style directives that aren't part of the legitimate hook API.
            case "$f" in
                */settings.json|*/settings.local.json)
                    if grep -lE "$HOOK_CLAUDE_STRUCT_RE" "$f" >/dev/null 2>&1 \
                       && grep -lE '"command"|"exec"|"run"|"bash"|"sh"|node[ \t]|bun[ \t]|curl|wget' "$f" >/dev/null 2>&1; then
                        review ".claude/settings.json has SessionStart with exec directive: $f" \
                            "SessionStart hooks are a legitimate Claude Code feature, but the worm uses them for persistence. Open the file and confirm the command is one YOU added — not an unfamiliar 'curl | sh', 'node /tmp/...', or base64 blob."
                    fi ;;
            esac
        done < "$WORK/hf.claude"

        grep -E '/\.vscode/(tasks|settings)\.json$' "$WORK/hf.all" 2>/dev/null > "$WORK/hf.vscode"
        while IFS= read -r f; do
            [ -r "$f" ] || continue
            # Flag if EITHER a strong IOC string is present, OR the VS Code
            # auto-run-on-folder-open structure (which the worm uses).
            if grep -lE "$HOOK_STRONG_RE|$HOOK_VSCODE_STRUCT_RE" "$f" >/dev/null 2>&1; then
                crit "suspicious .vscode hook content: $f" \
                    "A VS Code task file contains a worm IOC, or runs on folderOpen. The worm uses 'runOn: folderOpen' to auto-execute when the project is opened — delete or sanitise the entry before re-opening this folder in VS Code."
            fi
        done < "$WORK/hf.vscode"

        grep -E '/\.github/workflows/.*\.ya?ml$' "$WORK/hf.all" 2>/dev/null > "$WORK/hf.gh"
        while IFS= read -r f; do
            [ -r "$f" ] || continue
            if grep -lE "$HOOK_STRONG_RE|$HOOK_WORKFLOW_STRUCT_RE" "$f" >/dev/null 2>&1; then
                crit "suspicious workflow content: $f" \
                    "A GitHub Actions workflow contains a worm IOC. The worm exfils repo secrets via VARIABLE_STORE / litter.catbox.moe. Disable the workflow and rotate every secret in the repo settings."
            fi
            case "$f" in
                */codeql_analysis.yml|*/codeql-analysis.yml)
                    if grep -lE '^[[:space:]]*env:|VARIABLE_STORE|curl|wget' "$f" >/dev/null 2>&1; then
                        review "codeql workflow has shell-exec or env block (worm target): $f" \
                            "The worm's first wave injected a fake CodeQL workflow to harvest secrets. If you didn't add this 'codeql_analysis.yml' yourself, treat the file as malicious — diff it against an upstream CodeQL template."
                    fi ;;
            esac
        done < "$WORK/hf.gh"
    done
}

# ---------------------------------------------------------------------------
# 4. lockfile + package.json scan
#
# Portable awk parser for *.json (no sed):
#   - line containing `"key": {` -> stack = key (after stripping node_modules/ prefix)
#   - line containing `"version": "X"` -> emit "stack<TAB>X"
# Plus a fallback for top-level `"name": "version-spec"` shorthand.
# ---------------------------------------------------------------------------
parse_json_pairs() {
    # NOTE: the "dep-shorthand" pattern is constructed as a string (not a
    # regex literal) because busybox awk's lexer mis-parses a literal `/`
    # inside a `/.../` regex even when escaped — `\/` works on gawk/mawk
    # but breaks on busybox in some locales. String-form regex compiles
    # via regcomp() at runtime, identical semantics on every awk.
    "$AWK" '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        BEGIN {
            DEP_RE = "\"@?[A-Za-z0-9._/-]+\"[ \t]*:[ \t]*\"[~^]?[0-9][^\"]*\""
        }
        {
            line = $0
            # Track current scope key:  "name": {
            if (match(line, /"[^"]+"[ \t]*:[ \t]*\{/)) {
                t = substr(line, RSTART, RLENGTH)
                sub(/^"/, "", t)
                sub(/"[ \t]*:[ \t]*\{$/, "", t)
                # v2/v3 package-lock keys are "node_modules/@scope/name"
                sub(/^node_modules\//, "", t)
                stack = t
            }
            # Version inside the current scope
            if (match(line, /"version"[ \t]*:[ \t]*"[^"]+"/)) {
                t = substr(line, RSTART, RLENGTH)
                sub(/^"version"[ \t]*:[ \t]*"/, "", t)
                sub(/"$/, "", t)
                if (stack != "") print stack "\t" t
            }
            # Top-level shorthand:  "name": "1.2.3"  (dependencies block)
            if (match(line, DEP_RE)) {
                t = substr(line, RSTART, RLENGTH)
                # split on the colon-quote sequence
                p = index(t, "\":")
                if (p > 0) {
                    nm = substr(t, 2, p - 2)
                    rest = substr(t, p + 2)
                    # rest starts with optional space and an opening quote
                    sub(/^[ \t]*"/, "", rest)
                    sub(/"$/, "", rest)
                    sub(/^[~^]/, "", rest)
                    if (nm != "" && rest != "") print nm "\t" rest
                }
            }
        }
    ' "$1"
}

# Parse name@version pairs out of bun/yarn/pnpm lockfiles (text form).
# Uses awk only. Two strategies in one pass:
#
#   (A) Inline tokeniser: for every "(name)@(version)" chunk on a line,
#       split at the last `@` followed by a digit. Catches:
#         - bun.lock        ["@scope/name@1.2.3", ...]
#         - pnpm-lock.yaml  /@scope/name@1.2.3:
#         - package-lock json bodies
#
#   (B) Stateful header→version pairing: yarn classic AND yarn berry put
#       the package name on a header line and the resolved version on a
#       SEPARATE line (sometimes 2 lines down). The inline tokeniser
#       can't see across lines. We capture the header into pending_name,
#       then emit when we see the next `version "X"` (yarn classic) or
#       `version: X` (yarn berry) line.
#
#       yarn classic header:  "@tanstack/history@^1.161.9":
#                             "@tanstack/[email protected]":
#       yarn berry header:    "@tanstack/history@npm:1.161.9":
#       Bare classic header:  history@^1.161.9:
parse_lock_pairs() {
    # NOTE on regexes: every pattern that contains `/` is built as a STRING
    # (passed to match() as the second arg) instead of as a `/.../` literal.
    # Busybox awk's lexer treats the first unescaped `/` inside a bracket
    # class `[...]` as the regex terminator, breaking patterns like
    # `[A-Za-z0-9._/-]`. Building the regex as a string defers compilation
    # to regcomp() at runtime — identical semantics on every awk.
    "$AWK" '
        BEGIN {
            pending_name = ""
            HEADER_RE  = "^\"?@?[A-Za-z0-9._/-]+@[^\"]*\"?:[ \t]*$"
            INLINE_RE  = "(@?[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)@[0-9][A-Za-z0-9._+-]*"
            VER_QUOTED = "version[ \t]+\"[^\"]+\""
            VER_COLON  = "^[ \t]+version:[ \t]*[^ \t,]+"
        }

        # ---- (B) yarn header line: name@range followed by `:`
        match($0, HEADER_RE) {
            h = $0
            sub(/^[ \t]+/, "", h)
            sub(/^"/, "", h)
            sub(/"?:[ \t]*$/, "", h)
            n = length(h); k = 0
            for (i = n; i >= 2; i--) {
                if (substr(h, i, 1) == "@") { k = i; break }
            }
            if (k > 1) pending_name = substr(h, 1, k - 1)
            next
        }

        # ---- (B) yarn classic: `  version "1.2.3"`
        match($0, VER_QUOTED) {
            if (pending_name != "") {
                t = substr($0, RSTART, RLENGTH)
                sub(/^version[ \t]+"/, "", t)
                sub(/"$/, "", t)
                print pending_name "\t" t
                pending_name = ""
            }
        }

        # ---- (B) yarn berry: `  version: 1.2.3`
        match($0, VER_COLON) {
            if (pending_name != "") {
                t = substr($0, RSTART, RLENGTH)
                sub(/^[ \t]+version:[ \t]*/, "", t)
                sub(/[ \t,]+$/, "", t)
                sub(/^"/, "", t); sub(/"$/, "", t)
                print pending_name "\t" t
                pending_name = ""
            }
        }

        # ---- (A) inline tokeniser: bun.lock, pnpm-lock.yaml, JSON bodies
        {
            line = $0
            while (match(line, INLINE_RE)) {
                tok = substr(line, RSTART, RLENGTH)
                n = length(tok)
                split_at = 0
                for (i = n; i >= 1; i--) {
                    if (substr(tok, i, 1) == "@" && (i+1) <= n) {
                        c = substr(tok, i+1, 1)
                        if (c >= "0" && c <= "9") { split_at = i; break }
                    }
                }
                if (split_at > 0) {
                    nm = substr(tok, 1, split_at - 1)
                    vr = substr(tok, split_at + 1)
                    if (nm != "") print nm "\t" vr
                }
                line = substr(line, RSTART + RLENGTH)
            }
        }
    ' "$1"
}

scan_lockfiles() {
    step "Scanning lockfiles & package.json under: $ROOTS"
    for R in $ROOTS; do
        [ -d "$R" ] || continue
        log "    root: $R"
        fast_files "$R" \
            'package.json' \
            'package-lock.json' \
            'npm-shrinkwrap.json' \
            'bun.lock' \
            'bun.lockb' \
            'yarn.lock' \
            'pnpm-lock.yaml' \
            > "$WORK/locks.list" 2>/dev/null
        count_files "$WORK/locks.list" "lockfiles/manifests"

        while IFS= read -r f; do
            [ -r "$f" ] || continue
            # Prefilter: any compromised name appear at all?
            if [ -n "$NPM_NAME_REGEX" ]; then
                grep -qE "$NPM_NAME_REGEX" "$f" 2>/dev/null || continue
            fi

            : > "$WORK/pairs"
            case "$f" in
                *.json) parse_json_pairs "$f" > "$WORK/pairs" ;;
                *.lockb)
                    if command -v strings >/dev/null 2>&1; then
                        strings "$f" | parse_lock_pairs /dev/stdin > "$WORK/pairs"
                    fi ;;
                *) parse_lock_pairs "$f" > "$WORK/pairs" ;;
            esac

            while IFS="	" read -r name ver; do
                [ -z "$name" ] && continue
                if is_bad_npm "$name" "$ver"; then
                    crit "COMPROMISED in $f : $name@$ver" \
                        "Your lockfile pins a known-bad version. Anyone who runs 'npm/bun/yarn/pnpm install' on this repo will fetch the worm. Bump or pin per the remediation table at the bottom, then re-run this scanner."
                fi
            done < "$WORK/pairs"
        done < "$WORK/locks.list"
    done
}

# ---------------------------------------------------------------------------
# 5. installed node_modules — read each package.json with awk (no sed)
# ---------------------------------------------------------------------------
extract_pkg_version() {
    "$AWK" '
        {
            if (match($0, /"version"[ \t]*:[ \t]*"[^"]+"/)) {
                t = substr($0, RSTART, RLENGTH)
                sub(/^"version"[ \t]*:[ \t]*"/, "", t)
                sub(/"$/, "", t)
                print t; exit
            }
        }
    ' "$1"
}

scan_node_modules() {
    step "Scanning installed node_modules..."
    # Direct find: NOISE_NAMES includes node_modules (so other scans skip it),
    # so we must build our own prune predicate here that EXCLUDES node_modules
    # from the prune list — and then -print -prune the node_modules dirs we
    # find, so we don't recurse into nested node_modules forests inside them.
    _nm_prune=""
    for _e in $EXCLUDES; do
        if [ -z "$_nm_prune" ]; then _nm_prune="-path $_e"
        else _nm_prune="$_nm_prune -o -path $_e"; fi
    done
    for _n in $NOISE_NAMES; do
        [ "$_n" = "node_modules" ] && continue
        if [ -z "$_nm_prune" ]; then _nm_prune="-name $_n"
        else _nm_prune="$_nm_prune -o -name $_n"; fi
    done
    for R in $ROOTS; do
        [ -d "$R" ] || continue
        # shellcheck disable=SC2086
        find "$R" \( $_nm_prune \) -prune -o -type d -name node_modules -print -prune 2>/dev/null > "$WORK/nm.list"
        count_files "$WORK/nm.list" "node_modules dirs"
        while IFS= read -r nm; do
            "$AWK" -F'\t' '$1=="npm"{print $2}' "$WORK/iocs.tsv" | while IFS= read -r pkg; do
                d="$nm/$pkg"
                if [ -d "$d" ] && [ -f "$d/package.json" ]; then
                    ver=$(extract_pkg_version "$d/package.json")
                    if is_bad_npm "$pkg" "$ver"; then
                    crit "INSTALLED compromised: $d (version=$ver)" \
                        "The bad version is unpacked under node_modules right now — if anything in this project ran 'install' since you cloned it, the postinstall script of this package executed on this machine. Treat all creds available to this user as exposed."
                    fi
                fi
            done
        done < "$WORK/nm.list"
    done
}

# ---------------------------------------------------------------------------
# 6. package-manager caches (cross-platform; portable scope encoding)
#
# npm cache key encodings:
#   @scope/name  ->  @scope+name        (bun cache, npm v7+)
#   @scope/name  ->  @scope%2fname      (older npm cache)
# We compute both encodings using awk (no sed).
# ---------------------------------------------------------------------------
encode_scope_safe() {
    "$AWK" 'BEGIN{
        s = ARGV[1]
        gsub(/^@/, "", s)
        gsub(/\//, "+", s)
        print "@" s
    }' "$1" 2>/dev/null
    # The above leaves a leading "@" only when input had one — for bare names
    # the leading "@" must NOT appear. Use a second pass:
}

# Cleaner: produce both encoded forms via awk in one pass.
emit_pkg_cache_globs() {
    # Input: a package name like "@scope/name" or "bare-name"
    # Output: two lines — the bun/npm v7 "@scope+name" form, and the legacy
    #         "@scope%2fname" form. For bare names, both forms are identical
    #         and we emit the bare name once.
    "$AWK" -v pkg="$1" 'BEGIN{
        s = pkg
        if (index(s, "@") == 1 && index(s, "/") > 0) {
            # scoped
            slash = index(s, "/")
            scope = substr(s, 1, slash - 1)   # "@scope"
            name  = substr(s, slash + 1)      # "name"
            print scope "+" name
            print scope "%2f" name
        } else {
            print s
        }
    }'
}

scan_caches() {
    step "Scanning package-manager caches..."
    : > "$WORK/cache_roots"
    while IFS= read -r _h; do
        [ -n "$_h" ] || continue
        for sub in .bun/install/cache .npm .yarn .cache/yarn .pnpm-store .cache/pnpm \
                   Library/Caches/bun Library/Caches/npm Library/Caches/Yarn \
                   AppData/Local/npm-cache AppData/Local/Yarn/Cache
        do
            [ -d "$_h/$sub" ] && echo "$_h/$sub" >> "$WORK/cache_roots"
        done
    done <<HOMES
$(enumerate_homes)
HOMES

    [ ! -s "$WORK/cache_roots" ] && { info "  (no cache dirs found)"; return; }

    while IFS= read -r C; do
        [ -d "$C" ] || continue
        info "  cache: $C"
        "$AWK" -F'\t' '$1=="npm"{print $2}' "$WORK/iocs.tsv" | while IFS= read -r pkg; do
            # produce both encoded names
            emit_pkg_cache_globs "$pkg" | while IFS= read -r enc; do
                [ -z "$enc" ] && continue
                # find by glob match (-name) + by path containment (-path)
                find "$C" -maxdepth 8 \( -name "${enc}*" -o -path "*${pkg}*" \) 2>/dev/null \
                  | while IFS= read -r ent; do
                        # extract a x.y.z version chunk from the filename via awk
                        ver=$(printf '%s\n' "$ent" | "$AWK" '
                            {
                                line = $0
                                last = ""
                                while (match(line, /[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*/)) {
                                    last = substr(line, RSTART, RLENGTH)
                                    line = substr(line, RSTART + RLENGTH)
                                }
                                print last
                            }')
                        if is_bad_npm "$pkg" "$ver"; then
                            cached "CACHED compromised tarball: $ent (version=$ver)" \
                                "A bad tarball is sitting in your package-manager CACHE. Cache files do not run on their own — they're a record that this package was downloaded at some point. Risk = whether a previous 'install' actually unpacked + ran the postinstall (check your node_modules / lockfiles above). Clean with: 'bun pm cache rm' / 'npm cache clean --force' / 'pnpm store prune' / 'yarn cache clean'."
                        fi
                    done
            done
        done
    done < "$WORK/cache_roots"
}

# ---------------------------------------------------------------------------
# 7. python site-packages + pipx venvs
# ---------------------------------------------------------------------------
scan_python() {
    step "Scanning python site-packages..."
    : > "$WORK/sites.list"
    for R in $ROOTS /usr/lib /usr/local/lib; do
        [ -d "$R" ] || continue
        sfind "$R" -type d -name site-packages -print >> "$WORK/sites.list" 2>/dev/null
    done
    # pipx venvs per home
    while IFS= read -r _h; do
        [ -n "$_h" ] || continue
        for pdir in "$_h/.local/pipx/venvs"/* "$_h/Library/Application Support/pipx/venvs"/*; do
            [ -d "$pdir" ] || continue
            find "$pdir" -type d -name site-packages 2>/dev/null >> "$WORK/sites.list"
        done
    done <<HOMES
$(enumerate_homes)
HOMES

    if [ -s "$WORK/sites.list" ]; then
        sort -u "$WORK/sites.list" > "$WORK/sites.uniq"
        mv "$WORK/sites.uniq" "$WORK/sites.list"
    fi

    "$AWK" -F'\t' '$1=="pypi"{print $2"\t"$3}' "$WORK/iocs.tsv" \
      | while IFS="	" read -r pkg vers; do
            while IFS= read -r sp; do
                [ -d "$sp" ] || continue
                for dist in "$sp"/${pkg}-*.dist-info "$sp"/${pkg}-*.egg-info; do
                    [ -e "$dist" ] || continue
                    base=$(basename "$dist")
                    # extract version with awk: between "<pkg>-" and ".dist-info" or ".egg-info"
                    ver=$(printf '%s\n' "$base" | "$AWK" -v p="$pkg" '
                        {
                            s = $0
                            pre = p "-"
                            if (substr(s, 1, length(pre)) != pre) next
                            s = substr(s, length(pre) + 1)
                            # strip ".dist-info" or ".egg-info"
                            if (match(s, /\.(dist|egg)-info$/)) {
                                s = substr(s, 1, RSTART - 1)
                            }
                            print s
                        }')
                    case ",$vers," in
                        *",$ver,"*) crit "PYTHON compromised: $dist (version=$ver)" \
                            "A bad PyPI version is installed in this site-packages tree. 'pip uninstall' the package, then reinstall a clean version with '--no-cache-dir' to avoid pulling the same tarball back from local cache." ;;
                    esac
                done
            done < "$WORK/sites.list"
        done
}

# ---------------------------------------------------------------------------
# 7b. git-URL dependency audit — known malicious commit hash on
#     github.com/tanstack/router was used as a payload host for one wave of
#     compromised packages. Scan lockfiles + package.json for the literal hash.
# ---------------------------------------------------------------------------
BAD_COMMITS='79ac49eedf774dd4b0cfa308722bc463cfe5885c'
scan_git_urls() {
    step "Scanning lockfiles + package.json for malicious git-URL deps..."
    for R in $ROOTS; do
        [ -d "$R" ] || continue
        sfind "$R" -type f \( \
            -name 'package.json' -o -name 'package-lock.json' -o \
            -name 'npm-shrinkwrap.json' -o -name 'bun.lock' -o \
            -name 'yarn.lock' -o -name 'pnpm-lock.yaml' \
        \) -print > "$WORK/giturl.list" 2>/dev/null
        while IFS= read -r f; do
            [ -r "$f" ] || continue
            if grep -lE "$BAD_COMMITS" "$f" >/dev/null 2>&1; then
                crit "git-URL pinned to malicious commit: $f" \
                    "This file pins a dependency to commit $BAD_COMMITS — the malicious payload host on github.com/tanstack/router. Even if the package name looks fine, the actual code fetched is the worm. Replace with a clean tagged release."
            fi
        done < "$WORK/giturl.list"
    done
}

# ---------------------------------------------------------------------------
# 7c. registry config sanity — flag non-standard registries in npm/bun/yarn
#     configs (a common worm tactic is to swap the registry to a typosquat).
# ---------------------------------------------------------------------------
scan_registry_config() {
    step "Scanning package-manager registry configs..."
    while IFS= read -r _h; do
        [ -n "$_h" ] || continue
        for f in "$_h/.npmrc" "$_h/.bunfig.toml" "$_h/.yarnrc" "$_h/.yarnrc.yml"; do
            [ -r "$f" ] || continue
            # extract registry-ish lines via awk (no sed)
            regs=$("$AWK" 'tolower($0) ~ /^[ \t]*(registry|npmregistryserver|npm-registry|registries)[ \t:=]/ { print }' "$f")
            [ -z "$regs" ] && continue
            # any line that mentions http(s) but not the canonical npm/yarn registries
            if printf '%s\n' "$regs" \
                 | grep -E 'https?://' \
                 | grep -vE 'registry\.npmjs\.org|registry\.yarnpkg\.com|127\.0\.0\.1|localhost' \
                 >/dev/null 2>&1; then
                review "non-standard registry in $f" \
                    "This config points your package manager at a registry that ISN'T npmjs.org / yarnpkg.com. Could be your company's internal mirror (fine) or a typosquat the worm planted (very bad). Open the file and confirm the URL is one your team set up."
                printf '%s\n' "$regs" | while IFS= read -r L; do
                    note "  $f: $L"
                done
            fi
        done
    done <<HOMES
$(enumerate_homes)
HOMES
}

# ---------------------------------------------------------------------------
# 7d. SSH authorized_keys + attack-window mtime — informational only.
#     The worm is known to drop SSH keys into authorized_keys; we list any
#     entry whose containing file was last modified after the disclosure
#     window opened (2026-05-11 19:00 UTC). Report-only — never deletes.
# ---------------------------------------------------------------------------
scan_ssh_and_window() {
    step "Scanning SSH authorized_keys + attack-window mtimes..."
    # POSIX-portable attack-window comparison via a reference file's mtime.
    _ref="$WORK/ref.attackwindow"
    if command -v touch >/dev/null 2>&1; then
        # Try GNU `touch -d`; fall back to BSD `touch -t`. If both fail, skip.
        if ! touch -d '2026-05-11 19:00:00 UTC' "$_ref" 2>/dev/null; then
            touch -t 202605111900 "$_ref" 2>/dev/null || _ref=""
        fi
    fi

    while IFS= read -r _h; do
        [ -n "$_h" ] || continue
        ak="$_h/.ssh/authorized_keys"
        if [ -r "$ak" ]; then
            note "$ak present (review entries manually if you didn't add them)"
            if [ -n "$_ref" ] && [ "$ak" -nt "$_ref" ]; then
                review "$ak modified within the attack window — review for unknown keys" \
                    "Your authorized_keys was touched on or after 2026-05-11 19:00 UTC (the disclosure window). Open the file and confirm every key line is one YOU added — the worm appends an attacker-controlled key for SSH access."
            fi
        fi
        if [ -n "$_ref" ]; then
            # Only flag persistence-relevant directories where ANY new file is
            # already a strong signal. We skip $HOME/.claude here because
            # legitimate Claude Code use writes hundreds of files there
            # post-disclosure (chats, paste-cache, projects), drowning real
            # signal in noise. Genuine .claude tampering shows up in the
            # hooks scan instead.
            for d in "$_h/.config/systemd/user" \
                     "$_h/Library/LaunchAgents" \
                     "$_h/.vscode"; do
                [ -d "$d" ] || continue
                _count=$(find "$d" -type f -newer "$_ref" 2>/dev/null | wc -l | tr -d ' ')
                [ "${_count:-0}" -gt 0 ] && \
                    note "$_count file(s) modified after 2026-05-11 19:00Z under $d (review if you didn't change them)"
            done
        fi
    done <<HOMES
$(enumerate_homes)
HOMES
}

# ---------------------------------------------------------------------------
# 7e. Python lockfile audit — Pipfile.lock, poetry.lock, requirements*.txt,
#     uv.lock — compared against pypi rows in the IOC table.
# ---------------------------------------------------------------------------
scan_python_lockfiles() {
    step "Scanning Python lockfiles (Pipfile.lock, poetry.lock, requirements*.txt, uv.lock)..."
    # Build a regex of compromised pypi names (escaped) for prefilter
    PYPI_NAME_REGEX=$("$AWK" -F'\t' '$1=="pypi"{print $2}' "$WORK/iocs.tsv" | paste -sd'|' -)
    [ -z "$PYPI_NAME_REGEX" ] && return

    for R in $ROOTS; do
        [ -d "$R" ] || continue
        sfind "$R" -type f \( \
            -name 'Pipfile.lock' -o -name 'poetry.lock' -o \
            -name 'uv.lock' -o -name 'requirements*.txt' -o \
            -name 'constraints*.txt' \
        \) -print > "$WORK/pylocks.list" 2>/dev/null

        while IFS= read -r f; do
            [ -r "$f" ] || continue
            grep -qE "$PYPI_NAME_REGEX" "$f" 2>/dev/null || continue
            # awk-based multi-line proximity check: find name, then look at
            # the next 8 lines for any of its bad versions. Covers
            # requirements.txt (pkg==v on one line), Pipfile.lock /
            # poetry.lock / uv.lock (name + version on adjacent lines).
            "$AWK" -F'\t' '$1=="pypi"{print $2"\t"$3}' "$WORK/iocs.tsv" \
              | while IFS="	" read -r pkg vers; do
                    [ -z "$vers" ] && continue
                    "$AWK" -v pkg="$pkg" -v vers="$vers" -v file="$f" '
                        BEGIN {
                            n = split(vers, varr, ",")
                        }
                        {
                            buf[NR % 9] = $0
                        }
                        # When we see the package name, check current line + previous 8
                        index($0, pkg) > 0 {
                            # combine a 9-line window ending at this line
                            window = ""
                            for (i = 0; i < 9; i++) {
                                idx = (NR - i) % 9
                                if (idx < 0) idx += 9
                                if ((NR - i) >= 1) window = buf[idx] "\n" window
                            }
                            for (i = 1; i <= n; i++) {
                                v = varr[i]
                                if (index(window, v) > 0) {
                                    print "PYTHON-LOCK compromised in " file " : " pkg "==" v
                                    matched[v] = 1
                                }
                            }
                        }
                    ' "$f" | sort -u | while IFS= read -r line; do
                        [ -n "$line" ] && crit "$line" \
                        "A Python lockfile pins a known-bad version. Anyone running 'pip/poetry/uv install' on this repo will fetch the worm. Bump or pin per the remediation table."
                    done
                done
        done < "$WORK/pylocks.list"
    done
}

# ---------------------------------------------------------------------------
# 8. filesystem IOC string scan
# ---------------------------------------------------------------------------
#
# SIGS contains the high-confidence advisory strings. The Session recipient ID
# is a 64-char hex blob that's vanishingly unlikely to false-positive in any
# real codebase. The bluff string is unique to the worm's NPM_TOKEN description.
SIGS='Shai-Hulud: Here We Go Again|A Mini Shai-Hulud has Appeared|A Mini Shai-Hulud|__DAEMONIZED|gh-token-monitor|ctf-scramble-v2|ctf-scramble|IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner|05f9e609d79eed391015e11380dee4b5c9ead0b6e2e7f0134e6e51767a87323026|filev2\.getsession\.org|git-tanstack\.com|api\.masscan\.cloud|transformers\.pyz|npm-token-monitor|tanstack_runner\.js|router_init\.js|router_runtime\.js|opensearch_init\.js|79ac49eedf774dd4b0cfa308722bc463cfe5885c|siridar-ghola|tleilaxu-ornithopter|Oxen Privacy Tech Foundation|With Love TeamPCP'

scan_strings() {
    step "Scanning filesystem for IOC strings..."
    if command -v rg >/dev/null 2>&1; then
        log "    (using ripgrep)"
        # Glob args. The exclude expansion happens via word-splitting of EXCLUDES.
        RG_GLOBS="--glob=*.{js,mjs,cjs,ts,tsx,py,sh,json,yaml,yml,service,timer,plist,toml}"
        for e in $EXCLUDES /var/lib/docker /var/lib/containers; do
            RG_GLOBS="$RG_GLOBS --glob=!${e}/**"
        done
        # advisory-text + self-exclude globs.
        # Anything Claude Code stores in .claude/{paste-cache,projects,tasks,todos}
        # is conversation/state captured by the IDE itself — it contains the
        # IOC strings only because the user discussed them. Likewise any file
        # whose basename starts with "shai-hulud-" or "shaiscan" is advisory
        # text we authored, never malware.
        RG_GLOBS="$RG_GLOBS --glob=!**/.claude/paste-cache/**"
        RG_GLOBS="$RG_GLOBS --glob=!**/.claude/projects/**"
        RG_GLOBS="$RG_GLOBS --glob=!**/.claude/tasks/**"
        RG_GLOBS="$RG_GLOBS --glob=!**/.claude/todos/**"
        RG_GLOBS="$RG_GLOBS --glob=!**/.claude/statsig/**"
        RG_GLOBS="$RG_GLOBS --glob=!**/shaiscan*"
        RG_GLOBS="$RG_GLOBS --glob=!**/shai-hulud*"
        RG_GLOBS="$RG_GLOBS --glob=!**/CVE-2026-45321*"
        RG_GLOBS="$RG_GLOBS --glob=!**/GHSA-g7cv-rxg3-hmpx*"
        _threads=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
        for R in $ROOTS; do
            [ -d "$R" ] || continue
            # shellcheck disable=SC2086
            rg -l -uu --no-messages -j "$_threads" $RG_GLOBS -e "$SIGS" "$R" 2>/dev/null \
              | while IFS= read -r f; do
                    # realpath self-exclude (handles symlinks / relative paths)
                    fr="$f"
                    if command -v realpath >/dev/null 2>&1; then
                        fr=$(realpath "$f" 2>/dev/null) || fr="$f"
                    fi
                    [ "$fr" = "$SELF_REAL" ] && continue
                    [ "$f"  = "$REPORT"    ] && continue
                    [ "$fr" = "$REPORT"    ] && continue
                    review "IOC string present: $f" \
                        "This file contains a worm IOC string. That ALONE doesn't mean it's malicious — it could be a security blog post, a reproducer, an advisory PDF, or a chat transcript. Open the file and read context around the match before treating it as compromise. (For confirmed-malicious code, look at the CRIT section for installed/lockfile/persistence hits.)"
                done
        done
        return
    fi

    log "    (ripgrep not found — falling back to find+grep)"
    for R in $ROOTS; do
        [ -d "$R" ] || continue
        sfind "$R" -type f \( \
            -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' -o \
            -name '*.tsx' -o -name '*.py' -o -name '*.sh' -o -name '*.json' -o \
            -name '*.yaml' -o -name '*.yml' -o -name '*.service' -o -name '*.timer' \
            -o -name '*.plist' -o -name '*.toml' \
        \) -print > "$WORK/files.list" 2>/dev/null

        while IFS= read -r f; do
            case "$f" in
                */.claude/paste-cache/*|*/.claude/projects/*|*/.claude/tasks/*|*/.claude/todos/*|*/.claude/statsig/*) continue ;;
                */shaiscan*|*/shai-hulud*|*/CVE-2026-45321*|*/GHSA-g7cv-rxg3-hmpx*) continue ;;
            esac
            fr="$f"
            if command -v realpath >/dev/null 2>&1; then
                fr=$(realpath "$f" 2>/dev/null) || fr="$f"
            fi
            [ "$fr" = "$SELF_REAL" ] && continue
            [ "$f"  = "$REPORT"    ] && continue
            [ "$fr" = "$REPORT"    ] && continue
            if grep -lE "$SIGS" "$f" >/dev/null 2>&1; then
                hit "IOC string present: $f"
            fi
        done < "$WORK/files.list"
    done
}

# ---------------------------------------------------------------------------
# Run all scans
# ---------------------------------------------------------------------------
log ""
log "${C_BOLD}${C_RED}  ╔════════════════════════════════════════════════════════════════════╗${C_RESET}"
log "${C_BOLD}${C_RED}  ║  IF THIS SCAN REPORTS HITS — DO NOT ROTATE TOKENS YET              ║${C_RESET}"
log "${C_RED}  ║  The worm watches for token revocation. Safe order:                ║${C_RESET}"
log "${C_RED}  ║    1) Unplug network  2) Image disk (optional)  3) Kill worm       ║${C_RESET}"
log "${C_RED}  ║    4) Remove .claude/.vscode/LaunchAgents/systemd hooks            ║${C_RESET}"
log "${C_RED}  ║    5) THEN rotate every credential — from a DIFFERENT clean PC     ║${C_RESET}"
log "${C_BOLD}${C_RED}  ╚════════════════════════════════════════════════════════════════════╝${C_RESET}"
log ""
log "  ${C_BOLD}${C_MAGENTA}shaiscan${C_RESET} ${C_DIM}v$VERSION${C_RESET}  ·  ${C_DIM}Mini Shai-Hulud detector (CVE-2026-45321)${C_RESET}  ·  ${C_DIM}read-only, passive${C_RESET}"
log "  ${C_DIM}env:${C_RESET} $([ "$IS_MACOS" = 1 ] && echo macOS || echo Linux) · awk=$AWK · sock=$NET_TOOL · dns=$DNS_TOOL · rg=$(command -v rg >/dev/null 2>&1 && echo yes || echo no)"
log "  ${C_DIM}roots:${C_RESET}$ROOTS"
log "  ${C_DIM}report:${C_RESET} $REPORT"
log "  ${C_DIM}legend:${C_RESET} ${C_RED}${C_BOLD}[CRIT]${C_RESET} confirmed · ${C_YELLOW}${C_BOLD}[REVIEW]${C_RESET} ambiguous · ${C_YELLOW}[CACHED]${C_RESET} cache-tarball · ${C_GREEN}${C_BOLD}[OK]${C_RESET} defense-detected · ${C_BLUE}[i]${C_RESET} info"

# Cheap root-size probe: count top-level entries per root + show df free space.
# We deliberately do NOT run `du -sh` here — it walks the whole tree and would
# cost as much as the scan itself. The entry-count is a 1-stat operation.
for _R in $ROOTS; do
    [ -d "$_R" ] || continue
    _topcount=$(find "$_R" -maxdepth 1 -mindepth 1 2>/dev/null | wc -l | tr -d ' ')
    _df=$(df -h "$_R" 2>/dev/null | "$AWK" 'NR==2{print $2" total, "$4" free"; exit}')
    log "  ${C_DIM}size hint:${C_RESET} $_R contains $_topcount top-level entries${_df:+ (${_df})}"
done
log "  ${C_DIM}tip:${C_RESET} prune slow paths with ${C_BOLD}-x DIR${C_RESET} or ${C_BOLD}export SHAISCAN_EXCLUDE=path1:path2${C_RESET}"
log ""

scan_processes
scan_persistence
scan_network
scan_hooks
scan_lockfiles
scan_git_urls
scan_node_modules
scan_caches
scan_python
scan_python_lockfiles
scan_registry_config
scan_ssh_and_window
scan_strings

# ---------------------------------------------------------------------------
# Build the found-packages list for the remediation table.
# Hit-line formats:
#   COMPROMISED in <path> : <name>@<ver>
#   INSTALLED compromised: <path>/node_modules/<name> (version=<ver>)
#   CACHED compromised tarball: <path>... (version=<ver>)
#   PYTHON compromised: <path>/<name>-<ver>.dist-info (version=<ver>)
# Parsed entirely in awk (no sed).
# ---------------------------------------------------------------------------
build_found_pkgs() {
    "$AWK" '
        function find_last_at_digit(s,    n, i, c) {
            n = length(s)
            for (i = n; i >= 1; i--) {
                if (substr(s, i, 1) == "@" && (i+1) <= n) {
                    c = substr(s, i+1, 1)
                    if (c >= "0" && c <= "9") return i
                }
            }
            return 0
        }

        # COMPROMISED in <path> : name@ver
        /^COMPROMISED in / {
            p = index($0, " : ")
            if (p > 0) {
                rest = substr($0, p + 3)
                k = find_last_at_digit(rest)
                if (k > 0) {
                    name = substr(rest, 1, k - 1)
                    ver  = substr(rest, k + 1)
                    print "npm\t" name "\t" ver
                }
            }
            next
        }

        # INSTALLED compromised: .../node_modules/<name> (version=<ver>)
        /^INSTALLED compromised: / {
            p = index($0, "node_modules/")
            if (p > 0) {
                rest = substr($0, p + length("node_modules/"))
                q = index(rest, " (version=")
                if (q > 0) {
                    name = substr(rest, 1, q - 1)
                    after = substr(rest, q + length(" (version="))
                    r = index(after, ")")
                    if (r > 0) {
                        ver = substr(after, 1, r - 1)
                        print "npm\t" name "\t" ver
                    }
                }
            }
            next
        }

        # CACHED ... (version=<ver>) — derive name by matching against IOC list at outer level
        /^CACHED compromised tarball: / {
            q = index($0, "(version=")
            if (q > 0) {
                after = substr($0, q + length("(version="))
                r = index(after, ")")
                if (r > 0) {
                    ver = substr(after, 1, r - 1)
                    # name extraction is unreliable from cache path; emit a
                    # placeholder row tagged so the table loop can resolve
                    # it from the path if needed. For now we leave name blank
                    # so the loop downstream skips it.
                }
            }
            next
        }

        # PYTHON compromised: .../<name>-<ver>.dist-info (version=<ver>)
        /^PYTHON compromised: / {
            q = index($0, "(version=")
            if (q > 0) {
                after = substr($0, q + length("(version="))
                r = index(after, ")")
                if (r > 0) {
                    ver = substr(after, 1, r - 1)
                    # find "/<name>-<ver>.dist-info " or ".egg-info "
                    # easiest: scan from end for ".dist-info " or ".egg-info "
                    head = substr($0, 1, q - 1)
                    # strip trailing " "
                    sub(/[ \t]+$/, "", head)
                    # strip trailing ".dist-info" or ".egg-info"
                    if (match(head, /\.(dist|egg)-info$/)) {
                        head = substr(head, 1, RSTART - 1)
                    }
                    # name-ver portion is everything after last "/"
                    sl = 0
                    for (i = length(head); i >= 1; i--) {
                        if (substr(head, i, 1) == "/") { sl = i; break }
                    }
                    if (sl > 0) {
                        nv = substr(head, sl + 1)
                        # strip trailing "-" + ver
                        suf = "-" ver
                        if (length(nv) > length(suf) && \
                            substr(nv, length(nv) - length(suf) + 1) == suf) {
                            name = substr(nv, 1, length(nv) - length(suf))
                            print "pypi\t" name "\t" ver
                        }
                    }
                }
            }
            next
        }
    ' "$HITS_FILE" | sort -u > "$WORK/found_pkgs.tsv"
}
build_found_pkgs

HIT_COUNT=$(wc -l < "$HITS_FILE" | tr -d ' ')
[ -z "$HIT_COUNT" ] && HIT_COUNT=0
CRIT_COUNT=$( [ -s "$WORK/crit.list"   ] && wc -l < "$WORK/crit.list"   | tr -d ' ' || echo 0)
REVIEW_COUNT=$( [ -s "$WORK/review.list" ] && wc -l < "$WORK/review.list" | tr -d ' ' || echo 0)
CACHED_COUNT=$( [ -s "$WORK/cached.list" ] && wc -l < "$WORK/cached.list" | tr -d ' ' || echo 0)
GOOD_COUNT=$(   [ -s "$WORK/good.list"   ] && wc -l < "$WORK/good.list"   | tr -d ' ' || echo 0)
ACTION_COUNT=$((CRIT_COUNT + REVIEW_COUNT))

build_remediation_table() {
    [ ! -s "$WORK/found_pkgs.tsv" ] && return
    printf '+----+-----------------------------------+----------------+----------------+-----------+\n'
    printf '| #  | Package                           | Found version  | Safe version   | Action    |\n'
    printf '+----+-----------------------------------+----------------+----------------+-----------+\n'
    n=0
    while IFS="	" read -r eco name ver; do
        [ -z "$name" ] && continue
        n=$((n+1))
        sa=$(get_safe "$eco" "$name")
        safe=$(printf '%s\n' "$sa" | "$AWK" -F'\t' '{print $1; exit}')
        act=$(printf '%s\n'  "$sa" | "$AWK" -F'\t' '{print $2; exit}')
        [ -z "$safe" ] && safe="unknown"
        [ -z "$act" ]  && act="manual"
        printf '| %-2s | %-33.33s | %-14.14s | %-14.14s | %-9.9s |\n' "$n" "$name" "$ver" "$safe" "$act"
    done < "$WORK/found_pkgs.tsv"
    printf '+----+-----------------------------------+----------------+----------------+-----------+\n'
}

# ---------------------------------------------------------------------------
# Write markdown report
# ---------------------------------------------------------------------------
emit_severity_section() {
    # $1 = heading, $2 = list file, $3 = why file, $4 = body description
    _h="$1"; _list="$2"; _why="$3"; _desc="$4"
    [ ! -s "$_list" ] && return
    echo "### $_h"
    echo
    echo "$_desc"
    echo
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "- \`$line\`"
        if [ -s "$_why" ]; then
            why=$("$AWK" -F'\t' -v m="$line" '$1==m{print $2; exit}' "$_why")
            [ -n "$why" ] && echo "  - $why"
        fi
    done < "$_list"
    echo
}

{
    echo "# Mini Shai-Hulud (CVE-2026-45321) — Scan Report"
    echo
    echo "> ## STOP — READ BEFORE ACTING ON ANY FINDING"
    echo ">"
    echo "> Mini Shai-Hulud carries a token-revocation tripwire. The bluff string"
    echo "> \`IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner\` is included with"
    echo "> stolen npm tokens to discourage rotation, and the payload installs a"
    echo "> watcher that polls token validity and reacts on revocation. If this"
    echo "> report lists CRIT/REVIEW findings, the **safe order** is:"
    echo ">"
    echo "> 1. **Disconnect** this host from the network first."
    echo "> 2. **Image** the disk if forensics matter (capture \`/tmp\` drops)."
    echo "> 3. **Kill** worm processes (\`gh-token-monitor\`, \`__DAEMONIZED\`, etc.)."
    echo "> 4. **Remove** \`SessionStart\` / \`folderOpen\` hooks under \`.claude\` /"
    echo ">    \`.vscode\` / \`LaunchAgents\` / \`systemd --user\`."
    echo "> 5. **Then** rotate every credential — **from a different, clean PC**."
    echo ">"
    echo "> Do NOT revoke tokens from this machine while it has network access."
    echo
    echo "- **Scanner:** \`$SELF_NAME v$VERSION\`"
    echo "- **Host:** \`$(uname -n)\` (\`$(uname -srm)\`)"
    echo "- **Date:** $(date -Iseconds 2>/dev/null || date)"
    echo "- **Roots:** \`$ROOTS\`"
    echo "- **Excludes:** \`$EXCLUDES\`"
    echo "- **Critical (act now):** **$CRIT_COUNT**"
    echo "- **Review (human eyes):** **$REVIEW_COUNT**"
    echo "- **Cached (clean cache):** **$CACHED_COUNT**"
    echo "- **Defensive measures detected:** **$GOOD_COUNT**"
    echo
    echo "> **Severity legend.**"
    echo "> *CRIT* = confirmed compromise — see red banner for the safe order."
    echo "> *REVIEW* = suspicious but ambiguous (e.g. an IOC string in a file that might be a security article, a transcript, or actual malware) — open the file and read context."
    echo "> *CACHED* = a bad tarball lives in a package-manager cache. Cache files don't run on their own; risk only materialises if a previous \`install\` unpacked it."
    echo "> *OK* = a defensive measure is **already in place** on this host (e.g. /etc/hosts blackholes a C2 domain). This is **good**, not scary."
    echo
    if [ "$ACTION_COUNT" = 0 ] && [ "$CACHED_COUNT" = 0 ]; then
        echo "## Verdict: CLEAN"
        echo
        echo "No indicators of compromise were found. See the **Hardening tutorial** below"
        echo "to lock things down so you stay clean."
    else
        if [ "$CRIT_COUNT" -gt 0 ]; then
            echo "## Verdict: COMPROMISE INDICATORS FOUND"
        else
            echo "## Verdict: REVIEW REQUIRED"
        fi
        echo
        if [ "$CRIT_COUNT" -gt 0 ]; then
            echo "**A compromise is suspected on this host.** Work the runbook below;"
            echo "do not shell-script your way through cleanup. **READ the red banner**"
            echo "in the terminal output before rotating any credentials."
            echo
        else
            echo "No confirmed-compromise indicators, but some findings need a human eye."
            echo "Open each REVIEW/CACHED line, read the WHY note, and decide if it's"
            echo "you, your team, or the worm."
            echo
        fi
        if [ -s "$WORK/found_pkgs.tsv" ]; then
            echo "### Compromised packages found"
            echo
            echo '```'
            build_remediation_table
            echo '```'
            echo
            echo "Action key:"
            echo "  - \`upgrade\`   — clean fixed version higher than the bad range; bump and reinstall."
            echo "  - \`downgrade\` — no clean post-incident release; pin to the last-known-good version."
            echo "  - \`remove\`    — package unpublished from the registry; remove the dependency."
            echo "  - \`unknown\`   — manual review required; consult GHSA-g7cv-rxg3-hmpx and your vendor."
            echo
        fi
        emit_severity_section "Critical (confirmed compromise — act now)" \
            "$WORK/crit.list" "$WORK/crit.why" \
            "Each line below is a finding the scanner is confident IS malicious. Do not delete files until you've followed the red-banner rotation order."
        emit_severity_section "Review (suspicious, needs your eyes)" \
            "$WORK/review.list" "$WORK/review.why" \
            "These findings COULD be malicious or COULD be benign (a security blog post, a chat transcript, your own legit hook). Open each file and read context around the IOC before treating it as compromise."
        emit_severity_section "Cached tarballs (clean the cache)" \
            "$WORK/cached.list" "$WORK/cached.why" \
            "A bad package is sitting in a package-manager cache directory. Cache files do not run on their own — they're a download record. Risk depends on whether a previous \`install\` unpacked them into a node_modules / site-packages dir (those show up under CRIT)."
        if [ "$GOOD_COUNT" -gt 0 ]; then
            emit_severity_section "Defensive measures already in place (good)" \
                "$WORK/good.list" "$WORK/good.why" \
                "These are NOT findings — they are blockers the worm would have to bypass. Keep them."
        fi
        cat <<'RB'
### Immediate response (do this in order)

1. **Isolate** the host from the network if practical. The worm has already done
   its harvest if it ran; isolation prevents *new* exfil from a missed process.

2. **Kill the worm:**

   ```sh
   pkill -9 -f gh-token-monitor 2>/dev/null
   pkill -9 -f ctf-scramble    2>/dev/null
   pkill -9 -f transformers.pyz 2>/dev/null
   pkill -9 -f __DAEMONIZED     2>/dev/null
   rm -f /tmp/transformers.pyz ~/.npm-token-monitor
   systemctl --user list-units --type=service --all   # inspect & disable suspicious
   # macOS:
   launchctl list | grep -Ei 'gh-token|shai-hulud'
   ```

3. **Rotate every credential the host had read access to.** Assume total compromise:
   - GitHub PATs (`gh auth status`)
   - npm tokens (`~/.npmrc` lines containing `_authToken`)
   - AWS keys (`~/.aws/credentials`)
   - SSH private keys (`~/.ssh/id_*`)
   - Cloud CLI tokens (gcloud, az, doctl, fly, vercel, netlify, supabase)
   - Anthropic / OpenAI / OpenRouter / HF API keys under `~/.config/*`
   - Browser session cookies for npm, GitHub, registry mirrors
   - **CI/CD secrets** — rotate every secret in every repo built on this host;
     the worm exfilled OIDC tokens directly from runner `/proc/<pid>/mem`.

4. **Audit your GitHub account** for repos you didn't create. The worm's exfil
   channel is repos pushed under the victim's own handle (`shai-hulud-*` or
   random slugs). Delete unexpected repos *and* check the audit log for
   repo-create events from unfamiliar IPs.

5. **Fix the dependency** — for each row in the table above:

   ```sh
   rm -rf node_modules
   rm -f package-lock.json bun.lock bun.lockb yarn.lock pnpm-lock.yaml
   bun pm cache rm  ||  npm cache clean --force  ||  pnpm store prune
   # bump or pin per the action column, then reinstall fresh
   ```

6. **Verify the fix** — re-run this scanner with `-r .` after reinstall. CRIT
   and REVIEW counts must be zero before considering the project safe to push.

7. **Cross-check with your package manager's audit** — shaiscan only knows the
   IOCs embedded in its own table. Your package manager pulls the live advisory
   feed and may flag advisories shaiscan doesn't have yet:

   ```sh
   bun audit                # bun >= 1.1
   npm audit
   pnpm audit
   yarn npm audit           # yarn berry
   ```

   Run both. Either tool alone misses things the other catches.
RB
    fi
    if [ -s "$INFO_FILE" ]; then
        echo
        echo "## Informational"
        echo
        echo '```'
        cat "$INFO_FILE"
        echo '```'
    fi
    echo
    cat <<'HARDEN'
## Hardening tutorial — make this host harder to hit next time

This appendix is printed on **every** report, clean or dirty. The goal is to
turn the worm's exfil path into a dead end so a future variant gets nowhere
even if the install step runs.

### 1. Blackhole the C2 in `/etc/hosts` (free, 30 seconds, works on every OS)

A blackhole entry tells your machine "this hostname lives at nowhere" — the
worm can resolve the name but every connection attempt fails instantly. This
is a **good** thing; do not be alarmed if the scanner reports `[OK]
/etc/hosts blackholes ...`.

**On Linux (any distro):**

```sh
# Open hosts file with your editor (vi / nano / micro / $EDITOR)
sudo $EDITOR /etc/hosts          # Debian/Ubuntu/Fedora/Arch
doas $EDITOR /etc/hosts          # Alpine / OpenBSD

# Append these lines, save, exit
0.0.0.0 git-tanstack.com
0.0.0.0 seed1.getsession.org
0.0.0.0 seed2.getsession.org
0.0.0.0 seed3.getsession.org
0.0.0.0 filev2.getsession.org
0.0.0.0 api.masscan.cloud
0.0.0.0 83.142.209.194        # not normally how hosts files work, but ok

# Verify
getent hosts git-tanstack.com    # should print: 0.0.0.0 git-tanstack.com
```

**On macOS:**

```sh
sudo $EDITOR /etc/hosts          # Touch ID prompt
# Append the same lines as above, save, exit

# Flush DNS cache so the new entries take effect immediately
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder

# Verify
dscacheutil -q host -a name git-tanstack.com   # should resolve to 0.0.0.0
```

**Why `0.0.0.0` and not `127.0.0.1`?** Both work, but `0.0.0.0` is better:
the connect() call fails instantly with EADDRNOTAVAIL instead of hitting your
own loopback (where a stray local listener could accidentally serve the
request). It also doesn't pollute local-service logs.

### 2. Disable npm/bun lifecycle scripts globally

The worm runs during the `postinstall` script of a compromised package.
Disabling lifecycle scripts shuts that door — packages that genuinely need
it (very few) get explicitly allowlisted.

```sh
# npm — global default
npm config set ignore-scripts true

# pnpm
pnpm config set ignore-scripts true

# yarn classic
yarn config set ignore-scripts true

# bun — per project, via package.json
#   "trustedDependencies": ["pkg-that-genuinely-needs-postinstall"]
```

### 3. Quarantine new package versions for 7 days

Most supply-chain worms are caught within hours. A 7-day minimum-age policy
means you skip the danger window entirely.

```sh
# npm
npm config set before "$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)"

# bun — in bunfig.toml
#   [install]
#   cooldown = "7d"
```

### 4. Run installs as a dedicated unprivileged UID

The single biggest win: the install step has no creds to steal. Create a
`fetcher` user with an empty home, no SSH keys, no `~/.npmrc` token. Run
every `install` through `sudo -u fetcher`. The postinstall script runs as
`fetcher`, finds nothing worth exfiltrating, and the worm's harvest comes
back empty.

### 5. Schedule a weekly re-scan

```sh
# crontab -e   (every Monday 09:30 local)
30 9 * * 1 /path/to/shaiscan.sh -A -q
```

### 6. Watch the advisory channels

- GHSA-g7cv-rxg3-hmpx (the official advisory)
- Your package manager's audit feed (`bun audit` / `npm audit` / `pnpm audit` /
  `yarn npm audit`) — run weekly.

HARDEN
    echo
    echo "## References"
    echo
    echo "- GHSA-g7cv-rxg3-hmpx (search GitHub Advisory Database)"
    echo "- CVE-2026-45321"
    echo
    echo "## IOC + Remediation database"
    echo
    echo '```'
    echo "# IOC table (compromised name + exact bad versions)"
    cat "$WORK/iocs.tsv"
    echo
    echo "# Remediation table (name -> safe version + action)"
    cat "$WORK/remediation.tsv"
    echo '```'
} > "$REPORT"

# ---------------------------------------------------------------------------
# Optional JSON sidecar — escape via awk (no sed)
# ---------------------------------------------------------------------------
if [ "$JSON" = 1 ]; then
    JREPORT="${REPORT%.md}.json"
    {
        printf '{"scanner":"%s","version":"%s","host":"%s","date":"%s","hits":%s,"roots":"%s","excludes":"%s","hit_lines":[' \
            "$SELF_NAME" "$VERSION" "$(uname -n)" \
            "$(date -Iseconds 2>/dev/null || date)" \
            "$HIT_COUNT" "$ROOTS" "$EXCLUDES"
        first=1
        while IFS= read -r L; do
            # JSON-escape backslash and double-quote via awk
            esc=$(printf '%s' "$L" | "$AWK" '{
                s = $0
                out = ""
                n = length(s)
                for (i = 1; i <= n; i++) {
                    c = substr(s, i, 1)
                    if (c == "\\") out = out "\\\\"
                    else if (c == "\"") out = out "\\\""
                    else out = out c
                }
                print out
            }')
            if [ $first = 1 ]; then first=0; else printf ','; fi
            printf '"%s"' "$esc"
        done < "$HITS_FILE"
        printf ']}\n'
    } > "$JREPORT"
    log "JSON: $JREPORT"
fi

log ""
log "  ${C_BOLD}${C_CYAN}Summary${C_RESET}"
log "    ${C_RED}${C_BOLD}CRIT   :${C_RESET} $CRIT_COUNT"
log "    ${C_YELLOW}${C_BOLD}REVIEW :${C_RESET} $REVIEW_COUNT"
log "    ${C_YELLOW}CACHED :${C_RESET} $CACHED_COUNT"
log "    ${C_GREEN}${C_BOLD}OK     :${C_RESET} $GOOD_COUNT  ${C_DIM}(defensive measures detected — not findings)${C_RESET}"

_dump_list() {
    _label="$1"; _color="$2"; _file="$3"
    [ -s "$_file" ] || return 0
    log "  ${_color}${_label}${C_RESET}"
    while IFS= read -r _l; do
        [ -z "$_l" ] && continue
        log "    ${C_DIM}-${C_RESET} $_l"
    done < "$_file"
}
_dump_list "CRIT details:"   "$C_RED$C_BOLD"   "$WORK/crit.list"
_dump_list "REVIEW details:" "$C_YELLOW$C_BOLD" "$WORK/review.list"
_dump_list "CACHED details:" "$C_YELLOW"        "$WORK/cached.list"
_dump_list "OK (defenses already in place):" "$C_GREEN$C_BOLD" "$WORK/good.list"

log ""
if [ "$ACTION_COUNT" = 0 ] && [ "$CACHED_COUNT" = 0 ]; then
    log "  ${C_DIM}Tip:${C_RESET} complement this scanner with your package manager's audit:"
    log "    ${C_DIM}  bun audit  ·  npm audit  ·  pnpm audit  ·  yarn npm audit${C_RESET}"
    log ""
fi
log "Report: $REPORT"

# Exit code reflects action-required findings only. CACHED/OK/INFO do NOT
# fail CI — a cache file lingering on disk isn't a compromise on its own.
[ "$ACTION_COUNT" = 0 ] && exit 0 || exit 1

# =============================================================================
# EDUCATIONAL FOOTER — NETWORK-SIDE PREVENTION  (defender's playbook)
# =============================================================================
#
# This scanner *detects* Mini Shai-Hulud-class compromises *after* they happen.
# Below is the "don't get hit in the first place" reference. Priority order:
# tier-1 (MUST) blocks the exfil path, tier-2 (SHOULD) shrinks blast radius,
# tier-3 (NICE) catches future variants.
#
# Root principle: THE INSTALL STEP IS WHERE THE WORM RUNS. Every defense
# either (a) prevents the install from running arbitrary code, (b) prevents
# the arbitrary code from reaching the network, or (c) prevents the arbitrary
# code from reaching credentials worth stealing.
#
# TIER 1 — MUST
#   1A. Dedicated `fetcher` UID with NO credentials in its home. Wrap installs:
#         doas -u fetcher sh -c "cd '$PWD' && bun install --frozen-lockfile"
#   1B. nftables egress allowlist scoped by `meta skuid`. Allow registry CIDRs
#       (npmjs.org via Fastly, pypi via Fastly, GitHub /meta endpoint) + DNS;
#       drop everything else from the fetcher UID.
#   1C. Disable lifecycle scripts globally:
#         npm config set ignore-scripts true
#         bun: trustedDependencies in package.json (allowlist by name)
#         pip: pip install --only-binary=:all:
#
# TIER 2 — SHOULD
#   2A. Bubblewrap the install with --unshare-all + explicit --bind mounts.
#       WARNING: bwrap sets PR_SET_NO_NEW_PRIVS irreversibly on its children —
#       only wrap individual `install` invocations, never a global binary.
#   2B. DNS-blackhole known C2 in Unbound RPZ / /etc/hosts:
#         0.0.0.0 git-tanstack.com
#         0.0.0.0 seed1.getsession.org
#         0.0.0.0 filev2.getsession.org
#         0.0.0.0 api.masscan.cloud
#         0.0.0.0 83.142.209.194
#   2C. minimumReleaseAge quarantine: don't install versions younger than 7d.
#         npm config set before "$(date -d '7 days ago' -Iseconds)"
#         bun: cooldown = "7d" in bunfig.toml [install]
#   2D. `npm audit signatures` / Sigstore provenance check on every install.
#
# TIER 3 — NICE
#   3A. bpftrace connect-audit on node/bun/npm/pip processes during install.
#   3B. Heuristic version scorer (long postinstall, base64+eval combo,
#       publication burst, loss of provenance vs prior version).
#   3C. 30/60/90-day credential rotation cadence.
#   3D. Weekly cron: `30 9 * * 1 /path/to/shaiscan.sh -A -q`
#
# IF SCANNER REPORTS A HIT: open the IR runbook in your own incident-response
# doc; do NOT begin remediation by deleting node_modules — capture the dropped
# files (/tmp/transformers.pyz, the systemd unit, ~/.npm-token-monitor) first.
# They have forensic value.
#
# =============================================================================
