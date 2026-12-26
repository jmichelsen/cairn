#!/usr/bin/env bash
# install.sh - single-entry setup for Cairn (backup monitor).
#
#   ./install.sh                 # interactive; asks role (home | vault) + a few questions
#   ./install.sh home            # this box = control plane + dashboard + local agent
#   ./install.sh vault [--config vault-install.conf]   # this box = remote reporting agent
#   ./install.sh home --add-vault  # add a remote vault to an ALREADY-set-up home (skips home setup)
#   ./install.sh home --replication [--vault-ssh user@host[:port]] [--home-port N]  # set up the nightly vault-pull replication
#   ./install.sh home --configure  # re-run config on an existing install (DESTRUCTIVE: regenerates tokens)
#   ./install.sh --rename-agent NEW  # rename THIS box's agent, keeping its history (run on the dashboard's box)
#   ./install.sh --update        # refresh the code and restart the agent, keeping every setting
#   ./install.sh --check         # preflight only, change nothing
#
# Flags: --yes/-y (accept defaults, no prompts; adds no optional tools), --role home|vault,
#   --api-url URL (the URL a vault uses to reach this home), --vault-ssh user@host[:port],
#   --vault-port N, --home-port N, --smart-detail (scoped smartctl wrapper for SMART detail).
#
# Design: you run ONE command, answer a few questions, and elevate ONCE (a single sudo for the
# borg/backupninja read-access + linger). Everything else - build, config, start - runs as your
# normal user. Re-running is idempotent (existing tokens/config are kept).
#
# HOME can optionally provision a remote VAULT during setup: either it writes a
# vault-install.conf bundle for you to copy, or - if the vault is reachable over SSH - it can
# ssh-copy-id (so home always connects by key) and push+run the vault install for you.
set -euo pipefail
# Debian keeps sanoid/syncoid, backupninja and zfs in /usr/sbin, which a normal user's PATH lacks.
case ":$PATH:" in *:/usr/sbin:*) ;; *) PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin" ;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"

# prompt source: the controlling terminal if we truly have one, else stdin (so pipes/CI don't error)
if ( : </dev/tty ) 2>/dev/null; then TTY=/dev/tty; else TTY=/dev/stdin; fi

# ---------------- ui ----------------
say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
ok()   { printf '   \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '   \033[33m! %s\033[0m\n' "$*"; }
die()  { printf '\033[31mFATAL: %s\033[0m\n' "$*" >&2; exit 1; }
ask()  { local __v="$1" __p="$2" __d="${3:-}" __a; if [ "$YES" = 1 ]; then printf -v "$__v" '%s' "$__d"; return; fi
         read -r -p "   $__p${__d:+ [$__d]}: " __a <"$TTY" || true; printf -v "$__v" '%s' "${__a:-$__d}"; }
askyn(){ local __p="$1" __d="${2:-y}" __a; if [ "$YES" = 1 ]; then [ "$__d" = y ]; return; fi
         read -r -p "   $__p [$([ "$__d" = y ] && echo Y/n || echo y/N)]: " __a <"$TTY" || true
         __a="${__a:-$__d}"; [[ "$__a" =~ ^[Yy] ]]; }
gen()  { openssl rand -hex 32 2>/dev/null || { head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }; }
# normalize a URL the user typed: add https:// if no scheme, strip a trailing slash. Blank stays blank.
# (urllib in the agent REQUIRES a scheme, so a bare `host.example.com` would otherwise break it.)
normurl(){ local u="${1:-}"; [ -z "$u" ] && { printf ''; return; }
           case "$u" in http://*|https://*) ;; *) u="https://$u";; esac; printf '%s' "${u%/}"; }

# ---------------- packages / prerequisites ----------------
PKG=""  # detected package manager
detect_pkg() { for m in apt-get dnf yum pacman zypper; do command -v "$m" >/dev/null && { PKG="$m"; return; }; done; }
_sudo_primed=0
prime_sudo() { [ "$_sudo_primed" = 1 ] && return; sudo -v || die "sudo required to install packages / grant access"; _sudo_primed=1; }
# SSH to the vault on a non-standard port: --vault-port N, or user@host:port wherever a vault ssh target
# is asked for. Every home->vault ssh/scp/rsync/ssh-copy-id goes through these.
split_vault_port() {  # VAULT_SSH="user@host:2222" -> VAULT_SSH=user@host, VAULT_PORT=2222
  if [[ "$VAULT_SSH" =~ ^(.+):([0-9]+)$ ]]; then VAULT_SSH="${BASH_REMATCH[1]}"; VAULT_PORT="${BASH_REMATCH[2]}"; fi
}
vssh()    { ssh ${VAULT_PORT:+-p "$VAULT_PORT"} "$@"; }
vscp()    { scp ${VAULT_PORT:+-P "$VAULT_PORT"} "$@"; }
vrsync()  { rsync ${VAULT_PORT:+-e "ssh -p $VAULT_PORT"} "$@"; }
vcopyid() { ssh-copy-id ${VAULT_PORT:+-p "$VAULT_PORT"} "$@"; }
# the port THIS host's sshd listens on (for the vault's pull back to home); 22 if not configured
local_sshd_port() {
  local p; p="$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
                | awk 'tolower($1)=="port"{print $2; exit}')"
  printf '%s' "${p:-22}"
}

# This box's agent name, as the agent sees it: the unit's Environment= wins over cairn.env; unset = local.
this_agent_name() {
  local n; n="$(sed -n 's/^Environment=CAIRN_AGENT_NAME=//p' "$HOME/.config/systemd/user/cairn-agent.service" 2>/dev/null | tail -1)"
  [ -n "$n" ] || n="$(sed -n 's/^CAIRN_AGENT_NAME=//p' "$HERE/config/cairn.env" 2>/dev/null | sed 's/[[:space:]]#.*//' | tail -1)"
  printf '%s' "${n:-local}"
}

# Add a zfs-local to the VAULT's targets.yaml for each pulled dataset nothing there watches yet.
# $1 = vault ssh target, $2 = the SET lines ("name source dest raw"). Appends only when `targets:` is
# the file's last top-level key (keeping its list indentation) and the result still parses with the
# new entries in it; otherwise prints the entries to add by hand.
ensure_vault_targets() {
  local ssh_t="$1" sets="$2" me cur out rc
  me="$(this_agent_name)"
  cur="$(vssh "$ssh_t" 'cat ~/cairn/config/targets.yaml 2>/dev/null')" || cur=""
  [ -n "$cur" ] || { info "vault has no ~/cairn/config/targets.yaml yet - add a zfs-local per pulled dataset there (see docs/targets.md)"; return 0; }
  out="$(VT="$cur" SETS="$sets" ME="$me" python3 - 3>&1 1>&2 <<'PY'
import os, re, sys, yaml
text = os.environ["VT"]
try:
    cfg = yaml.safe_load(text) or {}
except Exception as e:
    print(f"   ! the vault's targets.yaml doesn't parse ({e}); not touching it"); sys.exit(4)
have = {t.get("source") for t in (cfg.get("targets") or []) if isinstance(t, dict) and t.get("type") == "zfs-local"}
names = {t.get("name") for t in (cfg.get("targets") or []) if isinstance(t, dict)}
add = []
for ln in os.environ["SETS"].splitlines():
    f = ln.split()
    if len(f) >= 3 and f[2] not in have:
        n = f[0] if f[0] not in names else f[0] + "_copy"
        add.append("{ name: %s, type: zfs-local, source: %s, source_agent: %s }" % (n, f[2], os.environ["ME"]))
if not add:
    sys.exit(3)
lines = text.rstrip("\n").split("\n")
tops = [i for i, l in enumerate(lines) if re.match(r"^[A-Za-z_][\w-]*:", l)]
ti = next((i for i in tops if lines[i].startswith("targets:")), None)
items = [re.match(r"^(\s*)- ", l) for l in lines[ti + 1:]] if ti is not None else []
indent = next((m.group(1) for m in items if m), "  ")
new = text.rstrip("\n") + "\n" + "".join(f"{indent}- {a}\n" for a in add)
ok = ti is not None and tops[-1] == ti
if ok:
    try:
        chk = yaml.safe_load(new)
        ok = sum(1 for t in chk.get("targets") or [] if isinstance(t, dict)) == len(cfg.get("targets") or []) + len(add)
    except Exception:
        ok = False
for a in add:
    print(f"     {indent}- {a}")
if not ok:
    print("   ! can't append safely (targets: isn't the last section); add the lines above by hand"); sys.exit(4)
os.write(3, new.encode())
PY
)"; rc=$?
  case "$rc" in
    3) ok "vault targets.yaml already watches every pulled dataset" ;;
    0) if askyn "add these to the vault's targets.yaml (backup kept) and restart its agent?" y; then
         printf '%s' "$out" | vssh "$ssh_t" 'cd ~/cairn/config && cp -a targets.yaml targets.yaml.bak-$(date +%Y%m%d-%H%M%S) && cat > targets.yaml.new && mv targets.yaml.new targets.yaml && systemctl --user restart cairn-agent' \
           && ok "vault targets.yaml updated, agent restarted" || warn "couldn't update the vault's targets.yaml - add the lines above by hand"
       fi ;;
    *) warn "vault targets.yaml not changed" ;;
  esac
}

# Record the vault's ssh address in cairn.env (CAIRN_VAULT_SSH, comma-separated for several) so
# `phase1/doctor.py` on home can check it over ssh without being told where it is.
remember_vault() {
  local f="$HERE/config/cairn.env" v="$1${VAULT_PORT:+:$VAULT_PORT}" cur
  [ -f "$f" ] && [ -n "$1" ] || return 0
  cur="$(sed -n 's/^CAIRN_VAULT_SSH=//p' "$f" | head -1 | sed 's/[[:space:]]*#.*//; s/[[:space:]]*$//')"
  case ",$cur," in *",$v,"*) return 0 ;; esac
  if [ -n "$cur" ]; then sed -i "s|^CAIRN_VAULT_SSH=.*|CAIRN_VAULT_SSH=$cur,$v|" "$f"
  else printf '\n# where phase1/doctor.py finds the vault(s) to check over ssh (user@host[:port], comma-separated)\nCAIRN_VAULT_SSH=%s\n' "$v" >> "$f"; fi
}

# ZFS delegation for the agent's user, derived from THIS host's targets.yaml by phase1/zfs-perms.py:
# shows what each dataset needs and why, then (on a yes) grants only the missing REQUIRED ones.
ensure_zfs_perms() {
  command -v zfs >/dev/null 2>&1 && [ -f "$HERE/config/targets.yaml" ] || return 0
  say "Checking ZFS permissions for $USER"
  python3 "$HERE/phase1/zfs-perms.py" --targets "$HERE/config/targets.yaml" && return 0
  if askyn "grant the missing ZFS permissions now (sudo zfs allow, no destroy)?" y; then
    prime_sudo
    python3 "$HERE/phase1/zfs-perms.py" --targets "$HERE/config/targets.yaml" --apply \
      || warn "some ZFS permissions are still missing - see above"
  else info "later: phase1/zfs-perms.py --apply   (re-run any time after editing targets.yaml)"; fi
}
# Snapshot schedule: phase1/sanoid-setup.py asks what each dataset cairn watches here should get
# (sanoid's example policies) and appends the entries to sanoid.conf, after saving a backup.
ensure_sanoid() {
  command -v zfs >/dev/null 2>&1 && command -v sanoid >/dev/null 2>&1 || return 0
  say "Snapshot schedule (sanoid)"
  local yes=(); [ "$YES" = 1 ] && yes=(--yes)
  python3 "$HERE/phase1/sanoid-setup.py" ${yes[@]+"${yes[@]}"} \
    || warn "sanoid setup didn't finish - re-run any time: phase1/sanoid-setup.py"
}
_pkg_do() {  # run the package manager for "$@"; return its exit status (never dies)
  case "$PKG" in
    apt-get) sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf|yum) sudo "$PKG" install -y "$@" ;;
    pacman)  sudo pacman -Sy --noconfirm "$@" ;;
    zypper)  sudo zypper -n install "$@" ;;
    *) return 127 ;;
  esac
}
pkg_install() {  # required package(s): die on failure
  [ $# -gt 0 ] || return 0
  [ -n "$PKG" ] || die "no supported package manager found - install manually: $*"
  prime_sudo
  say "Installing missing packages: $*"
  _pkg_do "$@" || die "package install failed ($PKG install $*)"
}
# cmd->package name differs per distro; we target apt/Debian primarily (as requested) with fallbacks.
pkgname() { case "$1:$PKG" in
    yaml:apt-get) echo python3-yaml;;  yaml:*) echo python3-pyyaml;;
    docker:apt-get) echo docker.io;;   docker:*) echo docker;;
    compose:*) if [ "$RUNTIME" = podman ]; then echo podman-compose
               elif [ "$PKG" = apt-get ]; then echo docker-compose-v2; else echo docker-compose; fi;;
    syncoid:*) echo sanoid;;            # the sanoid package ships both sanoid + syncoid
    borg:*) echo borgbackup;;           # command is `borg`, package is borgbackup
    *) echo "$1";; esac; }
ensure() {  # ensure "check-cmd" pkgkey "human hint" -> installs pkg if the check fails
  local chk="$1" key="$2"; eval "$chk" 2>/dev/null && return 0
  local p; p="$(pkgname "$key")"
  if [ "$YES" = 1 ] || askyn "install missing prerequisite '$p'?" y; then pkg_install "$p"; eval "$chk" 2>/dev/null || die "'$key' still unavailable after installing $p"; else die "prerequisite '$key' missing"; fi
}
ensure_opt() {  # optional tool: offer to install, but WARN (never die) if missing/declined/failed -
  # cairn just reports nothing for a backup tool this host doesn't have.
  local chk="$1" key="$2" why="$3"; eval "$chk" 2>/dev/null && { ok "$key ready"; return 0; }
  local p; p="$(pkgname "$key")"
  if [ -z "$PKG" ]; then warn "no package manager - install '$key' manually ($why)"; return 0; fi
  # "optional" means install what THIS host actually uses. A non-interactive run (--yes, e.g. an
  # update) must NOT pull every backup tool onto a host that doesn't use it, so default a MISSING
  # optional tool to NO there. Tools already present are handled above and are unaffected. To add one
  # non-interactively, install it first (then it shows "ready") or run the installer interactively.
  if [ "$YES" = 1 ]; then warn "skipped '$key' (not installed; --yes adds no optional tools) - $why"; return 0; fi
  if askyn "install '$p'? (enables: $why)" y; then
    if prime_sudo && _pkg_do "$p" && eval "$chk" 2>/dev/null; then ok "$key ready"; else
      warn "'$key' not installed - $why unavailable until it is present"; fi
  else warn "skipped '$key' - $why unavailable until installed"; fi
}
ensure_httm() {  # httm is NOT in a distro repo (Rust tool), but its GitHub releases ship a .deb/.rpm.
  command -v httm >/dev/null 2>&1 && { ok "httm ready"; return 0; }
  # Pick the package type this distro+arch can install directly (releases are x86_64/amd64 only).
  local ext="" arch; arch="$(uname -m)"
  if [ "$arch" = x86_64 ] || [ "$arch" = amd64 ]; then
    case "$PKG" in apt-get) ext=.deb;; dnf|yum|zypper) ext=.rpm;; esac
  fi
  # httm is optional: a non-interactive run (--yes) does not add it (see ensure_opt rationale).
  if [ -n "$ext" ] && [ "$YES" != 1 ] && command -v curl >/dev/null 2>&1 \
     && askyn "install httm (recovery-point catalog) from its GitHub releases?" y; then
    local api url tmpd rc=1
    api="$(curl -fsSL -H 'Accept: application/vnd.github+json' -A cairn-install \
           https://api.github.com/repos/kimono-koans/httm/releases/latest 2>/dev/null)"
    url="$(printf '%s' "$api" | python3 -c "import sys,json
ext=sys.argv[1]; d=json.load(sys.stdin)
c=[a['browser_download_url'] for a in d.get('assets',[])
   if a['name'].endswith(ext) and ('amd64' in a['name'] or 'x86_64' in a['name'])]
print(c[0] if c else '')" "$ext" 2>/dev/null)"
    if [ -n "$url" ]; then
      tmpd="$(mktemp -d)"; local f="$tmpd/httm$ext"
      if curl -fsSL -o "$f" "$url"; then
        say "installing httm from $(basename "$url")"
        case "$ext" in
          .deb) sudo dpkg -i "$f" >/dev/null 2>&1 || sudo apt-get -f install -y >/dev/null 2>&1 || true ;;
          .rpm) sudo "$PKG" install -y "$f" >/dev/null 2>&1 || sudo rpm -i "$f" >/dev/null 2>&1 || true ;;
        esac
      fi
      rm -rf "$tmpd"
    fi
    command -v httm >/dev/null 2>&1 && { ok "httm installed ($(httm --version 2>/dev/null | head -1))"; return 0; }
    warn "httm auto-install did not complete (network/permissions?) - falling back to manual"
  fi
  warn "httm not found - the recovery-point catalog (points / deleted-file / version search) needs it"
  info "install a .deb/.rpm from https://github.com/kimono-koans/httm/releases, or 'cargo install httm'"
}
# Container runtime: Docker, or Podman (either native `podman` or its `docker` CLI emulation from
# podman-docker). Podman is daemonless, so `docker info` succeeds without any service running, but
# `compose` (docker-compose as podman's provider) talks to the Docker-compatible API socket, which
# podman only serves while podman.socket is active. Podman also has no daemon to bring
# `restart: unless-stopped` containers back after a reboot - podman-restart.service does that.
RUNTIME=docker; CTR=docker
if docker --version 2>/dev/null | grep -qi podman; then RUNTIME=podman
elif ! command -v docker >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then RUNTIME=podman; CTR=podman; fi
# docker CLI access: daemon is root; if this user isn't in the docker group, install-time docker runs
# via sudo (and we add the user to the group for future sudoless use - takes effect next login).
DOCKER_SUDO=0
dc()  { if [ "$DOCKER_SUDO" = 1 ]; then sudo "$CTR" compose "$@"; else "$CTR" compose "$@"; fi; }
dps() { if [ "$DOCKER_SUDO" = 1 ]; then sudo "$CTR" ps "$@"; else "$CTR" ps "$@"; fi; }
API_NAMES='cairn|cairn-api-1|cairn_api_1'   # docker-compose vs podman-compose container naming
ensure_podman_access() {
  # rootless (install.sh refuses root): per-user socket + restart unit, and linger so they keep
  # running without a login session
  systemctl --user enable --now podman.socket podman-restart.service >/dev/null 2>&1 \
    || die "could not start the user podman.socket - check 'systemctl --user status podman.socket'"
  loginctl enable-linger "$USER" 2>/dev/null || { prime_sudo; sudo loginctl enable-linger "$USER"; } \
    || warn "could not enable linger for $USER - cairn stops when you log out"
  ok "podman socket + restart-on-boot enabled"
}
ensure_docker_access() {
  [ "$RUNTIME" = podman ] && { ensure_podman_access; return 0; }
  docker info >/dev/null 2>&1 && return 0
  sudo -n true 2>/dev/null || prime_sudo
  sudo systemctl enable --now docker 2>/dev/null || true
  if sudo docker info >/dev/null 2>&1; then
    DOCKER_SUDO=1
    getent group docker >/dev/null && ! id -nG "$USER" | tr ' ' '\n' | grep -qx docker \
      && { sudo usermod -aG docker "$USER"; warn "added $USER to the 'docker' group - log out/in for sudoless docker later"; }
  else die "docker installed but the daemon isn't reachable even via sudo - check 'systemctl status docker'"; fi
}

# ---------------- args ----------------
ROLE=""; CONFIG_IN=""; YES=0; SMART_DETAIL=0; CHECK=0; API_URL=""; VAULT_SSH=""; VAULT_PORT=""; HOME_PORT=""; ADD_VAULT=0; RECONFIGURE=0; REPLICATION=0; UPDATE=0; RENAME_TO=""
while [ $# -gt 0 ]; do case "$1" in
  home|vault) ROLE="$1";;
  --role) ROLE="$2"; shift;;
  --config) CONFIG_IN="$2"; shift;;
  --api-url) API_URL="$2"; shift;;
  --vault-ssh) VAULT_SSH="$2"; shift;;
  --vault-port) VAULT_PORT="$2"; shift;;
  --home-port) HOME_PORT="$2"; shift;;
  --add-vault) ADD_VAULT=1;;
  --replication) REPLICATION=1;;
  --configure|--reconfigure) RECONFIGURE=1;;
  --smart-detail) SMART_DETAIL=1;;
  --update) UPDATE=1; YES=1;;   # non-interactive code refresh: keep every existing setting, restart
  --rename-agent) RENAME_TO="${2:-}"; [ -n "$RENAME_TO" ] || die "--rename-agent needs the new name"; shift;;
  --yes|-y) YES=1;;
  --check) CHECK=1;;
  -h|--help) awk 'NR>1 && !/^#/{exit} NR>1{print}' "$0"; exit 0;;
  *) die "unknown arg: $1 (try --help)";;
esac; shift; done
[ -n "$CONFIG_IN" ] && [ -z "$ROLE" ] && ROLE=vault
split_vault_port
{ [ "$ADD_VAULT" = 1 ] || [ "$RECONFIGURE" = 1 ] || [ "$REPLICATION" = 1 ]; } && [ -z "$ROLE" ] && ROLE=home
detect_pkg

# ---------------- update: a fast, role-agnostic path that skips preflight entirely ----------------
code_runs() {   # is all the code the agent loads in folder $1, and does this box's Python parse it?
  python3 - "$1" <<'PY'
import sys
for f in ("agent.py", "phase1/collector.py", "phase1/drill.py", "phase1/sanoid_parser.py"):
    f = sys.argv[1] + "/" + f
    try:
        compile(open(f, encoding="utf-8").read(), f, "exec")
    except (OSError, SyntaxError, ValueError) as e:
        sys.exit(f"   {f}: {e}")
PY
}
self_update_code() {
  # Refresh the code in $HERE, NEVER touching config/ (user settings). git pull for a checkout, else a
  # GitHub tarball for an rsync-provisioned copy (e.g. a vault). Returns 1, with a warning, when the new
  # code isn't in place.
  local url="${CAIRN_REPO_URL:-https://github.com/jmichelsen/cairn}" out
  if [ -d "$HERE/.git" ]; then
    say "Updating code (git) in $HERE"
    if out="$(git -C "$HERE" pull --ff-only 2>&1)"; then
      ok "code updated to $(git -C "$HERE" rev-parse --short HEAD 2>/dev/null)"
    else
      warn "git pull --ff-only failed (local changes, diverged, no network or a full disk) - resolve by hand:"
      printf '%s\n' "$out" | tail -5; return 1
    fi
  else
    say "Updating code (tarball) from $url"
    command -v curl >/dev/null 2>&1 || { warn "curl missing - cannot fetch update"; return 1; }
    # Unpacked beside the running code and moved in only when all of it is there and parses: unpacking over
    # it on a full disk leaves an agent that can't start. A move within one filesystem needs no more space.
    local tb new f rc=0
    tb="$(mktemp -d "$HERE/.update.XXXXXX")" || { warn "can't write to $HERE - code NOT updated"; return 1; }
    new="$tb/new"
    if mkdir "$new" && curl -fsSL "$url/archive/refs/heads/main.tar.gz" -o "$tb/c.tgz" \
       && tar -xzf "$tb/c.tgz" -C "$new" --strip-components=1 --exclude='*/config' && code_runs "$new"; then
      while IFS= read -r -d '' f; do
        mkdir -p "$HERE/$(dirname "$f")" && mv -fT "$new/$f" "$HERE/$f" || { rc=1; break; }
      done < <(cd "$new" && find . ! -type d -print0)
      if [ "$rc" = 0 ]; then ok "code updated from tarball (config preserved)"
      else warn "couldn't put $f in place - the code in $HERE is part old, part new: run this again"; fi
    else warn "couldn't fetch/unpack $url tarball - code NOT updated"; rc=1; fi
    rm -rf "$tb"
    [ "$rc" = 0 ] || return 1
  fi
  # Ensure the executable bit on scripts systemd/ssh invoke DIRECTLY (a tarball carries git's mode, so
  # a script committed 0644 would land non-runnable and e.g. cairn-pull.service would fail to exec it).
  chmod +x "$HERE"/install.sh "$HERE"/agent.py "$HERE"/entrypoint.sh 2>/dev/null || true
  chmod +x "$HERE"/replication/*.sh "$HERE"/phase1/*.sh "$HERE"/phase1/*.py "$HERE"/phase0/*.sh 2>/dev/null || true
}
update_agent() {
  # Fetch new code, keep the EXISTING unit + config exactly as-is (every setting preserved), restart.
  local unit="$HOME/.config/systemd/user/cairn-agent.service"
  [ -f "$unit" ] || die "no agent unit at $unit - run a full install first (this flag only updates an existing agent)"
  local was; was="$(cat "$HERE/VERSION" 2>/dev/null || echo '?')"
  # The running agent has the old code in memory, so while the new code isn't right, leave it running.
  self_update_code || die "the agent was not updated and not restarted: it is still running $was"
  code_runs "$HERE" || die "the code in $HERE does not run on this box: the agent was not restarted and is still running $was"
  systemctl --user daemon-reload
  systemctl --user restart cairn-agent.service
  sleep 3
  if systemctl --user is-active --quiet cairn-agent.service; then
    ok "agent updated ${was} -> $(cat "$HERE/VERSION" 2>/dev/null || echo '?') and restarted"
  else warn "agent not active after update - check: systemctl --user status cairn-agent"; fi
}
# ---------------- rename this box's agent, keeping its history ----------------
# Everything the API holds about an agent is filed under its CAIRN_AGENT_NAME. This stops the agent,
# renames it in the API's database (phase1/cairn-agent-rename.py inside the API container: backup
# first, one transaction), switches the name where this box sets it, and starts the agent again. A
# failed rename restarts the agent under its old name, so it never leaves a second, empty agent.
dexec() { if [ "$DOCKER_SUDO" = 1 ]; then sudo "$CTR" exec "$@"; else "$CTR" exec "$@"; fi; }
rename_agent() {
  local NEW="$RENAME_TO" unit="$HOME/.config/systemd/user/cairn-agent.service" envf="$HERE/config/cairn.env"
  local OLD api tool=/app/phase1/cairn-agent-rename.py
  [[ "$NEW" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "'$NEW' isn't a valid agent name (letters, digits, . _ -)"
  [ -f "$unit" ] || die "no agent unit at $unit - run this on the box whose agent you're renaming"
  OLD="$(this_agent_name)"
  [ "$OLD" != "$NEW" ] || die "this box's agent is already named '$NEW'"
  ensure_docker_access
  api="$(dps --format '{{.Names}}' | grep -xE "$API_NAMES" | head -1 || true)"
  [ -n "$api" ] || die "no cairn API container running here. Run this on the box with the dashboard; to rename an agent on another box, see AGENT.md: Renaming an agent"
  dexec "$api" test -f "$tool" || die "the API container predates the rename tool: rebuild it first (cd $HERE && $CTR compose up -d --build api)"
  say "Renaming this box's agent '$OLD' -> '$NEW' (its history moves with it)"
  dexec "$api" python3 "$tool" "$OLD" "$NEW" --dry-run || die "the rename can't go ahead (see above); nothing changed"
  askyn "go ahead? (stops the agent for a moment; the database is backed up first)" y || { info "nothing changed"; return 0; }
  systemctl --user stop cairn-agent.service
  if ! dexec "$api" python3 "$tool" "$OLD" "$NEW" --force; then
    systemctl --user start cairn-agent.service
    die "the rename failed (see above); the agent is running again as '$OLD' and nothing changed"
  fi
  # the unit's Environment= wins over cairn.env: switch every place that sets it, else add it to cairn.env
  local set=0
  grep -q '^Environment=CAIRN_AGENT_NAME=' "$unit" && { sed -i "s/^Environment=CAIRN_AGENT_NAME=.*/Environment=CAIRN_AGENT_NAME=$NEW/" "$unit"; set=1; }
  grep -q '^CAIRN_AGENT_NAME=' "$envf" 2>/dev/null && { sed -i "s/^CAIRN_AGENT_NAME=.*/CAIRN_AGENT_NAME=$NEW/" "$envf"; set=1; }
  [ "$set" = 1 ] || printf 'CAIRN_AGENT_NAME=%s\n' "$NEW" >> "$envf"
  systemctl --user daemon-reload
  systemctl --user start cairn-agent.service
  sleep 3
  systemctl --user is-active --quiet cairn-agent.service && ok "agent running as '$NEW'" \
    || warn "agent not active after the rename - check: systemctl --user status cairn-agent"
  # a vault that receives from this box names it in source_agent: offer to switch those too
  local v spec n
  v="${CAIRN_VAULT_SSH:-$(sed -n 's/^CAIRN_VAULT_SSH=//p' "$envf" 2>/dev/null | sed 's/[[:space:]]#.*//' | head -1)}"
  if [ -z "$v" ]; then
    info "if a vault receives copies from this box, change 'source_agent: $OLD' to '$NEW' in its targets.yaml and restart its agent"
  fi
  for spec in ${v//,/ }; do
    VAULT_SSH="$spec"; VAULT_PORT=""; split_vault_port
    n="$(vssh -o BatchMode=yes -o ConnectTimeout=8 "$VAULT_SSH" "grep -cE 'source_agent:[[:space:]]*$OLD([[:space:],}]|\$)' ~/cairn/config/targets.yaml" 2>/dev/null || true)"
    [ "${n:-0}" -gt 0 ] 2>/dev/null || { info "vault $VAULT_SSH: no 'source_agent: $OLD' to change"; continue; }
    if askyn "vault $VAULT_SSH: change $n 'source_agent: $OLD' line(s) to '$NEW' and restart its agent?" y; then
      vssh "$VAULT_SSH" "cd ~/cairn/config && cp -a targets.yaml targets.yaml.bak-\$(date +%Y%m%d-%H%M%S) && sed -i -E 's/(source_agent:[[:space:]]*)$OLD([[:space:],}]|\$)/\1$NEW\2/' targets.yaml && systemctl --user restart cairn-agent" \
        && ok "vault $VAULT_SSH: source_agent now '$NEW', agent restarted" || warn "vault $VAULT_SSH: update failed - edit its targets.yaml by hand"
    fi
  done
  ok "done. Run phase1/doctor.py --problems to check; the dashboard's configuration banner lists anything still naming '$OLD'."
}
[ -n "$RENAME_TO" ] && { rename_agent; exit 0; }
[ "$UPDATE" = 1 ] && { update_agent; exit 0; }

# ---------------- self-bootstrap (so `curl … | bash` works without a manual clone) ----------------
# When piped from curl, the repo files aren't beside us - fetch them, then re-exec from the clone.
CAIRN_REPO="${CAIRN_REPO:-https://github.com/jmichelsen/cairn.git}"   # public mirror; GitLab origin is private
CAIRN_DIR="${CAIRN_DIR:-$HOME/cairn}"
if [ ! -f "$HERE/agent.py" ] || [ ! -f "$HERE/docker-compose.yml" ]; then
  say "Bootstrap - fetching Cairn ($CAIRN_REPO)"
  ensure "command -v git >/dev/null" git "git"
  if [ -d "$CAIRN_DIR/.git" ]; then info "updating existing $CAIRN_DIR"; git -C "$CAIRN_DIR" pull --ff-only || warn "git pull failed - using what's there";
  else git clone --depth 1 "$CAIRN_REPO" "$CAIRN_DIR" || die "clone failed - is the repo public? for a private repo set CAIRN_REPO to an SSH/token URL"; fi
  ok "fetched to $CAIRN_DIR - continuing there"
  exec bash "$CAIRN_DIR/install.sh" "$@"
fi

# ---------------- preflight (auto-installs missing prerequisites) ----------------
say "Preflight"
[ -n "$PKG" ] && info "package manager: $PKG" || warn "no known package manager - prerequisites must be present already"
if [ -z "$ROLE" ]; then
  info "Which role is THIS machine?"
  info "  home  - control plane + dashboard + local agent (the main server)"
  info "  vault - a remote agent reporting to an existing home (off-site box)"
  ask ROLE "role (home/vault)" home
fi
[ "$ROLE" = home ] || [ "$ROLE" = vault ] || die "role must be 'home' or 'vault'"
# The agent is a systemd --user service (plus linger), so it must belong to a real login user. Under
# root (`su`/`sudo -i`) there is no user bus ("$DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not
# defined") and the install half-finishes. Refuse up front; the script elevates via sudo itself.
[ "$(id -u)" != 0 ] || die "run install.sh as your normal user, not root - it asks for sudo once when it needs it"

ensure "command -v curl >/dev/null"    curl   "curl"
command -v openssl >/dev/null || warn "openssl missing - tokens will use /dev/urandom"
ensure "command -v python3 >/dev/null" python3 "python3"
ensure "python3 -c 'import yaml'"      yaml    "python3 yaml"
if [ "$ROLE" = home ]; then
  [ "$RUNTIME" = podman ] || ensure "command -v docker >/dev/null" docker "docker"
  ensure_docker_access
  ensure "\"\$CTR\" compose version >/dev/null 2>&1" compose "$CTR compose"
  ok "$RUNTIME + compose ready"
else
  command -v systemctl >/dev/null || die "systemd needed for the vault agent"
  ok "python/yaml + systemd ready"
fi

# Backup toolchain (optional): cairn monitors and drives these; a host missing one just reports nothing
# for it, so these are best-effort (offer to install, never block). rsync/syncoid/httm apply to any
# host; borg + backupninja are for the main backup host.
say "Backup toolchain (optional - install what THIS host uses)"
ensure_opt "command -v rsync >/dev/null"   rsync   "file transfers, restores, and vault seeding"
ensure_opt "command -v syncoid >/dev/null" syncoid "ZFS snapshot replication (sanoid + syncoid)"
ensure_opt "command -v restic >/dev/null"  restic  "restic repository monitoring"
ensure_opt "command -v rclone >/dev/null"  rclone  "rclone remote (off-site sync) monitoring"
if [ "$ROLE" = home ]; then
  ensure_opt "command -v borg >/dev/null"        borg        "borg repository monitoring"
  ensure_opt "command -v backupninja >/dev/null" backupninja "backupninja handler monitoring"
  ensure_opt "command -v snapper >/dev/null"     snapper     "snapper (btrfs) snapshot monitoring"
fi
ensure_httm
[ "$CHECK" = 1 ] && { ok "preflight passed - nothing changed (--check)"; exit 0; }

# ---------------- existing-install summary (shown on idempotent + --configure runs) ----------------
show_existing_config() {
  local f="$HERE/config/cairn.env" u="$HOME/.config/systemd/user/cairn-agent.service"
  info "current settings (kept as-is):"
  if [ -f "$f" ]; then
    info "  alert email  : $(grep -m1 '^NOTIFY_EMAIL=' "$f" | cut -d= -f2-)"
    info "  SMTP         : $(grep -m1 '^SMTP_HOST=' "$f" | cut -d= -f2-):$(grep -m1 '^SMTP_PORT=' "$f" | cut -d= -f2-)"
    local g; g="$(grep -m1 '^GOTIFY_URL=' "$f" | cut -d= -f2-)"; info "  Gotify       : ${g:-(none)}"
    info "  poll interval: $(grep -m1 '^CAIRN_INTERVAL=' "$f" | cut -d= -f2-)s"
    grep -q '^CAIRN_ADMIN_TOKEN=' "$f" && info "  admin token  : (set - see config/cairn.env)"
  fi
  [ -f "$HERE/config/targets.yaml" ] && info "  targets      : config/targets.yaml"
  [ -f "$u" ] && info "  local agent  : $(grep -m1 '^Environment=CAIRN_API_URL=' "$u" | cut -d= -f3-)"
  local c; c="$(dps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -iE '^cairn' | head -1)"
  [ -n "$c" ] && info "  api container: $c"
}

# ============================================================ HOME ============================================================
install_home() {
  local ENVF="$HERE/config/cairn.env" TGT="$HERE/config/targets.yaml"
  mkdir -p "$HERE/config"

  # ---- config + tokens (idempotent by default; --configure regenerates, destructively) ----
  local NEED_CONFIG=0
  if [ ! -f "$ENVF" ] || ! grep -q '^CAIRN_ADMIN_TOKEN=' "$ENVF" || grep -q 'CHANGEME' "$ENVF"; then
    NEED_CONFIG=1
  elif [ "$RECONFIGURE" = 1 ]; then
    say "Detected an existing install"; show_existing_config
    warn "--configure REGENERATES config + tokens. This is DESTRUCTIVE:"
    warn "  - a NEW admin login token (the current dashboard login stops working)"
    warn "  - NEW agent tokens (every existing agent must be re-tokened / re-enrolled)"
    askyn "overwrite config/cairn.env with fresh settings + tokens?" n && NEED_CONFIG=1 || info "keeping existing config"
  else
    say "Detected an existing install - keeping it (idempotent)"; show_existing_config
    info "to CHANGE settings (regenerates tokens - destructive): ./install.sh home --configure"
  fi
  if [ "$NEED_CONFIG" = 1 ]; then
    say "Generating config + zero-trust tokens"
    local ADMIN AGENT EMAIL GURL GTOK
    ADMIN="$(gen)"; AGENT="$(gen)"
    ask EMAIL "alert email for WARN/CRIT" "root@localhost"
    GURL=""; GTOK=""
    if askyn "configure a Gotify push for CRIT alerts?" n; then ask GURL "Gotify base URL" ""; ask GTOK "Gotify app token" ""; fi
    # The main box's agent name: a fresh install uses the short hostname. A box that already has a
    # config keeps its name (the agent's history is filed under it; before this it defaulted to
    # 'local'), so --configure never orphans it. Rename later with phase1/cairn-agent-rename.py.
    local ANAME=""
    [ -f "$ENVF" ] && ANAME="$(sed -n 's/^CAIRN_AGENT_NAME=//p' "$ENVF" | head -1)"
    [ -n "$ANAME" ] || { [ -f "$ENVF" ] && ANAME=local; }
    [ -n "$ANAME" ] || ANAME="$(hostname -s 2>/dev/null | tr 'A-Z' 'a-z' | tr -c 'a-z0-9._\n-' '-')"
    local ANAME_WAS="$ANAME"
    ask ANAME "a name for this box's agent" "${ANAME:-home}"
    [ -f "$ENVF" ] && [ "$ANAME" != "$ANAME_WAS" ] && warn "renaming the agent here starts its cards over and leaves '$ANAME_WAS' behind as a silent agent; to keep its history, keep '$ANAME_WAS' now and run phase1/cairn-agent-rename.py afterwards"
    cat > "$ENVF" <<EOF
# cairn - generated by install.sh $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Zero-trust tokens (keep secret). Regenerate: openssl rand -hex 32
CAIRN_ADMIN_TOKEN=$ADMIN
CAIRN_AGENT_TOKENS=$ANAME:$AGENT
CAIRN_API_TOKEN=$AGENT
CAIRN_AGENT_NAME=$ANAME

# Alerting
MAIL_MODE=smtp
NOTIFY_EMAIL=$EMAIL
MAIL_FROM=cairn@$(hostname -f 2>/dev/null || hostname)
SMTP_HOST=${SMTP_HOST:-127.0.0.1}
SMTP_PORT=${SMTP_PORT:-25}
SMTP_TLS=off
GOTIFY_URL=$GURL
GOTIFY_TOKEN=$GTOK
GOTIFY_PRIORITY=8

# Behavior
NOTIFY_LOG=/data/cairn.log
STATE_DIR=/data/state
CAIRN_INTERVAL=900
EOF
    chmod 600 "$ENVF"
    ok "wrote $ENVF (admin + agent tokens generated)"
    info "admin token (dashboard login) - save it now:"; printf '     \033[1m%s\033[0m\n' "$ADMIN"
  fi

  # ---- targets ----
  if [ ! -f "$TGT" ]; then
    cp "$HERE/config/targets.example.yaml" "$TGT" 2>/dev/null || die "missing config/targets.example.yaml"
    warn "wrote a STARTER config/targets.yaml from the example - edit it to list YOUR pools/repos"
    askyn "open it in \$EDITOR now?" y && { "${EDITOR:-vi}" "$TGT" <"$TTY" >/dev/tty 2>&1 || true; }
  elif [ "$RECONFIGURE" = 1 ] && askyn "re-edit config/targets.yaml?" n; then
    "${EDITOR:-vi}" "$TGT" <"$TTY" >/dev/tty 2>&1 || true
  else ok "targets.yaml present"; fi

  # ---- public URL (for a future vault to reach this home) ----
  if [ -z "$API_URL" ]; then
    info "A remote vault reaches this home over the network. What URL should it use?"
    info "  example:  https://cairn.example.com    (scheme optional - https is assumed if you omit it)"
    info "  blank  =  LAN only: the vault must share this LAN and will use  http://<this-host-ip>:8929"
    ask API_URL "URL a vault uses to reach this home (blank = LAN only)" ""
    [ -z "$API_URL" ] && { API_URL="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|192\.168\.|172\.)' | head -1)"; API_URL="${API_URL:+http://$API_URL:8929}"; }
  fi
  API_URL="$(normurl "$API_URL")"

  # ---- control plane (idempotent: never clobber an api container managed elsewhere, e.g. CI/proxy) ----
  local API_LOCAL_OK=0
  if dps --format '{{.Names}}' | grep -qxE "$API_NAMES"; then
    ok "an api container is already running - leaving it as-is (not rebuilding)"
    info "if you deploy the api another way (CI / a custom compose behind a proxy), this respects it."
    info "to force a rebuild from THIS compose: docker compose up -d --build api"
  else
    say "Building + starting the control plane (docker compose up -d api)"
    dc up -d --build api
  fi
  info "checking the API on http://localhost:8929 …"
  for i in $(seq 1 20); do curl -fs -o /dev/null "http://localhost:8929/login" && { API_LOCAL_OK=1; break; }; sleep 2; done
  [ "$API_LOCAL_OK" = 1 ] && ok "API reachable at http://localhost:8929" \
    || info "nothing on http://localhost:8929 (normal if the api has no host port / is fronted by a proxy)"

  # ---- host agent (systemd --user, execute-capable); idempotent - keep an existing unit's settings ----
  say "Installing the local host agent (systemd --user, execute-capable)"
  mkdir -p "$HOME/.config/systemd/user"
  if [ -f "$HOME/.config/systemd/user/cairn-agent.service" ]; then
    ok "agent unit already present - keeping it (edit it to change CAIRN_API_URL / interval)"
  else
    sed "s#%h/cairn#$HERE#g" "$HERE/cairn-agent.service" > "$HOME/.config/systemd/user/cairn-agent.service"
    ok "agent unit installed"
  fi
  systemctl --user daemon-reload
  systemctl --user enable cairn-agent.service >/dev/null 2>&1 || true

  # ---- the ONE privileged step ----
  say "One-time privileged setup - a single sudo (borg/backupninja read access + linger)"
  info "grant-access.sh: adds you to the 'backup' group, makes borg segments group-readable"
  info "(borg --umask, no runtime sudo), opens backupninja logs; linger runs the --user agent at boot."
  local sd=""; [ "$SMART_DETAIL" = 1 ] && sd="--smart-detail"
  askyn "also enable the SMART attribute-table detail (installs a scoped smartctl sudo wrapper)?" n && sd="--smart-detail"
  sudo env CAIRN_USER="$USER" bash -c "'$HERE/phase1/grant-access.sh' $sd && loginctl enable-linger '$USER'"
  ok "privileged setup done"

  # ---- SMART attribute-table detail: grant-access installs the scoped wrapper but only the agent's
  #      CAIRN_SMART_DETAIL flag turns detail ON. Set it in the unit whenever the wrapper is present, so
  #      the attribute table survives a unit regeneration (e.g. a rename) instead of silently reverting
  #      to sudoless scan-only. ----
  local unit="$HOME/.config/systemd/user/cairn-agent.service"
  if { [ -n "$sd" ] || [ -x /opt/cairn/phase1/smart-probe.sh ]; } \
     && ! grep -q '^Environment=CAIRN_SMART_DETAIL=' "$unit" 2>/dev/null; then
    sed -i '/^Environment=CAIRN_DRYRUN=/a Environment=CAIRN_SMART_DETAIL=1' "$unit"
    systemctl --user daemon-reload
    ok "SMART attribute-table detail enabled on the agent (CAIRN_SMART_DETAIL=1)"
  fi

  # ---- start the agent (sg re-reads the new group at exec) ----
  systemctl --user restart cairn-agent.service || warn "agent start failed - check: systemctl --user status cairn-agent"
  sleep 3
  systemctl --user is-active --quiet cairn-agent.service && ok "host agent running" || warn "agent not active yet (a fresh 'backup' group sometimes needs a re-login; the unit's sg wrapper handles it on next start)"
  ensure_zfs_perms
  ensure_sanoid

  # ---- optional: provision a remote vault ----
  if askyn "add a remote off-site VAULT now?" n; then provision_vault; fi

  say "HOME setup complete"
  if [ "$API_LOCAL_OK" = 1 ]; then
    info "Dashboard: http://localhost:8929${API_URL:+  (off-box: $API_URL)}"
  elif [ -n "$API_URL" ]; then
    info "Dashboard: $API_URL  (this host publishes no local :8929 port; served via your proxy)"
  else
    warn "the API isn't on http://localhost:8929 and no public URL was set - if a proxy fronts it, browse that URL"
  fi
  local admin_tok; admin_tok="$(grep -m1 '^CAIRN_ADMIN_TOKEN=' "$ENVF" | cut -d= -f2-)"
  if [ -n "$admin_tok" ]; then
    info "Log in with this admin token:"; printf '     \033[1m%s\033[0m\n' "$admin_tok"
  else
    warn "couldn't read CAIRN_ADMIN_TOKEN from $ENVF - check that file for your login token"
  fi
}

provision_vault() {
  local NAME SECRET BUNDLE="$HERE/vault-install.conf"
  ask NAME "a name for the vault agent" "vault"
  local lan; lan="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|192\.168\.|172\.)' | head -1)"
  [ -z "$API_URL" ] && ask API_URL "URL the vault uses to reach THIS home's dashboard (e.g. https://cairn.example.com; https assumed if no scheme)" "${lan:+http://$lan:8929}"
  API_URL="$(normurl "$API_URL")"
  [ -z "$API_URL" ] && { warn "no reachable URL for home - skipping vault provisioning (set one and re-run)"; return; }
  say "Minting a per-vault enrollment secret (hash-at-rest; shown once)"
  SECRET="$(dc exec -T api python3 /app/phase1/cairn-token.py mint --role agent --label "$NAME" 2>/dev/null | awk '/^SECRET:/{print $2}')"
  [ -n "$SECRET" ] || { warn "could not mint a token (is a label '$NAME' already used? try another name)"; return; }
  cat > "$BUNDLE" <<EOF
# cairn vault bundle - generated on $(hostname) $(date -u +%Y-%m-%dT%H:%M:%SZ).
# Everything the vault needs to enroll with home. Treat the enrollment secret as a credential.
#   ./install.sh vault --config vault-install.conf
CAIRN_API_URL=$API_URL
CAIRN_AGENT_NAME=$NAME
CAIRN_ENROLL_SECRET=$SECRET
EOF
  chmod 600 "$BUNDLE"; ok "wrote $BUNDLE"

  if askyn "configure the vault now over SSH from here? (no = copy the bundle there yourself)" y; then
    ask VAULT_SSH "vault ssh target (user@host, or user@host:port)" "$VAULT_SSH${VAULT_PORT:+:$VAULT_PORT}"
    split_vault_port
    [ -n "$VAULT_SSH" ] || { warn "no ssh target - bundle is ready to copy manually instead"; return; }
    # Test key auth FIRST; only offer vcopyid if we actually need it (don't ship a key blindly).
    if vssh -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=accept-new "$VAULT_SSH" true 2>/dev/null; then
      ok "SSH key auth to $VAULT_SSH already works"
    else
      warn "SSH key auth to $VAULT_SSH isn't working yet"
      if askyn "run vcopyid (enter the vault password once, then home connects by key)?" y; then
        vcopyid "$VAULT_SSH" <"$TTY" || warn "vcopyid failed"
      fi
      # Confirm the vault is actually reachable before pushing anything.
      if vssh -o BatchMode=yes -o ConnectTimeout=6 "$VAULT_SSH" true 2>/dev/null; then
        ok "reachable at $VAULT_SSH (key auth)"
      elif vssh -o ConnectTimeout=6 "$VAULT_SSH" true <"$TTY" 2>/dev/null; then
        warn "reachable at $VAULT_SSH, but only with a password - each SSH step below will prompt you"
      else
        warn "cannot reach $VAULT_SSH over SSH - fix access, or copy $BUNDLE to the vault manually"; return
      fi
    fi
    say "Pushing cairn to $VAULT_SSH"
    command -v rsync >/dev/null || die "rsync needed to push to the vault"
    # Exclude HOST-SPECIFIC config so the vault gets its OWN: cairn.env (tokens) AND targets.yaml
    # (the vault must monitor ITS pools/replicas, not home's - a copied home targets.yaml makes the
    # vault report home's fleet as UNKNOWN). The *.example.yaml files are still copied so the vault
    # can seed a starter targets.yaml.
    vrsync -a --delete --exclude '.git' --exclude 'config/cairn.env' --exclude 'config/targets.yaml' \
      --exclude '*.db*' --exclude 'vault-install.conf' --exclude '.cairn-pull.log' \
      "$HERE/" "$VAULT_SSH:cairn/" || die "rsync to $VAULT_SSH failed"
    vscp "$BUNDLE" "$VAULT_SSH:cairn/vault-install.conf" >/dev/null || die "copying the bundle failed"
    printf '\n   \033[1;35m>>> now running ON THE VAULT (%s) - a sudo prompt below is the VAULT asking for its password <<<\033[0m\n' "$VAULT_SSH"
    if vssh -t "$VAULT_SSH" "cd cairn && ./install.sh vault --config vault-install.conf --yes" <"$TTY"; then
      printf '   \033[1;35m>>> back on home (local) <<<\033[0m\n'
      ok "vault provisioned - it should appear in the Agents card shortly"
    else
      printf '   \033[1;35m>>> back on home (local) <<<\033[0m\n'
      warn "remote vault install returned non-zero - check on the vault"
    fi
  else
    info "Copy $BUNDLE to the vault, then run there:  ./install.sh vault --config vault-install.conf"
  fi
  [ -n "$VAULT_SSH" ] && askyn "set up replication now (vault pulls home's ZFS datasets nightly)?" y \
    && provision_replication "$VAULT_SSH"
}

# detect home's replication sets from targets.yaml -> "name source dest raw" per line
_repl_sets() {
  [ -f "$HERE/config/targets.yaml" ] || return 0
  python3 - "$HERE/config/targets.yaml" <<'PY' 2>/dev/null
import sys, yaml
try: d = yaml.safe_load(open(sys.argv[1])) or {}
except Exception: sys.exit(0)
for t in (d.get("targets") or []):
    if isinstance(t, dict) and t.get("type") == "zfs-repl" and t.get("source") and t.get("dest"):
        print(t.get("name",""), t["source"], t["dest"], "raw" if t.get("encrypted") else "")
PY
}

# Configure the vault to PULL home's ZFS datasets nightly, over a dedicated restricted key.
# Idempotent: it checks what's already delegated / authorized and only fills gaps. Delegation-only
# (no run-time sudo); the one-time zfs allow on each side may prompt for a password.
provision_replication() {
  local ssh_t="${1:-$VAULT_SSH}"
  say "Replication (vault pulls home's ZFS datasets, nightly)"
  local sets; sets="$(_repl_sets)"
  [ -n "$sets" ] || { warn "no zfs-repl targets in config/targets.yaml - nothing to replicate"; return; }
  info "replication sets:"; while read -r n s d r; do [ -n "$n" ] && info "  $n: $s -> $d ${r:+(raw)}"; done <<<"$sets"
  # Re-runs default to the last answers: the vault from CAIRN_VAULT_SSH (recorded by remember_vault),
  # home's address/port from the vault's existing replication.conf (below).
  local vdef="$VAULT_SSH${VAULT_PORT:+:$VAULT_PORT}"
  [ -n "$vdef" ] || vdef="$(sed -n 's/^CAIRN_VAULT_SSH=//p' "$HERE/config/cairn.env" 2>/dev/null | sed 's/[[:space:]]#.*//' | head -1 | cut -d, -f1)"
  [ -n "$ssh_t" ] || ask ssh_t "vault ssh target (user@host, or user@host:port)" "$vdef"
  [ -n "$ssh_t" ] || { warn "no vault ssh target - skipping replication"; return; }
  VAULT_SSH="$ssh_t"; split_vault_port; ssh_t="$VAULT_SSH"
  local sshp="${VAULT_PORT:+ port $VAULT_PORT}" err
  if ! err="$(vssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new "$ssh_t" true 2>&1)"; then
    warn "cannot ssh to $ssh_t$sshp by key: ${err:-no error text}"
    info "this must be the VAULT (the box that stores the copies), reachable from here on its own SSH port"
    if askyn "copy this box's ssh key to $ssh_t$sshp now (asks for its password once)?" y; then
      vcopyid "$ssh_t" <"$TTY" || warn "ssh-copy-id failed"
    fi
    err="$(vssh -o BatchMode=yes -o ConnectTimeout=8 "$ssh_t" true 2>&1)" \
      || { warn "still cannot ssh to $ssh_t$sshp by key: ${err:-no error text} - fix access and re-run"; return; }
  fi
  ok "SSH key auth to $ssh_t$sshp works"
  ensure_opt "command -v rsync >/dev/null" rsync "copying the runner to the vault"

  local vuser="${ssh_t%@*}"; [ "$vuser" = "$ssh_t" ] && vuser="$USER"
  local huser="$USER" wrapper="$HERE/replication/pull-command.sh"
  local prev prev_addr="" prev_port=""
  prev="$(vssh "$ssh_t" 'cat ~/.config/cairn/replication.conf 2>/dev/null' 2>/dev/null)"
  if [ -n "$prev" ]; then
    prev_addr="$(awk '$1=="HOME_SSH"{print $2; exit}' <<<"$prev")"; prev_addr="${prev_addr#*@}"
    prev_port="$(awk '$1=="PORT"{print $2; exit}' <<<"$prev")"; prev_port="${prev_port:-22}"
    info "the vault already pulls from ${prev_addr:-?} port $prev_port - Enter keeps that"
  fi
  local home_addr; ask home_addr "address the VAULT uses to reach THIS home (LAN ip / VPN / host)" \
    "${prev_addr:-$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|192\.168\.|172\.)' | head -1)}"
  [ -n "$home_addr" ] || { warn "no home address - skipping replication"; return; }
  local HOME_SSH="$huser@$home_addr" home_port
  ask home_port "SSH port the VAULT uses to reach THIS home" "${HOME_PORT:-${prev_port:-$(local_sshd_port)}}"
  local src_pools dst_pools p
  src_pools="$(echo "$sets" | awk 'NF{print $2}' | cut -d/ -f1 | sort -u)"
  dst_pools="$(echo "$sets" | awk 'NF{print $3}' | cut -d/ -f1 | sort -u)"

  # 1. HOME: delegate send/snapshot/hold on each SOURCE pool (skip if already present)
  local have q za
  for p in $src_pools; do
    za="$(zfs allow "$p" 2>/dev/null)"; have=1
    for q in send snapshot hold; do echo "$za" | grep -qE "user $huser .*\b$q\b" || have=0; done
    if [ "$have" = 1 ]; then ok "home: send,snapshot,hold already delegated on $p"
    else warn "home: delegating send,snapshot,hold on $p (one-time sudo)"
      prime_sudo && sudo zfs allow "$huser" send,snapshot,hold "$p" && ok "delegated on $p" || warn "could not delegate on $p"; fi
  done
  chmod +x "$wrapper" 2>/dev/null || true

  # 2. VAULT: dedicated no-passphrase pull key (idempotent); fetch its pubkey
  local pub; pub="$(vssh "$ssh_t" '[ -f ~/.ssh/cairn-pull ] || ssh-keygen -t ed25519 -f ~/.ssh/cairn-pull -N "" -C "cairn-pull -> home" >/dev/null 2>&1; chmod 600 ~/.ssh/cairn-pull; cat ~/.ssh/cairn-pull.pub' 2>/dev/null)"
  [ -n "$pub" ] || { warn "could not create/read the vault pull key"; return; }

  # 3. HOME: authorize the pull key, locked to the forced-command wrapper (idempotent)
  local ak="$HOME/.ssh/authorized_keys" keyfield; mkdir -p "$HOME/.ssh"; touch "$ak"; chmod 600 "$ak"
  keyfield="$(echo "$pub" | awk '{print $2}')"
  if grep -qF "$keyfield" "$ak"; then ok "home: pull key already authorized"
  else printf 'restrict,command="%s" %s\n' "$wrapper" "$pub" >> "$ak"; ok "home: authorized the pull key (restrict + forced-command)"; fi

  # 4. VAULT: delegate receive on each DEST pool (skip if present)
  for p in $dst_pools; do
    za="$(vssh "$ssh_t" "zfs allow $p" 2>/dev/null)"; have=1
    for q in create mount receive mountpoint; do echo "$za" | grep -qE "user $vuser .*\b$q\b" || have=0; done
    if [ "$have" = 1 ]; then ok "vault: create,mount,receive,mountpoint already delegated on $p"
    else printf '   \033[1;35m>>> vault sudo (delegate receive on %s) <<<\033[0m\n' "$p"
      vssh -t "$ssh_t" "sudo zfs allow $vuser create,mount,receive,mountpoint $p" <"$TTY" && ok "vault: delegated receive on $p" || warn "vault: could not delegate receive on $p"; fi
  done

  # 4b. VAULT: create each dest's PARENT (zfs receive won't create missing parents), never the dest
  # itself: the first pull creates that. -u: don't mount (a non-root user can't).
  local par d
  for d in $(echo "$sets" | awk 'NF{print $3}'); do
    par="${d%/*}"; [ "$par" = "$d" ] && continue
    vssh "$ssh_t" "zfs list -H -o name '$par' >/dev/null 2>&1 || zfs create -p -u '$par'" 2>/dev/null \
      && ok "vault: parent $par ready" || warn "vault: couldn't create $par - create it there: sudo zfs create -p $par"
  done

  # 5. VAULT: push the runner + units, write the conf, enable the nightly timer
  vssh "$ssh_t" 'mkdir -p ~/cairn/replication ~/.config/cairn ~/.config/systemd/user' 2>/dev/null
  vrsync -a "$HERE/replication/vault-pull.sh" "$ssh_t:cairn/replication/vault-pull.sh" 2>/dev/null
  vrsync -a "$HERE/replication/cairn-pull.service" "$HERE/replication/cairn-pull.timer" "$ssh_t:.config/systemd/user/" 2>/dev/null
  local cf; cf="$(mktemp)"
  local vhome; vhome="$(vssh "$ssh_t" 'printf %s "$HOME"' 2>/dev/null)"; vhome="${vhome:-/home/$vuser}"
  { printf 'HOME_SSH  %s\nKEY  %s/.ssh/cairn-pull\n' "$HOME_SSH" "$vhome"
    [ -n "$home_port" ] && [ "$home_port" != 22 ] && printf 'PORT  %s\n' "$home_port"
    while read -r n s d r; do [ -n "$n" ] && printf 'SET  %s  %s  %s  %s\n' "$n" "$s" "$d" "$r"; done <<<"$sets"; } > "$cf"
  local gone; gone="$(awk '$1=="SET"{print $2}' <<<"$prev" | grep -vxF -f <(awk '$1=="SET"{print $2}' "$cf") || true)"
  [ -n "$gone" ] && warn "dropping SET(s) the vault had but this box's targets.yaml doesn't declare: $(echo $gone) (add a zfs-repl target for each to keep it)"
  vrsync -a "$cf" "$ssh_t:.config/cairn/replication.conf" 2>/dev/null; rm -f "$cf"
  vssh "$ssh_t" 'chmod 600 ~/.config/cairn/replication.conf; chmod +x ~/cairn/replication/vault-pull.sh; systemctl --user daemon-reload && systemctl --user enable --now cairn-pull.timer' 2>&1 | sed 's/^/   /' \
    && ok "vault: nightly pull timer enabled" || warn "vault: timer setup returned non-zero"

  # 6. VAULT: trust THIS home's SSH host key. The pull runs non-interactively (BatchMode), so an
  # unknown host key fails exactly like an unreachable home. Taken from home's own key files (no
  # trust-on-first-use scan), for the address and port the vault will dial.
  local hk="$home_addr" kl; [ -n "$home_port" ] && [ "$home_port" != 22 ] && hk="[$home_addr]:$home_port"
  kl="$(for f in /etc/ssh/ssh_host_*_key.pub; do [ -r "$f" ] && awk -v h="$hk" '{print h, $1, $2}' "$f"; done)"
  if [ -n "$kl" ]; then
    printf '%s\n' "$kl" | vssh "$ssh_t" 'mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/known_hosts &&
      while read -r l; do grep -qxF "$l" ~/.ssh/known_hosts || printf "%s\n" "$l" >> ~/.ssh/known_hosts; done' \
      && ok "vault: trusts this home's SSH host key as $hk" || warn "vault: could not record this home's SSH host key"
  else
    warn "can't read /etc/ssh/ssh_host_*_key.pub here; on the vault run once: ssh ${home_port:+-p $home_port }$HOME_SSH true (accept the key)"
  fi

  # 7. VAULT targets: a zfs-local per pulled dataset, named like its SET (so the pair joins and the
  # vault's Replicate now finds the SET) with source_agent = this box's agent. The vault's targets.yaml
  # is its own trusted config, so this is written here, during setup over your SSH login, never by the
  # API at runtime. Only MISSING entries are added (never edits existing lines), after a backup.
  ensure_vault_targets "$ssh_t" "$sets"

  # 8. Snapshot schedules: home must snapshot what the vault pulls (the pull copies existing snapshots
  # only). On the vault it's optional: pruning old copies (never snapshotting them: that breaks the
  # next pull). Without it the vault keeps every snapshot it receives; the wizard defaults to that.
  ensure_sanoid
  local vyes=(); [ "$YES" = 1 ] && vyes=(--yes)
  python3 "$HERE/phase1/sanoid-setup.py" --vault "$ssh_t${VAULT_PORT:+:$VAULT_PORT}" --vault-only ${vyes[@]+"${vyes[@]}"} <"$TTY" \
    || warn "vault sanoid setup didn't finish - re-run: phase1/sanoid-setup.py --vault --vault-only"
  printf '   \033[1;35m>>> back on home (local) <<<\033[0m\n'

  if askyn "run the first pull now?" y; then
    printf '   \033[1;35m>>> first pull on the vault <<<\033[0m\n'
    vssh "$ssh_t" '~/cairn/replication/vault-pull.sh' 2>&1 | sed 's/^/   /' || warn "first pull returned non-zero (check on the vault)"
  fi
  remember_vault "$ssh_t"
  ok "Replication configured. Add the replica datasets to the VAULT's targets.yaml (zfs-local) to see their freshness on the dashboard."
}

# add a vault to an already-running home (no home rebuild). Needs the api container up to mint a token.
add_vault_only() {
  ensure_docker_access
  dps --format '{{.Names}}' | grep -qxE "$API_NAMES" \
    || die "no api container running - set up home first (./install.sh home), then re-run with --add-vault"
  say "Add a remote vault to this home"
  provision_vault
}

# set up (or re-sync) replication pull for an already-configured home + vault
add_replication_only() {
  [ -f "$HERE/config/targets.yaml" ] || die "no config/targets.yaml - set up home first (./install.sh home)"
  provision_replication "$VAULT_SSH"
}

# ============================================================ VAULT ============================================================
install_vault() {
  local ENVF="$HERE/config/cairn.env" TGT="$HERE/config/targets.yaml"
  mkdir -p "$HERE/config"
  [ -n "$CONFIG_IN" ] || ask CONFIG_IN "path to the vault bundle from home (vault-install.conf)" "$HERE/vault-install.conf"
  [ -f "$CONFIG_IN" ] || die "bundle not found: $CONFIG_IN (generate it on home: install.sh home)"
  # shellcheck disable=SC1090
  . "$CONFIG_IN"
  [ -n "${CAIRN_API_URL:-}" ] && [ -n "${CAIRN_ENROLL_SECRET:-}" ] || die "bundle missing CAIRN_API_URL / CAIRN_ENROLL_SECRET"
  CAIRN_API_URL="$(normurl "$CAIRN_API_URL")"   # tolerate a scheme-less URL in the bundle
  local NAME="${CAIRN_AGENT_NAME:-vault}"

  # the nightly pull runs syncoid ON THE VAULT, so sanoid (which ships syncoid) is required here,
  # not optional - including for a vault pushed non-interactively (--yes) by `install.sh home --add-vault`
  ensure "command -v syncoid >/dev/null" syncoid "the nightly pull (syncoid)"
  say "Reachability check: $CAIRN_API_URL"
  curl -fs -o /dev/null "${CAIRN_API_URL%/}/login" && ok "home API reachable" || warn "could not reach $CAIRN_API_URL/login yet - will keep retrying once the agent runs"

  if [ ! -f "$ENVF" ] || grep -q 'CHANGEME\|CAIRN_ENROLL_SECRET=$' "$ENVF" 2>/dev/null; then
    local VINT; ask VINT "seconds between the vault's check-ins (poll interval)" "300"
    say "Writing vault agent config on this host ($(hostname))"
    cat > "$ENVF" <<EOF
# cairn vault agent - generated by install.sh $(date -u +%Y-%m-%dT%H:%M:%SZ)
CAIRN_API_URL=$CAIRN_API_URL
CAIRN_AGENT_NAME=$NAME
CAIRN_ENROLL_SECRET=$CAIRN_ENROLL_SECRET
CAIRN_INTERVAL=$VINT
EOF
    chmod 600 "$ENVF"; ok "wrote $ENVF (checks in every ${VINT}s)"
  else ok "vault config present - keeping it"; fi

  if [ ! -f "$TGT" ]; then
    say "Generating a starter targets.yaml from THIS host's own pools"
    info "(a vault must monitor ITS pools/replicas - never home's, or it reports home's fleet as UNKNOWN)"
    {
      echo "# cairn vault targets - auto-generated $(date -u +%Y-%m-%dT%H:%M:%SZ). Edit to taste."
      echo "# List only what lives on THIS host. Add snapshot-freshness checks for replicas as they land,"
      echo "# e.g.  - { name: photos_offsite, type: zfs-local, source: tank/homebox/photos, source_agent: homebox }"
      echo "# (install.sh home --replication adds these for you, named like the pull's SETs)"
      echo "targets:"
      if command -v zpool >/dev/null 2>&1; then
        for p in $(zpool list -H -o name 2>/dev/null); do echo "  - { name: $p, type: zfs-local, source: $p }"; done
      fi
      echo "  # These need extra access (smartctl wrapper / log + zed read). Uncomment after granting it,"
      echo "  # or they will report UNKNOWN on a plain vault:"
      echo "  # - { name: smart, type: smart }"
      echo "  # - { name: kernel-disk-errors, type: kernel-errors }"
      echo "  # - { name: zfs-events, type: zfs-events }"
    } > "$TGT"
    chmod 644 "$TGT"
    ok "wrote $TGT (this host's pools; smart/kernel/zfs-events left commented so the vault stays clean)"
    askyn "review/edit it now?" n && { "${EDITOR:-vi}" "$TGT" <"$TTY" >/dev/tty 2>&1 || true; }
  fi

  # Execute-capable by default: the vault's Replicate now (pull) and scrub buttons need it. It only
  # ever runs its own fixed actions built from its own targets.yaml (see docs/architecture.md).
  local CAN=1; askyn "should the vault run dashboard actions (Replicate now, scrub)? (no = report-only)" y || CAN=0

  say "Installing the vault agent (systemd --user)"
  mkdir -p "$HOME/.config/systemd/user"
  cat > "$HOME/.config/systemd/user/cairn-agent.service" <<EOF
[Unit]
Description=cairn vault agent (remote, reports to home)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
Environment=CAIRN_ENV=$HERE/config/cairn.env
Environment=CAIRN_TARGETS=$HERE/config/targets.yaml
Environment=CAIRN_CAN_EXECUTE=$CAN
WorkingDirectory=$HERE
ExecStart=/usr/bin/python3 $HERE/agent.py
Restart=on-failure
RestartSec=15
[Install]
WantedBy=default.target
EOF
  # ---- optional: SMART attribute-table detail (per-disk model/temp/health/attributes). Sudoless by
  #      default (disk health from smartd's journal); the full table needs smartmontools + a scoped
  #      read-only smartctl sudo wrapper. Vaults omitted this before, so it never got offered here. ----
  local vsd=""; [ "$SMART_DETAIL" = 1 ] && vsd="--smart-detail"
  [ -z "$vsd" ] && { askyn "enable SMART attribute-table detail on this vault (per-disk model/temp/health; installs smartmontools + a scoped smartctl sudo wrapper)?" n && vsd="--smart-detail"; }
  # An execute-capable vault needs the scoped `zpool scrub` wrapper, or its Scrub button fails
  # "permission denied" (zpool verbs aren't delegable). Report-only vaults skip it.
  local vscrub=""; [ "$CAN" = 1 ] && vscrub="--scrub"
  if [ -n "$vsd" ] || [ -n "$vscrub" ]; then
    if [ -n "$vsd" ]; then
      # SMART detail was explicitly requested, so its smartmontools dependency installs even under --yes
      # (unlike the general optional toolchain, which --yes skips). Best-effort: warn, never die.
      if ! { command -v smartctl >/dev/null 2>&1 || command -v /usr/sbin/smartctl >/dev/null 2>&1; }; then
        prime_sudo && _pkg_do smartmontools && ok "smartmontools ready" || warn "couldn't install smartmontools - SMART detail needs it"
      fi
    fi
    sudo env CAIRN_USER="$USER" bash -c "'$HERE/phase1/grant-access.sh' $vsd $vscrub"
    local vunit="$HOME/.config/systemd/user/cairn-agent.service"
    if [ -n "$vsd" ]; then
      grep -q '^Environment=CAIRN_SMART_DETAIL=' "$vunit" || sed -i '/^ExecStart=/i Environment=CAIRN_SMART_DETAIL=1' "$vunit"
      # surface the disks: ensure an ACTIVE smart target in targets.yaml (uncomment a commented one, else append)
      if ! grep -qE '^[[:space:]]*-[[:space:]]*\{[[:space:]]*name:[[:space:]]*smart,' "$TGT"; then
        if grep -qE '^[[:space:]]*#[[:space:]]*-[[:space:]]*\{[[:space:]]*name:[[:space:]]*smart,' "$TGT"; then
          sed -i -E 's/^([[:space:]]*)#([[:space:]]*-[[:space:]]*\{[[:space:]]*name:[[:space:]]*smart,[^}]*\})/\1\2/' "$TGT"
        else
          printf '  - { name: smart, type: smart }\n' >> "$TGT"
        fi
        ok "added a 'smart' target to $TGT"
      fi
      ok "SMART detail enabled (smartmontools + wrapper + CAIRN_SMART_DETAIL=1)"
    fi
    [ -n "$vscrub" ] && ok "scrub execution enabled (scoped zpool-scrub wrapper) - the Scrub button now works"
  fi

  systemctl --user daemon-reload
  systemctl --user enable cairn-agent.service >/dev/null 2>&1 || true
  # restart (not just enable --now): on a re-run the agent is already active, and only a restart
  # reloads the regenerated unit env + targets.yaml (e.g. a freshly enabled SMART target).
  systemctl --user restart cairn-agent.service
  sudo loginctl enable-linger "$USER" 2>/dev/null || warn "couldn't enable linger (run: sudo loginctl enable-linger $USER) - agent won't survive logout without it"
  sleep 3
  systemctl --user is-active --quiet cairn-agent.service && ok "vault agent running → $CAIRN_API_URL" \
    || warn "agent not active - check: systemctl --user status cairn-agent"
  local shown_int; shown_int="$(grep -m1 '^CAIRN_INTERVAL=' "$ENVF" 2>/dev/null | cut -d= -f2)"; shown_int="${shown_int:-300}"
  ensure_zfs_perms
  ensure_sanoid
  say "VAULT setup complete - it should appear in home's Agents card within one poll interval (~${shown_int}s)"
}

case "$ROLE" in
  home)  if [ "$ADD_VAULT" = 1 ]; then add_vault_only
         elif [ "$REPLICATION" = 1 ]; then add_replication_only
         else install_home; fi ;;
  vault) install_vault ;;
esac
