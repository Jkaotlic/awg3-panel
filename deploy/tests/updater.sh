#!/usr/bin/env bash
# Disposable fixture tests for deploy/awg3panel-updater.sh.
# Requires /run/awg3panel-disposable-test (runs safely with temp dirs on CI & macOS).
set -euo pipefail
export LC_ALL=C

[[ -e /run/awg3panel-disposable-test ]] || { echo 'updater test requires disposable fixture marker' >&2; exit 1; }

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
UPDATER="$ROOT/deploy/awg3panel-updater.sh"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

make_fixture() {
  local work=$1
  mkdir -p "$work/state" "$work/bin" "$work/systemd" "$work/libexec" "$work/rollback" "$work/fakebin" "$work/releases/v0.5.5"
  cat > "$work/config.yaml" <<'YAML'
listen: ""
YAML

  # Initial v0.5.4 binary
  cat > "$work/bin/awg3panel" <<'SH'
#!/usr/bin/env bash
if [[ "${1-}" == "version" ]]; then
  echo "v0.5.4"
  exit 0
fi
exit 0
SH
  chmod 0755 "$work/bin/awg3panel"
  printf '[Unit]\nDescription=old\n' > "$work/systemd/awg3panel.service"

  # Mock systemctl that records actions and checks service state flag
  printf 'active\n' > "$work/svc.state"
  cat > "$work/fakebin/systemctl" <<SH
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$work/systemctl.log"
case "\${1-}" in
  is-active)
    [[ "\$(cat "$work/svc.state" 2>/dev/null)" == "active" ]] && exit 0 || exit 3
    ;;
  restart)
    if [[ -f "$work/fail_on_new_restart" ]] && grep -q "v0.5.5" "$work/bin/awg3panel"; then
      printf 'failed\n' > "$work/svc.state"
      exit 0
    fi
    printf 'active\n' > "$work/svc.state"
    exit 0
    ;;
  daemon-reload)
    exit 0
    ;;
esac
exit 0
SH
  chmod 0755 "$work/fakebin/systemctl"
}

build_tarball() {
  local work=$1 ver=$2 ifaces_rc=${3:-0}
  local pkg="$work/stage/awg3panel-linux-amd64-$ver"
  rm -rf "$work/stage"
  mkdir -p "$pkg/bin" "$pkg/deploy"
  cat > "$pkg/bin/awg3panel" <<SH
#!/usr/bin/env bash
if [[ "\${1-}" == "version" ]]; then
  echo "$ver"
  exit 0
fi
if [[ "\$*" == *"ifaces --ids"* ]]; then
  if [[ "$ifaces_rc" -ne 0 ]]; then
    echo "config parse error" >&2
    exit $ifaces_rc
  fi
  echo "awg0"
  exit 0
fi
exit 0
SH
  chmod 0755 "$pkg/bin/awg3panel"
  printf '[Unit]\nDescription=new-%s\n' "$ver" > "$pkg/deploy/awg3panel.service"
  cp "$ROOT/deploy/awg3panel-updater.sh" "$pkg/deploy/awg3panel-updater.sh"
  cp "$ROOT/deploy/awg3panel-updater.path" "$pkg/deploy/awg3panel-updater.path"
  cp "$ROOT/deploy/awg3panel-updater.service" "$pkg/deploy/awg3panel-updater.service"

  tar -czf "$work/releases/$ver/awg3panel-linux-amd64.tar.gz" -C "$work/stage" "awg3panel-linux-amd64-$ver"
  local sum
  sum=$(sha256_file "$work/releases/$ver/awg3panel-linux-amd64.tar.gz")
  printf '%s  awg3panel-linux-amd64.tar.gz\n' "$sum" > "$work/releases/$ver/awg3panel-linux-amd64.tar.gz.sha256"
}

run_updater() {
  local work=$1
  PATH="$work/fakebin:$PATH" \
  AWG3_UPDATER_STATE_DIR="$work/state" \
  AWG3_UPDATER_BIN_PATH="$work/bin/awg3panel" \
  AWG3_UPDATER_CONFIG_PATH="$work/config.yaml" \
  AWG3_UPDATER_SYSTEMD_DIR="$work/systemd" \
  AWG3_UPDATER_LIBEXEC_DIR="$work/libexec" \
  AWG3_UPDATER_RELEASE_BASE_URL="file://$work/releases" \
  AWG3_UPDATER_LOCK_FILE="$work/updater.lock" \
  AWG3_UPDATER_ROLLBACK_DIR="$work/rollback" \
  AWG3_UPDATER_WAIT_SEC=1 \
  bash "$UPDATER"
}

# 1. Happy path update v0.5.4 -> v0.5.5
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
make_fixture "$WORK"
build_tarball "$WORK" "v0.5.5" 0
printf '{"target_tag":"v0.5.5","requested_at":"2026-12-11T12:00:00Z"}\n' > "$WORK/state/update.request.json"
run_updater "$WORK"
[[ ! -e "$WORK/state/update.request.json" ]] || { echo "request file left behind" >&2; exit 1; }
[[ $("$WORK/bin/awg3panel" version) == "v0.5.5" ]] || { echo "binary not updated" >&2; exit 1; }
grep -q '"state":"succeeded"' "$WORK/state/update.status.json" || { echo "expected succeeded status" >&2; exit 1; }
grep -q 'daemon-reload' "$WORK/systemctl.log" || { echo "expected daemon-reload on unit update" >&2; exit 1; }
rm -rf -- "$WORK"

# 2. Tampered checksum aborts without replacing binary
WORK=$(mktemp -d)
make_fixture "$WORK"
build_tarball "$WORK" "v0.5.5" 0
printf '%064d  awg3panel-linux-amd64.tar.gz\n' 0 > "$WORK/releases/v0.5.5/awg3panel-linux-amd64.tar.gz.sha256"
printf '{"target_tag":"v0.5.5"}\n' > "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected sha256 mismatch failure" >&2; exit 1; fi
[[ $("$WORK/bin/awg3panel" version) == "v0.5.4" ]] || { echo "binary replaced on bad sha256" >&2; exit 1; }
grep -q '"state":"failed"' "$WORK/state/update.status.json" && grep -q '"step":"verify"' "$WORK/state/update.status.json" || { echo "wrong failure status on sha256 mismatch" >&2; exit 1; }
rm -rf -- "$WORK"

# 3. Failed preflight config check aborts without replacing binary
WORK=$(mktemp -d)
make_fixture "$WORK"
build_tarball "$WORK" "v0.5.5" 1
printf '{"target_tag":"v0.5.5"}\n' > "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected preflight check failure" >&2; exit 1; fi
[[ $("$WORK/bin/awg3panel" version) == "v0.5.4" ]] || { echo "binary replaced after preflight fail" >&2; exit 1; }
grep -q '"step":"check"' "$WORK/state/update.status.json" || { echo "expected check step failure" >&2; exit 1; }
rm -rf -- "$WORK"

# 4. Healthcheck failure triggers automatic rollback to v0.5.4
WORK=$(mktemp -d)
make_fixture "$WORK"
build_tarball "$WORK" "v0.5.5" 0
: > "$WORK/fail_on_new_restart"
printf '{"target_tag":"v0.5.5"}\n' > "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected rollback exit 1" >&2; exit 1; fi
[[ $("$WORK/bin/awg3panel" version) == "v0.5.4" ]] || { echo "rollback failed to restore v0.5.4 binary" >&2; exit 1; }
grep -q 'Description=old' "$WORK/systemd/awg3panel.service" || { echo "rollback failed to restore unit" >&2; exit 1; }
[[ "$(cat "$WORK/svc.state")" == "active" ]] || { echo "rollback failed to bring service back active" >&2; exit 1; }
grep -q '"step":"rollback"' "$WORK/state/update.status.json" || { echo "expected rollback step in status" >&2; exit 1; }
rm -rf -- "$WORK"

# 5. Invalid tag & symlink guard clean up request without crash loop
WORK=$(mktemp -d)
make_fixture "$WORK"
printf '{"target_tag":"../evil"}\n' > "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected invalid tag failure" >&2; exit 1; fi
[[ ! -e "$WORK/state/update.request.json" ]] || { echo "invalid request file not cleaned up" >&2; exit 1; }
grep -q '"step":"validate"' "$WORK/state/update.status.json" || { echo "expected validate failure" >&2; exit 1; }

ln -s /etc/hosts "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected symlink rejection" >&2; exit 1; fi
rm -rf -- "$WORK"

# 6. Unsafe tarball containing a symlink is rejected before extraction
WORK=$(mktemp -d)
make_fixture "$WORK"
mkdir -p "$WORK/evilpkg/awg3panel-linux-amd64-v0.5.5/bin"
ln -s /etc/passwd "$WORK/evilpkg/awg3panel-linux-amd64-v0.5.5/unsafe-link"
tar -czf "$WORK/releases/v0.5.5/awg3panel-linux-amd64.tar.gz" -C "$WORK/evilpkg" awg3panel-linux-amd64-v0.5.5
printf '%s  awg3panel-linux-amd64.tar.gz\n' "$(sha256_file "$WORK/releases/v0.5.5/awg3panel-linux-amd64.tar.gz")" > "$WORK/releases/v0.5.5/awg3panel-linux-amd64.tar.gz.sha256"
printf '{"target_tag":"v0.5.5"}\n' > "$WORK/state/update.request.json"
if run_updater "$WORK"; then echo "expected symlinked tarball rejection" >&2; exit 1; fi
[[ $("$WORK/bin/awg3panel" version) == "v0.5.4" ]] || { echo "binary modified by unsafe tarball" >&2; exit 1; }
grep -q '"step":"verify"' "$WORK/state/update.status.json" || { echo "expected verify failure on unsafe tarball" >&2; exit 1; }
rm -rf -- "$WORK"

echo "updater tests passed"
