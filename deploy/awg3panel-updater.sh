#!/usr/bin/env bash
# Privileged oneshot updater triggered by awg3panel-updater.path.
# Downloads the requested GitHub release tarball, verifies SHA256 and config.yaml
# compatibility before swapping the binary, restarts awg3panel.service, and rolls
# back automatically if healthcheck fails. Leaves awgtop.service untouched so
# active WireGuard/AWG tunnels stay up.
set -euo pipefail
export LC_ALL=C

STATE_DIR=/var/lib/awg3panel
BIN_PATH=/usr/local/bin/awg3panel
CONFIG_PATH=/etc/awg3panel/config.yaml
SYSTEMD_DIR=/etc/systemd/system
LIBEXEC_DIR=/usr/local/libexec/awg3panel
RELEASE_BASE_URL=https://github.com/Jkaotlic/awg3-panel/releases/download
LOCK_FILE=/run/awg3panel-updater.lock
ROLLBACK_DIR=/var/lib/awg3panel/update-backup
WAIT_SEC=15

if [[ -e /run/awg3panel-disposable-test ]]; then
  STATE_DIR=${AWG3_UPDATER_STATE_DIR:-$STATE_DIR}
  BIN_PATH=${AWG3_UPDATER_BIN_PATH:-$BIN_PATH}
  CONFIG_PATH=${AWG3_UPDATER_CONFIG_PATH:-$CONFIG_PATH}
  SYSTEMD_DIR=${AWG3_UPDATER_SYSTEMD_DIR:-$SYSTEMD_DIR}
  LIBEXEC_DIR=${AWG3_UPDATER_LIBEXEC_DIR:-$LIBEXEC_DIR}
  RELEASE_BASE_URL=${AWG3_UPDATER_RELEASE_BASE_URL:-$RELEASE_BASE_URL}
  LOCK_FILE=${AWG3_UPDATER_LOCK_FILE:-$LOCK_FILE}
  ROLLBACK_DIR=${AWG3_UPDATER_ROLLBACK_DIR:-$ROLLBACK_DIR}
  WAIT_SEC=${AWG3_UPDATER_WAIT_SEC:-$WAIT_SEC}
fi

if [[ "${EUID:-$(id -u)}" -ne 0 && ! -e /run/awg3panel-disposable-test ]]; then
  echo "awg3panel-updater: требуется запуск от root" >&2
  exit 1
fi

REQ_FILE="$STATE_DIR/update.request.json"
STATUS_FILE="$STATE_DIR/update.status.json"
LOG_FILE="$STATE_DIR/update.log"

log_line() {
  local ts
  ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "now")
  printf '[%s] %s\n' "$ts" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

json_escape() {
  local s=${1-}
  s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\t'/\\t}
  s=${s//$'\r'/}
  s=${s//$'\n'/\\n}
  printf '%s' "$s"
}

TARGET_TAG=""
PREV_VERSION=""

read_log_tail() {
  if [[ -f "$LOG_FILE" && ! -L "$LOG_FILE" ]]; then
    tail -n 25 "$LOG_FILE" 2>/dev/null || true
  fi
}

write_status() {
  local st=$1 step=$2 msg=$3 tail_text=${4-}
  local now tmp
  now=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "")
  if [[ -z "$tail_text" && "$st" == "failed" ]]; then
    tail_text=$(read_log_tail)
  fi
  tmp="$STATUS_FILE.tmp.$$"
  printf '{"state":"%s","target_tag":"%s","prev_version":"%s","step":"%s","message":"%s","log_tail":"%s","updated_at":"%s"}\n' \
    "$(json_escape "$st")" \
    "$(json_escape "$TARGET_TAG")" \
    "$(json_escape "$PREV_VERSION")" \
    "$(json_escape "$step")" \
    "$(json_escape "$msg")" \
    "$(json_escape "$tail_text")" \
    "$(json_escape "$now")" > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$STATUS_FILE"
}

fail_update() {
  local step=$1 msg=$2
  log_line "ERROR [$step]: $msg"
  write_status failed "$step" "$msg"
  exit 1
}

# Symlink guards before locking/touching state.
for guard in "$STATE_DIR" "$STATUS_FILE" "$LOG_FILE" "$ROLLBACK_DIR"; do
  if [[ -L "$guard" ]]; then
    echo "awg3panel-updater: небезопасный symlink: $guard" >&2
    exit 1
  fi
done

mkdir -p "$(dirname "$LOCK_FILE")"
exec 9>"$LOCK_FILE"
if command -v flock >/dev/null 2>&1; then
  flock -n 9 || exit 0
fi

if [[ -L "$REQ_FILE" ]]; then
  rm -f -- "$REQ_FILE" 2>/dev/null || true
  fail_update validate "Отклонён symlink для update.request.json"
fi

if [[ ! -f "$REQ_FILE" ]]; then
  exit 0
fi

# Bound request file size and parse target_tag before removing request file.
req_size=$(wc -c < "$REQ_FILE" 2>/dev/null || echo 999999)
req_raw=""
if [[ "$req_size" -le 4096 ]]; then
  req_raw=$(cat "$REQ_FILE" 2>/dev/null || true)
fi

# Always delete request file immediately after reading so systemd.path never loops.
rm -f -- "$REQ_FILE"

read_panel_version() {
  local raw=""
  if [[ -x "$BIN_PATH" ]]; then
    raw=$("$BIN_PATH" version 2>/dev/null | head -n1 | tr -d '\r' || true)
  fi
  if [[ -n "$raw" ]]; then
    printf '%s' "$raw" | awk '{print ($1 == "awg3panel" && NF >= 2) ? $2 : $1; exit}'
  fi
}

if [[ -x "$BIN_PATH" ]]; then
  PREV_VERSION=$(read_panel_version || true)
fi
[[ -n "$PREV_VERSION" ]] || PREV_VERSION="unknown"

if [[ "$req_size" -gt 4096 ]]; then
  fail_update validate "Файл запроса обновления превышает допустимый размер"
fi

if [[ "$req_raw" =~ \"target_tag\"[[:space:]]*:[[:space:]]*\"(v[0-9]+\.[0-9]+\.[0-9]+)\" ]]; then
  TARGET_TAG=${BASH_REMATCH[1]}
else
  fail_update validate "Некорректный формат update.request.json или тег релиза"
fi

log_line "Starting update from $PREV_VERSION to $TARGET_TAG"
write_status running download "Скачиваю релиз $TARGET_TAG..."

WORK=$(mktemp -d)
cleanup() {
  rm -rf -- "$WORK"
}
trap cleanup EXIT

TARBALL_URL="$RELEASE_BASE_URL/$TARGET_TAG/awg3panel-linux-amd64.tar.gz"
SHA_URL="$RELEASE_BASE_URL/$TARGET_TAG/awg3panel-linux-amd64.tar.gz.sha256"

curl_args=(-fsSL --connect-timeout 15 --max-time 180 --max-redirs 5)
if [[ -e /run/awg3panel-disposable-test && ( "$RELEASE_BASE_URL" == http://127.0.0.1* || "$RELEASE_BASE_URL" == file://* ) ]]; then
  :
else
  curl_args+=(--proto =https --tlsv1.2)
fi

if ! curl "${curl_args[@]}" "$TARBALL_URL" -o "$WORK/bundle.tar.gz" 2>>"$LOG_FILE"; then
  fail_update download "Не удалось скачать архив релиза $TARGET_TAG"
fi
if ! curl "${curl_args[@]}" "$SHA_URL" -o "$WORK/bundle.tar.gz.sha256" 2>>"$LOG_FILE"; then
  fail_update download "Не удалось скачать файл контрольной суммы для $TARGET_TAG"
fi

write_status running verify "Проверяю SHA256 контрольную сумму..."
expected_sha=$(awk 'NF {print tolower($1); exit}' "$WORK/bundle.tar.gz.sha256")
if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
  fail_update verify "Некорректный формат .sha256 для $TARGET_TAG"
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha=$(sha256sum "$WORK/bundle.tar.gz" | awk '{print tolower($1)}')
else
  actual_sha=$(shasum -a 256 "$WORK/bundle.tar.gz" | awk '{print tolower($1)}')
fi
if [[ "$actual_sha" != "$expected_sha" ]]; then
  fail_update verify "Контрольная сумма SHA256 не совпала ($actual_sha != $expected_sha)"
fi

validate_tar_entries() {
  local archive=$1
  local list types
  types=$(tar -tvzf "$archive" 2>>"$LOG_FILE") || return 1
  [[ -n "$types" ]] || return 1
  if printf '%s\n' "$types" | grep -vqE '^[-d]'; then
    return 1
  fi
  list=$(tar -tzf "$archive" 2>>"$LOG_FILE") || return 1
  [[ -n "$list" ]] || return 1
  if printf '%s\n' "$list" | grep -qE '(^/|^\.\.$|^\.\./|/\.\./|/\.\.$)'; then
    return 1
  fi
  return 0
}

if ! validate_tar_entries "$WORK/bundle.tar.gz"; then
  fail_update verify "Архив релиза $TARGET_TAG содержит небезопасные пути или ссылки"
fi

mkdir -p "$WORK/extract"
if ! tar -xzf "$WORK/bundle.tar.gz" -C "$WORK/extract" 2>>"$LOG_FILE"; then
  fail_update verify "Не удалось распаковать архив релиза $TARGET_TAG"
fi

shopt -s nullglob
dirs=("$WORK/extract"/awg3panel-linux-amd64-*)
shopt -u nullglob
if [[ ${#dirs[@]} -ne 1 || ! -d "${dirs[0]}" ]]; then
  fail_update verify "Неожиданная структура архива релиза $TARGET_TAG"
fi
BUNDLE_DIR=${dirs[0]}
NEW_BIN="$BUNDLE_DIR/bin/awg3panel"
if [[ ! -f "$NEW_BIN" || -L "$NEW_BIN" ]]; then
  fail_update verify "В релизе $TARGET_TAG отсутствует бинарь awg3panel"
fi
chmod 0755 "$NEW_BIN"

write_status running check "Проверяю совместимость config.yaml..."
if [[ -f "$CONFIG_PATH" ]]; then
  if ! AWG3PANEL_SYSTEMD=1 "$NEW_BIN" -config "$CONFIG_PATH" ifaces --ids >/dev/null 2>>"$LOG_FILE"; then
    fail_update check "Новый бинарь $TARGET_TAG не прошёл проверку config.yaml; текущая версия не затронута"
  fi
fi

# Backup current binary and unit before touching live files.
mkdir -p -m 0700 "$ROLLBACK_DIR"
HAS_BACKUP=0
if [[ -f "$BIN_PATH" && ! -L "$BIN_PATH" ]]; then
  install -m 0755 "$BIN_PATH" "$ROLLBACK_DIR/awg3panel.prev"
  HAS_BACKUP=1
fi
HAS_UNIT_BACKUP=0
if [[ -f "$SYSTEMD_DIR/awg3panel.service" && ! -L "$SYSTEMD_DIR/awg3panel.service" ]]; then
  install -m 0644 "$SYSTEMD_DIR/awg3panel.service" "$ROLLBACK_DIR/awg3panel.service.prev"
  HAS_UNIT_BACKUP=1
fi

write_status running install "Устанавливаю новую версию $TARGET_TAG..."
install -d "$(dirname "$BIN_PATH")"
install -m 0755 "$NEW_BIN" "$BIN_PATH.new.$$"
mv -f "$BIN_PATH.new.$$" "$BIN_PATH"

NEED_RELOAD=0
if [[ -f "$BUNDLE_DIR/deploy/awg3panel.service" && ! -L "$BUNDLE_DIR/deploy/awg3panel.service" ]]; then
  if [[ ! -f "$SYSTEMD_DIR/awg3panel.service" ]] || ! cmp -s "$BUNDLE_DIR/deploy/awg3panel.service" "$SYSTEMD_DIR/awg3panel.service"; then
    install -d "$SYSTEMD_DIR"
    install -m 0644 "$BUNDLE_DIR/deploy/awg3panel.service" "$SYSTEMD_DIR/awg3panel.service.tmp.$$"
    mv -f "$SYSTEMD_DIR/awg3panel.service.tmp.$$" "$SYSTEMD_DIR/awg3panel.service"
    NEED_RELOAD=1
  fi
fi

if [[ "$NEED_RELOAD" -eq 1 ]]; then
  systemctl daemon-reload
fi

extract_probe_addr() {
  [[ -f "$CONFIG_PATH" ]] || return 1
  local raw
  raw=$(sed -nE 's/^[[:space:]]*listen:[[:space:]]*["'\'']?([^"'\''#[:space:]]+).*/\1/p' "$CONFIG_PATH" | head -n1 || true)
  [[ -n "$raw" && "$raw" == *:* ]] || return 1
  if [[ "$raw" == :* ]]; then
    printf '127.0.0.1%s' "$raw"
  elif [[ "$raw" == 0.0.0.0:* ]]; then
    printf '127.0.0.1:%s' "${raw#0.0.0.0:}"
  elif [[ "$raw" == \[::\]:* ]]; then
    printf '127.0.0.1:%s' "${raw#\[::\]:}"
  else
    printf '%s' "$raw"
  fi
}

do_rollback() {
  local reason=$1
  log_line "Healthcheck failed ($reason); rolling back to $PREV_VERSION"
  write_status running rollback "Проверка после запуска не пройдена ($reason) — откатываю на $PREV_VERSION..."
  if [[ "$HAS_BACKUP" -eq 1 && -f "$ROLLBACK_DIR/awg3panel.prev" ]]; then
    install -m 0755 "$ROLLBACK_DIR/awg3panel.prev" "$BIN_PATH.rb.$$"
    mv -f "$BIN_PATH.rb.$$" "$BIN_PATH"
  fi
  if [[ "$HAS_UNIT_BACKUP" -eq 1 && -f "$ROLLBACK_DIR/awg3panel.service.prev" ]]; then
    install -m 0644 "$ROLLBACK_DIR/awg3panel.service.prev" "$SYSTEMD_DIR/awg3panel.service.rb.$$"
    mv -f "$SYSTEMD_DIR/awg3panel.service.rb.$$" "$SYSTEMD_DIR/awg3panel.service"
    systemctl daemon-reload || true
  fi
  systemctl restart awg3panel.service || true
  if command -v journalctl >/dev/null 2>&1; then
    journalctl -u awg3panel.service -n 15 --no-pager >> "$LOG_FILE" 2>/dev/null || true
  fi
  fail_update rollback "Обновление до $TARGET_TAG не удалось ($reason); выполнен откат на $PREV_VERSION"
}

write_status running restart "Перезапускаю сервис awg3panel и проверяю готовность..."
if ! systemctl restart awg3panel.service 2>>"$LOG_FILE"; then
  do_rollback "systemctl restart awg3panel.service"
fi

PROBE_ADDR=$(extract_probe_addr || true)
healthy=0
for ((i = 1; i <= WAIT_SEC; i++)); do
  if systemctl is-active --quiet awg3panel.service 2>/dev/null; then
    if [[ -n "$PROBE_ADDR" ]]; then
      code=$(curl -sS -o /dev/null --max-time 2 -w '%{http_code}' "http://$PROBE_ADDR/api/ifaces" 2>/dev/null || echo "000")
      if [[ "$code" == "200" || "$code" == "401" ]]; then
        healthy=1
        break
      fi
    else
      healthy=1
      break
    fi
  fi
  sleep 1
done

if [[ "$healthy" -ne 1 ]]; then
  do_rollback "сервис не прошёл healthcheck за ${WAIT_SEC}с"
fi

# Self-update the updater script and units only after the new panel passed healthcheck.
UPDATER_RELOAD=0
if [[ -f "$BUNDLE_DIR/deploy/awg3panel-updater.sh" && ! -L "$BUNDLE_DIR/deploy/awg3panel-updater.sh" ]]; then
  install -d "$LIBEXEC_DIR"
  install -m 0755 "$BUNDLE_DIR/deploy/awg3panel-updater.sh" "$LIBEXEC_DIR/updater.tmp.$$"
  mv -f "$LIBEXEC_DIR/updater.tmp.$$" "$LIBEXEC_DIR/updater"
fi
for unit_name in awg3panel-updater.path awg3panel-updater.service; do
  if [[ -f "$BUNDLE_DIR/deploy/$unit_name" && ! -L "$BUNDLE_DIR/deploy/$unit_name" ]]; then
    if [[ ! -f "$SYSTEMD_DIR/$unit_name" ]] || ! cmp -s "$BUNDLE_DIR/deploy/$unit_name" "$SYSTEMD_DIR/$unit_name"; then
      install -d "$SYSTEMD_DIR"
      install -m 0644 "$BUNDLE_DIR/deploy/$unit_name" "$SYSTEMD_DIR/$unit_name.tmp.$$"
      mv -f "$SYSTEMD_DIR/$unit_name.tmp.$$" "$SYSTEMD_DIR/$unit_name"
      UPDATER_RELOAD=1
    fi
  fi
done
if [[ "$UPDATER_RELOAD" -eq 1 ]]; then
  systemctl daemon-reload
fi

NEW_VER=$(read_panel_version || true)
[[ -n "$NEW_VER" ]] || NEW_VER="$TARGET_TAG"
log_line "Update succeeded: $PREV_VERSION -> $NEW_VER"
write_status succeeded done "Панель успешно обновлена ($PREV_VERSION → $NEW_VER)" "$(read_log_tail)"
