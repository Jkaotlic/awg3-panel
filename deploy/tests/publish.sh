#!/usr/bin/env bash
set -euo pipefail
[[ -e /run/awg3panel-disposable-test ]] || { echo 'disposable marker required' >&2; exit 1; }
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/dist"
export RESULT="$work/calls" TAG=v0.1.0 GITHUB_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa GITHUB_REPOSITORY=example/lab
cat >"$work/bin/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$RESULT"
case "$1 $2" in
 'release view') [[ "$FAKE_MODE" == existing-release ]]; exit $? ;;
 'release create')
   if [[ "$FAKE_MODE" == release-create-fail ]]; then exit 1; fi
   touch "$RESULT.published"; exit 0 ;;
 'api --method')
   if [[ "$1 $2 $3" == 'api --method DELETE' ]]; then touch "$RESULT.deleted-tag"; exit 0; fi
   [[ "$FAKE_MODE" != existing-tag && "$FAKE_MODE" != create-ref-fail ]]; exit $? ;;
 api*) [[ "$FAKE_MODE" == existing-tag ]]; exit $? ;;
 *) exit 9 ;;
esac
MOCK
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH"
cd "$work"
printf 'bundle' >dist/awg3panel-linux-amd64.tar.gz
(cd dist && sha256sum awg3panel-linux-amd64.tar.gz >awg3panel-linux-amd64.tar.gz.sha256)
if FAKE_MODE=new bash "$ROOT/deploy/publish-release.sh" >"$work/log" 2>&1; then
  echo 'missing release notes should fail before creating tag' >&2; exit 1
fi
[[ ! -e "$RESULT" ]] || { echo 'missing release notes called gh before failing' >&2; exit 1; }
mkdir -p docs
printf 'Release notes\n' >docs/RELEASE_NOTES.md
for mode in existing-release existing-tag create-ref-fail release-create-fail; do
  rm -f "$RESULT.published" "$RESULT.deleted-tag"
  if FAKE_MODE=$mode bash "$ROOT/deploy/publish-release.sh" >"$work/log" 2>&1; then echo "unsafe publication accepted: $mode" >&2; exit 1; fi
  [[ ! -e "$RESULT.published" ]]
  if [[ "$mode" == release-create-fail && ! -e "$RESULT.deleted-tag" ]]; then
    echo 'failed release creation left orphaned tag' >&2; exit 1
  fi
done
FAKE_MODE=new bash "$ROOT/deploy/publish-release.sh" >"$work/log" 2>&1
[[ -e "$RESULT.published" ]]
grep -q 'api --method POST repos/example/lab/git/refs -f ref=refs/tags/v0.1.0 -f sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$RESULT"
grep -q 'release create v0.1.0 --verify-tag' "$RESULT"
echo 'PASS: release/tag immutability and atomic source binding'
