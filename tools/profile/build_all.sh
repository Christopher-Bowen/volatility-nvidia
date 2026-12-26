#!/usr/bin/env bash
# Build external driver profiles. Start with the setup steps in tools/profile/README.md.
#
#   printf '%s\n' 550.163.01 570.133.07 > "$PROFILES/versions.txt"
#   bash tools/profile/build_all.sh --tags "$PROFILES/versions.txt" --out "$PROFILES" \
#       --dwarf2json "$D2J" --jobs "$JOBS" --python "$(command -v python)"
#
# Every input is explicit. A version whose profile is already in DIR (an nvidia-<version>-open-* directory with a
# profile.json) is skipped, so a stopped run resumes. Each version's result goes to DIR/status.tsv (version, built |
# not-built | skipped, seconds, the build's last line) and its log to DIR/logs/build-<version>.log; the run goes on
# after a version that does not build and returns 1 if any requested build failed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TAGS="" OUT="" D2J="" JOBS="" PY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tags) TAGS=${2:?}; shift 2 ;;
    --out) OUT=${2:?}; shift 2 ;;
    --dwarf2json) D2J=${2:?}; shift 2 ;;
    --jobs) JOBS=${2:?}; shift 2 ;;
    --python) PY=${2:?}; shift 2 ;;
    *) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  esac
done
[ -n "$TAGS" ] && [ -n "$OUT" ] && [ -n "$D2J" ] && [ -n "$JOBS" ] && [ -n "$PY" ] || { sed -n '2,6p' "$0"; exit 2; }
[ -r "$TAGS" ] && [ -f "$TAGS" ] || { echo "Cannot read tags file: $TAGS" >&2; exit 2; }
"$PY" "$HERE/build_profile.py" check --out "$OUT" --dwarf2json "$D2J" || exit 1
STATUS="$OUT/status.tsv"
[ -s "$STATUS" ] || printf 'version\tstatus\tseconds\tresult\n' > "$STATUS" || exit 1
echo "build_all.sh sha256 $(sha256sum "$0" | cut -c1-16); build_profile.py $(sha256sum "$HERE/build_profile.py" | cut -c1-16); tags $(sha256sum "$TAGS" | cut -c1-16)"
built=0 failed=0 skipped=0
# Keep counters in this shell and keep build commands off the tag list's input.
while read -r v rest <&3 || [ -n "$v" ]; do
  [[ -z "$v" || "$v" == \#* ]] && continue
  if ls -d -- "$OUT"/nvidia-"$v"-open-*/profile.json >/dev/null 2>&1; then
    printf '%s\tskipped\t-\talready built\n' "$v" >> "$STATUS" || exit 1
    echo "[$(date +%T)] $v: skipped"
    ((skipped+=1))
    continue
  fi
  start=$(date +%s)
  if res=$("$PY" "$HERE/build_profile.py" build "$v" --out "$OUT" --dwarf2json "$D2J" --jobs "$JOBS" 2>&1 | tail -n 1) &&
      ls -d -- "$OUT"/nvidia-"$v"-open-*/profile.json >/dev/null 2>&1; then
    st=built
    ((built+=1))
  else
    st=not-built
    ((failed+=1))
  fi
  printf '%s\t%s\t%s\t%s\n' "$v" "$st" $(( $(date +%s) - start )) "$res" >> "$STATUS" || exit 1
  echo "[$(date +%T)] $v: $st — $res"
done 3< "$TAGS" || exit 1
echo
echo "built $built / not-built $failed / skipped $skipped"
[ "$failed" -eq 0 ]
