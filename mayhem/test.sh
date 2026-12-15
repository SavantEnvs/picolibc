#!/usr/bin/env bash
#
# mayhem/test.sh — picolibc's own functional suite plus known-answer checks.
# build.sh builds picolibc with its normal flags and -Dtests=true in mayhem/build/test (upstream's
# meson suite under test/: libc-testsuite, test-math, test-posix, test-stdio, test-regex, ...) and
# links mayhem/selftest.c against the same library (mayhem/build/picolibc_selftest). This script only
# RUNS them: `meson test --no-rebuild`, whose per-test verdicts (testlog.json) become the CTRF counts,
# then the selftest, whose output lines are compared with the expected answers below.
# A CTRF report is written to ${CTRF_REPORT:-$SRC/ctrf-report.json}.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/build/test"
BIN="$SRC/mayhem/build/picolibc_selftest"
for f in "$T/build.ninja" "$BIN"; do
  if [ ! -e "$f" ]; then
    echo "test.sh: $f missing — run mayhem/build.sh first" >&2
    exit 1
  fi
done

# 1) Upstream's meson suite. Excluded (counted as skipped), each for a reason outside picolibc's code:
#   test-dirent: picolibc has no readdir(); in this use-stdlib layering it binds to host glibc's,
#     which returns glibc's struct dirent (d_name at offset 19), while the test reads picolibc's
#     <sys/dirent.h> layout (d_name at offset 9), so the file name is never found.
EXCLUDE="test-dirent"
rm -f "$T/meson-logs/testlog.json"
meson test -C "$T" --no-rebuild --print-errorlogs --num-processes "$(nproc)" --timeout-multiplier 10 \
  > "$T/meson-test.out" 2>&1
mrc=$?
tail -n 12 "$T/meson-test.out"
if [ ! -s "$T/meson-logs/testlog.json" ]; then
  echo "FAIL meson test (rc $mrc) wrote no testlog.json" >&2
  cat "$T/meson-test.out" >&2
  emit_ctrf "picolibc-meson-test+selftest" 0 1
  exit 1
fi
# OK / EXPECTEDFAIL pass; SKIP (exit 77) and the exclusions skip; FAIL, UNEXPECTEDPASS, TIMEOUT,
# ERROR fail.
read -r mpassed mfailed mskipped < <(EXCLUDE="$EXCLUDE" python3 -I -c '
import json, os, sys
ex = set(os.environ["EXCLUDE"].split())
p = f = s = 0
for line in open(sys.argv[1]):
    t = json.loads(line)
    name, r = t["name"].split(":")[-1].strip(), t["result"]
    if name in ex:
        s += 1
    elif r in ("OK", "EXPECTEDFAIL"):
        p += 1
    elif r == "SKIP":
        s += 1
    else:
        f += 1
        print("FAIL meson %s: %s" % (t["name"], r), file=sys.stderr)
print(p, f, s)
' "$T/meson-logs/testlog.json")
if [ -z "${mskipped:-}" ]; then
  echo "FAIL could not read $T/meson-logs/testlog.json" >&2
  mpassed=0 mfailed=1 mskipped=0
fi
echo "meson test: $mpassed passed, $mfailed failed, $mskipped skipped (rc $mrc)"

# 2) Known answers from mayhem/selftest.c for every API the fuzz targets reach.
declare -A expect=(
  [regex]='5-8 9-16'
  [sscanf]='3 42 3.5 hello'
  [strtod]='12 xyz'
  [strtol]='-1295 511'
  [printf]='+003.142|ff    |1.23e+04|0x8p-3'
  [strptime]='1709214307 Thursday 060 08'
  [asctime]='Thu Feb 29 13:45:07 2024'
  [asctime_badmon]='Thu ??? 29 13:45:07 2024'
  [tz]='05:46 EDT -0400'
  [fnmatch]='0 1 0'
  [lgammaf]='46.4409 12.8018'
  [libm]='0.841471 1.414214 2.302585'
  [iconv]='63 61 66 c3 a9'
  [mbrtowc]='3 20ac'
  [xdr]='7 abc'
  [strfmon]='[1234.5] [     -7.25]'
)

out=$("$BIN" 2>&1)
rc=$?
declare -A got=()
while IFS= read -r line; do
  got["${line%% *}"]="${line#* }"
done <<< "$out"

passed=0 failed=0
for k in "${!expect[@]}"; do
  if [ "${got[$k]-<missing>}" == "${expect[$k]}" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL $k: expected '${expect[$k]}', got '${got[$k]-<missing>}'" >&2
  fi
done
if [ "$rc" -ne 0 ]; then
  echo "FAIL selftest exited $rc" >&2
  failed=$((failed + 1))
fi
echo "selftest: $passed passed, $failed failed"
emit_ctrf "picolibc-meson-test+selftest" "$((mpassed + passed))" "$((mfailed + failed))" "$mskipped"
