#!/usr/bin/env bash
# mayhem/build.sh — build picolibc (sanitized + SanCov) and the fuzz harnesses in mayhem/harnesses/.
#
# picolibc is a C library, so a harness cannot simply link it next to glibc: libFuzzer, the ASan
# runtime and glibc would resolve their own libc calls to picolibc's FILE/locale/struct ABI. Each
# harness is therefore partially linked (`ld -r`) with picolibc's libc.a/libm.a and every symbol but
# LLVMFuzzerTestOneInput is made local (objcopy -G). The harness and the picolibc code it pulls in
# keep calling picolibc; whatever picolibc leaves undefined (malloc family, syscall wrappers,
# __asan_*/__ubsan_*/__sanitizer_cov_*) binds to the ASan runtime and host glibc as usual.
# picolibc's own malloc and UBSan handler objects are removed from the archive copy so allocations go
# through ASan's allocator and UB reports through clang's runtime.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"          # gitignored by mayhem/.gitignore
mkdir -p "$B"

# Options shared by the fuzz and test builds: picolibc layered on host glibc for syscalls
# (scripts/do-native-configure), with multibyte charsets, wide stdio, long long/long double printf.
# -Dndebug=false: with buildtype plain, ndebug=auto would add -DNDEBUG (meson.build) and compile out
# the library's asserts (regcomp.c/engine.c, search/hash*.c, xdr_rec.c), the very parsers fuzzed.
OPTS=(--buildtype plain -Dndebug=false -Dtls-model=global-dynamic -Dpicocrt=false -Dsemihost=false -Duse-stdlib=true
      -Dposix-console=true -Dthread-local-storage=true -Dthread-local-storage-api=false
      -Dinternal-heap=8388608 -Derrno-function=auto -Dmultilib=false -Dinitfini-array=false
      -Dspecsdir=none -Dmb-capable=true -Dmb-extended-charsets=true -Dio-wchar=true
      -Dio-long-long=true -Dio-pos-args=true -Dio-long-double=true -Dprintf-percent-n=true)

# meson setup || reconfigure keeps the re-run idempotent. The fuzz build (tests=false) builds only
# libc.a (libm is merged into it) and the stub archives: the `all` target also runs picolibc's
# duplicate-symbol check, which rejects the common symbol ___asan_globals_registered that ASan puts in
# every object. The test build (tests=true) builds everything, upstream's test suite included.
lib() { # <builddir> <prefix> <cflags> <tests: true|false>
  local d=$1 p=$2 f=$3 t=$4
  if [ -f "$d/build.ninja" ]; then
    meson configure "$d" "${OPTS[@]}" -Dtests="$t" -Dc_args="$f" -Dc_link_args="$f" >/dev/null
  else
    meson setup "${OPTS[@]}" -Dtests="$t" -Dprefix="$p" -Dc_args="$f" -Dc_link_args="$f" "$d" "$SRC" >/dev/null
  fi
  if [ "$t" = true ]; then
    ninja -C "$d" -j"$MAYHEM_JOBS"
  else
    ninja -C "$d" -j"$MAYHEM_JOBS" libc.a empty-libs/libg.a empty-libs/libm.a empty-libs/libnosys.a \
      libos/fallback/libos-fallback.a libos/dummyhost/libdummyhost.a libc/native/libnative.a
  fi
  meson install --no-rebuild -C "$d" >/dev/null
  # Copy of libc.a without the objects whose symbols must come from the toolchain: the allocator
  # (ASan's), picolibc's own UBSan handlers (clang's runtime), and the uninstrumented assembly
  # memcpy/memset/memmove (ASan's checked interceptors).
  cp "$p/lib/x86_64-linux-gnu/libc.a" "$d/libpico.a"
  local drop
  drop=$(nm -A --defined-only "$d/libpico.a" 2>/dev/null | awk '$3 ~ /^(malloc|free|calloc|realloc|memalign|aligned_alloc|posix_memalign|valloc|pvalloc|malloc_usable_size|__ubsan_.*|memcpy|memmove|memset)$/ { n = split($1, a, ":"); print a[n - 1] }' | sort -u)
  # shellcheck disable=SC2086
  [ -z "$drop" ] || ar d "$d/libpico.a" $drop
}

# Partially link <src> with picolibc into one object exporting only <entry>, so neither the
# fuzzing engine nor glibc can bind to picolibc's symbols and vice versa.
pico_obj() { # <builddir> <prefix> <cflags> <src> <entry> <out.o>
  local d=$1 p=$2 f=$3 src=$4 entry=$5 out=$6
  # shellcheck disable=SC2086
  "$CC" $f -fno-builtin -nostdinc -isystem "$p/include" -isystem "$("$CC" -print-resource-dir)/include" \
    -I"$SRC/mayhem/harnesses" -c "$src" -o "$out.tmp.o"
  ld -r -o "$out.r.o" "$out.tmp.o" "$d/libpico.a"
  objcopy -G "$entry" "$out.r.o" "$out"
  rm -f "$out.tmp.o" "$out.r.o"
}

# 1) picolibc itself, sanitized + SanCov-instrumented (-fsanitize=fuzzer-no-link), DWARF 3.
#    UBSan's `function` check is relaxed (only it): the XDR API calls every filter through
#    `typedef bool_t (*xdrproc_t)(XDR *, ...)` (libc/include/rpc/xdr.h), so xdr_array/xdr_pointer/
#    xdr_free trip it on every call, for any caller, before any input is read.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fno-sanitize=function -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
lib "$B/fuzz" "$B/fuzz-inst" "$FUZZ_CFLAGS" false

# 2) Each harness: a libFuzzer binary and a run-once standalone reproducer.
# shellcheck disable=SC2086
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$B/lsan_off.o"
# shellcheck disable=SC2086
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
for h in "$SRC"/mayhem/harnesses/fuzz_*.c; do
  name=$(basename "$h" .c)
  pico_obj "$B/fuzz" "$B/fuzz-inst" "$FUZZ_CFLAGS" "$h" LLVMFuzzerTestOneInput "$B/$name.o"
  # shellcheck disable=SC2086
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$name.o" "$B/lsan_off.o" -o "/mayhem/$name"
  # shellcheck disable=SC2086
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$name.o" "$B/lsan_off.o" -o "/mayhem/$name-standalone"
done

# 3) The functional oracle: picolibc built again with NORMAL flags and -Dtests=true, so upstream's
#    meson test suite (test/) is built against it for mayhem/test.sh to run, plus mayhem/selftest.c
#    (known answers for every API the harnesses reach) linked against it the same way as a harness.
TEST_CFLAGS="-O2 -g $COVERAGE_FLAGS"
lib "$B/test" "$B/test-inst" "$TEST_CFLAGS" true
pico_obj "$B/test" "$B/test-inst" "$TEST_CFLAGS" "$SRC/mayhem/selftest.c" main "$B/selftest.o"
# shellcheck disable=SC2086
"$CC" $COVERAGE_FLAGS "$B/selftest.o" -o "$B/picolibc_selftest"
