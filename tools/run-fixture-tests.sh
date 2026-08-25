#!/usr/bin/env bash
# Push the fixture set produced by tools/mkfixtures.sh onto a connected device and run
# the M1 instrumented tests against it.
#
# Instrumented, not JVM unit tests, and that is not a preference: every cipher and hash in
# this app is a JNI call with no Java fallback, so crypto can only be exercised on a real ABI.
#
# Fixtures go into the app's own external files dir. That path needs no storage permission
# and no legacy-storage opt-in, so a failure is always a missing push and never a
# permission puzzle.

set -euo pipefail

# Optional first argument: a test filter, either Class or Class#method. Without it the
# whole class runs. The filter exists so a single arm can be timed or re-run on its own
# without paying for the other four.
FILTER="${1:-}"

FIX="${FIX:-/home/user/work/fds-fixtures}"
PKG="${PKG:-site.fysh.fds}"
DEST="/sdcard/Android/data/$PKG/files/fixtures"
# Overridable so a copy of this script can be run from anywhere, which is how a long run is
# started safely: bash re-reads a script from a byte OFFSET as it executes, so editing this
# file while a run is in flight resumes the live process in the middle of a different line.
# Not hypothetical: it produced "line 115: e: command not found" and exit 127 AFTER a suite
# that had already passed, which reads afterwards as a failed run.
#   cp tools/run-fixture-tests.sh /tmp/r.sh && REPO=$PWD bash /tmp/r.sh
REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"

# Resolve adb from the SAME sdk gradle builds against. local.properties is authoritative
# for this repo; ANDROID_HOME on this box points at a directory that does not exist, and
# picking it would run the tests against a different platform-tools than the build used.
resolve_adb() {
    local cand
    for cand in \
        "${ADB:-}" \
        "$(sed -n 's/^sdk\.dir=//p' "$REPO/local.properties" 2>/dev/null)/platform-tools/adb" \
        "${ANDROID_HOME:-}/platform-tools/adb" \
        "${ANDROID_SDK_ROOT:-}/platform-tools/adb" \
        "$HOME/Android/Sdk/platform-tools/adb" \
        "$(command -v adb 2>/dev/null || true)"
    do
        [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s' "$cand"; return 0; }
    done
    return 1
}
ADB="$(resolve_adb)" || { echo "FAIL: no usable adb found (tried \$ADB, local.properties sdk.dir, \$ANDROID_HOME, \$ANDROID_SDK_ROOT, ~/Android/Sdk, PATH)" >&2; exit 1; }
echo "adb: $ADB"
[ -d "$FIX" ] || { echo "FAIL: fixture dir $FIX does not exist. Run tools/mkfixtures.sh." >&2; exit 1; }
for m in manifest.tsv payload-manifest.tsv hidden-manifest.tsv hidden-keyfile-manifest.tsv; do
    [ -f "$FIX/$m" ] || { echo "FAIL: $FIX/$m missing. Run tools/mkfixtures.sh, tools/mkhiddenfixture.sh and tools/mkhiddenfixture.sh <dir> kf1.bin." >&2; exit 1; }
done

devices=$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1}')
if [ -z "$devices" ]; then
    echo "FAIL: no device in state 'device'." >&2
    "$ADB" devices >&2
    exit 1
fi
echo "device(s): $(echo "$devices" | tr '\n' ' ')"

# The app must be installed before its external files dir exists, and the fixtures live
# inside that dir. AGP uninstalls both APKs when connectedAndroidTest finishes, and the
# uninstall takes /sdcard/Android/data/<pkg> with it, so every run would otherwise start
# by deleting the fixtures it is about to need. leaveApksInstalledAfterRun keeps them.
LEAVE=-Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true
echo "== installing =="
(cd "$REPO" && ./gradlew --console=plain $LEAVE :app:installDebug :app:installDebugAndroidTest)

echo "== pushing fixtures =="
"$ADB" shell mkdir -p "$DEST"
# Restore the setgid bit before pushing anything. Emulated storage is FUSE, and it derives a
# new file's gid from the parent directory; adb push then fchown()s the file it just wrote to
# the owner it expects. On a setgid directory that fchown is a no-op and succeeds. On a
# directory whose setgid bit has been cleared the requested gid differs from the one FUSE
# imposed, FUSE refuses the chown, and adb reports
#   remote fchown failed: Operation not permitted
# and DISCARDS the file it had already transferred, so the push both fails and deletes.
# A plain `chmod 777` on this directory clears setgid and is therefore enough to break every
# later push; `chmod a+rX` below does not, which is why the two are not interchangeable.
"$ADB" shell "chmod g+s $DEST"
# Push the manifests LAST. A push interrupted halfway then leaves the manifest absent, so
# the test fails with "manifest missing" instead of silently measuring a partial set.
for f in "$FIX"/*.hc; do
    [ -e "$f" ] || { echo "FAIL: no .hc containers in $FIX" >&2; exit 1; }
    "$ADB" push -q "$f" "$DEST/" >/dev/null
done
# The keyfiles themselves, before the manifests. They are not .hc so the glob above misses
# them, and a keyfile fixture without its keyfile is a container nothing can open.
for k in "$FIX"/kf*.bin; do
    [ -e "$k" ] || { echo "FAIL: no kf*.bin keyfiles in $FIX. Run tools/mkkeyfilefixture.sh." >&2; exit 1; }
    "$ADB" push -q "$k" "$DEST/" >/dev/null
done
# The TrueCrypt fixtures, which are .tc rather than .hc because tcplay wrote them and they
# are a different format. The .hc glob above misses them entirely.
for t in "$FIX"/*.tc; do
    [ -e "$t" ] || { echo "FAIL: no .tc containers in $FIX. Run tools/mktcfixture.sh." >&2; exit 1; }
    "$ADB" push -q "$t" "$DEST/" >/dev/null
done
for m in manifest.tsv payload-manifest.tsv hidden-manifest.tsv hidden-keyfile-manifest.tsv keyfile-manifest.tsv tc-manifest.tsv; do
    [ -f "$FIX/$m" ] || { echo "FAIL: $FIX/$m missing. Run tools/mkfixtures.sh, tools/mkhiddenfixture.sh (twice: once bare, once with kf1.bin), tools/mkkeyfilefixture.sh and tools/mktcfixture.sh." >&2; exit 1; }
    "$ADB" push -q "$FIX/$m" "$DEST/" >/dev/null
done

# adb creates this directory as uid shell, mode 0770 shell:ext_data_rw. The app owns
# everything above it but is not shell, so opendir() on its OWN fixture directory fails
# and File.list() returns null: "exists=true, canRead()=false". That reads on the Java
# side as an empty or absent directory, which is why this is a chmod and not a comment.
"$ADB" shell "chmod -R a+rX $DEST"

# One fixture also goes into SHARED storage, which is a different question from all of the
# above. Everything else here lives in the app's own external files dir, a path that needs
# no permission and no legacy-storage opt-in; that keeps these tests free of permission
# puzzles and it also means they say nothing about the path a real user takes, which is a
# container sitting in Download. SharedStorageOpenTest covers that, and it runs in the
# default set, so the push has to happen here too or that class fails with a message
# ("invisible, not absent") that would be a lie.
#
# The push is done from HERE, as the adb shell user, precisely because the app cannot tell
# "never pushed" from "pushed and invisible to me": both are File.exists() == false. A
# different principal establishes existence from outside, so exists() == false inside the
# app can only mean invisible.
SHARED_SUBDIR="fds-shared-storage-probe"   # kept in step with SharedStorageOpenTest.SUBDIR
SHARED_FIXTURE="AES_SHA_512_.hc"           # kept in step with SharedStorageOpenTest.FIXTURE
SHARED_DEST="/sdcard/Download/$SHARED_SUBDIR"
"$ADB" shell mkdir -p "$SHARED_DEST"
"$ADB" push -q "$FIX/$SHARED_FIXTURE" "$SHARED_DEST/$SHARED_FIXTURE" >/dev/null
"$ADB" shell "chmod a+r $SHARED_DEST/$SHARED_FIXTURE"
# By size, not by a zero-exit ls: a push that transferred nothing still creates the name.
sharedwant=$(stat -c %s "$FIX/$SHARED_FIXTURE")
sharedgot=$("$ADB" shell "stat -c %s '$SHARED_DEST/$SHARED_FIXTURE' 2>/dev/null || echo 0" | tr -d '\r')
echo "shared-storage fixture: host=$sharedwant device=$sharedgot"
[ "$sharedwant" = "$sharedgot" ] || { echo "FAIL: the shared-storage push did not land intact, so SharedStorageOpenTest would report invisible when the real cause is a failed transfer." >&2; exit 1; }

# Enumerate, never head/tail: the question here is "did everything arrive", and truncated
# output would read as absence.
want=$(find "$FIX" -maxdepth 1 -name '*.hc' | wc -l)
got=$("$ADB" shell "ls -1 $DEST/*.hc 2>/dev/null | wc -l" | tr -d '\r')
echo "containers: host=$want device=$got"
[ "$want" -eq "$got" ] || { echo "FAIL: push incomplete ($want != $got)" >&2; exit 1; }

# Counted separately rather than folded into the .hc total. A combined number can be right
# while one of the two sets is empty, and "51 files arrived" would then read as coverage of
# a format that has none.
wanttc=$(find "$FIX" -maxdepth 1 -name '*.tc' | wc -l)
gottc=$("$ADB" shell "ls -1 $DEST/*.tc 2>/dev/null | wc -l" | tr -d '\r')
echo "truecrypt containers: host=$wanttc device=$gottc"
[ "$wanttc" -gt 0 ] || { echo "FAIL: no .tc containers on the host. Run tools/mktcfixture.sh." >&2; exit 1; }
[ "$wanttc" -eq "$gottc" ] || { echo "FAIL: .tc push incomplete ($wanttc != $gottc)" >&2; exit 1; }

# The manifests are what the tests read first, so verify them by name rather than trusting
# the container count to stand in for them.
for m in manifest.tsv payload-manifest.tsv hidden-manifest.tsv hidden-keyfile-manifest.tsv keyfile-manifest.tsv tc-manifest.tsv; do
    "$ADB" shell "test -r $DEST/$m" \
        || { echo "FAIL: $m is missing or unreadable at $DEST" >&2; exit 1; }
done
echo "manifests: present and readable"

echo "== running instrumented tests =="
ARGS=()
if [ -n "$FILTER" ]; then
    ARGS+=("-Pandroid.testInstrumentationRunnerArguments.class=$FILTER")
    echo "filter: $FILTER"
else
    # Five things are @LargeTest. Four are negative sweeps with no early exit, so each
    # container tried pays the whole layout and hash matrix including VeraCrypt at 500,000
    # iterations against both headers:
    #   UnsupportedMatrixTest                              41 containers, hours
    #   KeyfileTest.aKeyfileContainerStaysShutWithoutIts.. 3 containers, 29 min measured
    #   TrueCryptFixtureTest.theUnsupportedCascadesDoNot.. 2 containers, 1337 s measured
    #   TrueCryptFixtureTest.aWrongPassphraseDoesNotOpen.. 9 containers, 6178 s measured
    # The fifth is expensive for the same reason without being a negative test at all:
    #   HiddenGeometryTest                                 2 opens, 9 min measured
    # It opens the HIDDEN volume, and reaching the hidden layout means trying and rejecting
    # every cheaper one first, so a hidden open costs 500 s against 29 s for the outer.
    # The TrueCrypt pair is the counterintuitive one: TrueCrypt uses 1000 iterations where
    # VeraCrypt uses 500,000, so its POSITIVE arms take about 3 seconds for all nine
    # fixtures. It is the refusal that is expensive, not the format.
    # Excluded here rather than deleted, and the exclusion is announced by NAME so that a
    # green default run is never mistaken for a run of everything. Naming a class explicitly
    # drops the filter and runs its large arms too:
    #   tools/run-fixture-tests.sh com.sovworks.eds.fdstest.UnsupportedMatrixTest
    #   tools/run-fixture-tests.sh com.sovworks.eds.fdstest.KeyfileTest
    #   tools/run-fixture-tests.sh com.sovworks.eds.fdstest.TrueCryptFixtureTest
    ARGS+=("-Pandroid.testInstrumentationRunnerArguments.notAnnotation=androidx.test.filters.LargeTest")
    echo "excluded: @LargeTest, which is UnsupportedMatrixTest (all of it),"
    echo "          KeyfileTest.aKeyfileContainerStaysShutWithoutItsKeyfiles,"
    echo "          TrueCryptFixtureTest.theUnsupportedCascadesDoNotOpen and"
    echo "          TrueCryptFixtureTest.aWrongPassphraseDoesNotOpenATrueCryptFixture."
    echo "          Run any of those classes by name to include it."
fi
(cd "$REPO" && ./gradlew --console=plain $LEAVE "${ARGS[@]+"${ARGS[@]}"}" :app:connectedDebugAndroidTest)
