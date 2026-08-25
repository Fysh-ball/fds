#!/usr/bin/env bash
# Does this app still reach a container in SHARED storage on this device?
#
# Every other test opens fixtures from /sdcard/Android/data/<pkg>/files, which needs no
# permission and no legacy-storage opt-in. That keeps those tests free of permission
# puzzles and it also means they say nothing about the path a real user takes. This script
# is the other half.
#
# The point of doing the push from HERE rather than from the test is that the app cannot
# tell "never pushed" from "pushed and invisible to me": both are File.exists() == false.
# adb shell is a different principal with a different view, so it can establish existence
# from outside. If the verify below fails, the run stops and the test never gets to report
# a misleading red.
set -euo pipefail

FIX="${FIX:-/home/user/work/fds-fixtures}"
PKG="${PKG:-site.fysh.fds}"
REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
SUBDIR="fds-shared-storage-probe"     # kept in step with SharedStorageOpenTest.SUBDIR
FIXTURE="AES_SHA_512_.hc"             # kept in step with SharedStorageOpenTest.FIXTURE
DEST="/sdcard/Download/$SUBDIR"

ADB="${ADB:-$(sed -n 's/^sdk\.dir=//p' "$REPO/local.properties" 2>/dev/null)/platform-tools/adb}"
[ -x "$ADB" ] || ADB="$HOME/Android/Sdk/platform-tools/adb"
[ -x "$ADB" ] || { echo "FAIL: no adb" >&2; exit 1; }
[ -f "$FIX/$FIXTURE" ] || { echo "FAIL: $FIX/$FIXTURE missing. Run tools/mkfixtures.sh." >&2; exit 1; }

echo "== pushing as the shell user =="
"$ADB" shell mkdir -p "$DEST"
"$ADB" push "$FIX/$FIXTURE" "$DEST/$FIXTURE" >/dev/null
"$ADB" shell chmod a+r "$DEST/$FIXTURE"

# Existence proved from outside the app, by size, not by a zero-exit ls. A push that
# transferred nothing still creates the name.
LOCAL_SIZE=$(stat -c %s "$FIX/$FIXTURE")
REMOTE_SIZE=$("$ADB" shell "stat -c %s '$DEST/$FIXTURE' 2>/dev/null || echo 0" | tr -d '\r')
echo "local=$LOCAL_SIZE remote=$REMOTE_SIZE"
if [ "$LOCAL_SIZE" != "$REMOTE_SIZE" ]; then
    echo "BAD: the push did not land intact, so the test would report invisible when the" >&2
    echo "     real cause is a failed transfer. Stopping before it can mislead." >&2
    exit 1
fi
echo "OK: the fixture is on the device and the shell user can see all $REMOTE_SIZE bytes"

echo "== what the platform says =="
echo "  API level:  $("$ADB" shell getprop ro.build.version.sdk | tr -d '\r')"
echo "  perms:"
"$ADB" shell dumpsys package "$PKG" | awk '/EXTERNAL_STORAGE|READ_MEDIA/{print "    "$0}' | tr -d '\r' | sort -u

echo "== installing, then granting =="
# Install first and grant second, in that order, because pm grant needs the package to
# exist. Without the grant a red result would mean "permission not held" and would be read
# as "scoped storage broke it", which is a different finding with a different fix.
(cd "$REPO" && ./gradlew --console=plain \
    -Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true \
    :app:installDebug :app:installDebugAndroidTest)
for p in android.permission.WRITE_EXTERNAL_STORAGE android.permission.READ_EXTERNAL_STORAGE; do
    if "$ADB" shell pm grant "$PKG" "$p" 2>&1 | tr -d '\r' | grep -q .; then
        # A refusal is informative, not fatal: from API 30 these are no-ops for a
        # scoped-storage app and the platform says so rather than granting.
        echo "  note: pm grant $p was refused (expected on a modern API for a no-op perm)"
    else
        echo "  granted: $p"
    fi
done

echo "== running the probe =="
(cd "$REPO" && ./gradlew --console=plain \
    -Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true \
    -Pandroid.testInstrumentationRunnerArguments.class=com.sovworks.eds.fdstest.SharedStorageOpenTest \
    :app:connectedDebugAndroidTest)
