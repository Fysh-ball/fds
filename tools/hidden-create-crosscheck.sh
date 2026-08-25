#!/usr/bin/env bash
# Asks a foreign implementation whether the hidden volume FDS creates is a hidden volume.
#
# HiddenCreateTest proves FDS can read back what FDS wrote, which is exactly the claim a
# broken implementation also passes. cryptsetup shares no code with this app, so if it finds
# both volumes at the offsets it computes from the TrueCrypt format on its own, the geometry
# is right for reasons other than agreement with ourselves.
#
# Non-root: tcryptDump only reads and derives, it does not map a device.
set -euo pipefail

ADB="${ADB:-$HOME/Android/Sdk/platform-tools/adb}"
PKG="site.fysh.fds"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

CONTAINER="$WORK/fds-hidden-create.tc"
OUTER_PASS="outer-passphrase"
HIDDEN_PASS="hidden-passphrase"
SECTOR=512
HEADER=65536
HIDDEN_SIZE=$((3 * 1024 * 1024))

command -v cryptsetup >/dev/null || { echo "BAD: cryptsetup is not installed, nothing can judge this"; exit 1; }

cd "$(dirname "$0")/.."
echo "== creating a container with a hidden volume on the device"
# Not connectedAndroidTest: it uninstalls both APKs when it finishes, and app-private storage
# goes with them, so the container this whole script is about would be deleted before the
# script could read it. Install once, drive the runner directly, uninstall nothing.
./gradlew --console=plain :app:installDebug :app:installDebugAndroidTest > "$WORK/install.log" 2>&1 \
    || { echo "BAD: could not install, see $WORK/install.log"; tail -20 "$WORK/install.log"; exit 1; }

"$ADB" shell am instrument -w -r \
    -e class com.sovworks.eds.fdstest.HiddenCreateTest \
    -e fdsExportContainer 1 \
    "$PKG.test/androidx.test.runner.AndroidJUnitRunner" > "$WORK/run.log" 2>&1 || true

if ! grep -q "^INSTRUMENTATION_CODE: -1" "$WORK/run.log"; then
    echo "BAD: the on-device test did not pass:"
    grep -E "^INSTRUMENTATION_(RESULT|CODE)|FAILURES|junit\." "$WORK/run.log" | head -20
    exit 1
fi
echo "on-device: $(grep -cE '^INSTRUMENTATION_STATUS: current=' "$WORK/run.log") status lines, runner returned OK"

# run-as, not adb pull: the container stays in app-private storage, which is the only place
# the app is guaranteed to be able to write. Debug builds allow run-as; release ones do not,
# which is correct and is why this is a development tool.
"$ADB" exec-out run-as "$PKG" cat files/hidden-create-test.tc > "$CONTAINER" 2>"$WORK/pull.err" || true
"$ADB" shell run-as "$PKG" rm -f files/hidden-create-test.tc >/dev/null 2>&1 || true
if [ ! -s "$CONTAINER" ] || [ "$(stat -c %s "$CONTAINER")" -lt 1048576 ]; then
    echo "BAD: no container reached the host. run-as said: $(cat "$WORK/pull.err")"
    echo "     got $(stat -c %s "$CONTAINER" 2>/dev/null || echo 0) bytes, which is not a container"
    exit 1
fi

SIZE=$(stat -c %s "$CONTAINER")
echo "container: $SIZE bytes"

dump() # passphrase, extra flags
{
    printf '%s' "$1" | cryptsetup tcryptDump --type tcrypt -d - ${2:-} "$CONTAINER" 2>&1
}

field() { sed -n "s/^$2:[[:space:]]*\([0-9]*\).*/\1/p" <<< "$1"; }

fail=0
check() # label, expected, actual
{
    if [ "$2" = "$3" ]; then
        echo "OK   $1: $3"
    else
        echo "BAD  $1: expected $2, cryptsetup says $3"
        fail=1
    fi
}

echo
echo "== outer volume, read by cryptsetup"
OUT="$(dump "$OUTER_PASS")"
if ! grep -q "^MK offset" <<< "$OUT"; then
    echo "BAD: cryptsetup could not open the outer volume at all:"; echo "$OUT"; exit 1
fi
check "outer data starts after both front headers" "$((2 * HEADER))" "$(field "$OUT" 'MK offset')"
# cryptsetup reports the data LENGTH, not the end offset. The outer area runs from
# 2*HEADER to SIZE-2*HEADER, so its length is SIZE-4*HEADER; the same number as the hidden
# volume's END, which is a coincidence of this layout and not the same fact.
check "outer data length" "$((SIZE - 4 * HEADER))" "$(field "$OUT" 'Volume size')"

echo
echo "== hidden volume, read by cryptsetup"
HID="$(dump "$HIDDEN_PASS" --tcrypt-hidden)"
if ! grep -q "^MK offset" <<< "$HID"; then
    echo "BAD: cryptsetup found no hidden volume with the hidden passphrase:"; echo "$HID"; exit 1
fi
check "hidden volume is the size that was asked for" "$HIDDEN_SIZE" "$(field "$HID" 'Volume size')"
check "hidden data ends four header slots short of the end" \
      "$((SIZE - 4 * HEADER))" "$(( $(field "$HID" 'MK offset') + HIDDEN_SIZE ))"

echo
echo "== the outer passphrase must not reach the hidden volume"
if printf '%s' "$OUTER_PASS" | cryptsetup tcryptDump --type tcrypt -d - --tcrypt-hidden \
        "$CONTAINER" >/dev/null 2>&1; then
    echo "BAD  the outer passphrase opened the hidden header: the two volumes share a key"
    fail=1
else
    echo "OK   the outer passphrase is refused by the hidden header"
fi

echo
echo "== the check can fail: a passphrase that was never used"
if printf '%s' "not-either-of-them" | cryptsetup tcryptDump --type tcrypt -d - \
        "$CONTAINER" >/dev/null 2>&1; then
    echo "BAD  cryptsetup opened the container with a passphrase nobody set, so none of the"
    echo "     results above mean anything"
    fail=1
else
    echo "OK   refused, so the OKs above are answers and not a stuck instrument"
fi

echo
[ "$fail" = 0 ] && echo "RESULT: an implementation that shares no code with FDS reads both volumes" \
               || echo "RESULT: MISMATCH, see the BAD lines above"
exit "$fail"
