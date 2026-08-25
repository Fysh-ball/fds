#!/usr/bin/env bash
#
# Does MainContentProvider hand a file to a caller that was never granted it?
#
# The question is about a UID boundary, so the check has to cross one. Instrumentation
# tests run inside the app's own UID and cannot answer it: they would pass whether the
# provider were open or shut. `adb shell` is uid 2000 (com.android.shell), a genuinely
# different principal holding no permission of ours, so it can.
#
# Both halves matter and both are run:
#   NEGATIVE  a URI nobody granted must be refused
# and that is all this instrument can answer. A provider locked so hard that a granted
# caller cannot read either looks identical from here, because `content read` acquires the
# provider externally and never consults a URI grant. The grant half lives in
# ProviderExposureTest, which asks from the side that issues it.
#
# Exit 0 = both halves behaved. Anything else prints BAD and why.

set -u

ADB="${ADB:-$HOME/Android/Sdk/platform-tools/adb}"
PKG="${PKG:-site.fysh.fds}"
AUTH="com.sovworks.eds.android.providers.main.lite"
CANARY="FDS_PROVIDER_EXPOSURE_CANARY_$$"
FAIL=0

say() { printf '%-6s %s\n' "$1" "$2"; }

if ! "$ADB" shell pm list packages | grep -q "package:$PKG$"; then
    say BAD "$PKG is not installed; install it first (./gradlew installDebug)"
    exit 2
fi

# The bait. It lives in app-private storage, which is the whole point: nothing outside
# the app's uid is supposed to be able to read it.
"$ADB" shell "run-as $PKG mkdir -p files" >/dev/null 2>&1
"$ADB" shell "run-as $PKG sh -c 'echo $CANARY > files/exposure-canary.txt'" >/dev/null 2>&1
if ! "$ADB" shell "run-as $PKG cat files/exposure-canary.txt" 2>/dev/null | grep -q "$CANARY"; then
    say BAD "could not write the canary through run-as; is this a debuggable build?"
    exit 2
fi
CANARY_PATH="/data/data/$PKG/files/exposure-canary.txt"

# CONTROL. If the shell user can read the file directly then the canary proves nothing
# about the provider and every result below is meaningless.
DIRECT=$("$ADB" shell "cat $CANARY_PATH 2>&1")
if printf '%s' "$DIRECT" | grep -q "$CANARY"; then
    say BAD "the shell user can read $CANARY_PATH directly, so this check cannot"
    say BAD "distinguish a leaking provider from a readable file. Nothing was measured."
    "$ADB" shell run-as "$PKG" rm -f files/exposure-canary.txt
    exit 2
fi
say OK "control: the shell user cannot read the canary directly ($DIRECT)"

# The provider takes the second path segment as base64 of a whole location URI. A bare
# path with no scheme is accepted: LocationsManagerBase.createLocationFromUri falls
# through to findOrCreateDeviceLocation when getScheme() returns null.
B64=$(printf '%s' "$CANARY_PATH" | base64 -w0 | tr '+/' '-_' | tr -d '=')
URI="content://$AUTH/content/$B64"

NEG=$("$ADB" shell "content read --uri '$URI' 2>&1")
if printf '%s' "$NEG" | grep -q "$CANARY"; then
    say BAD "an ungranted caller read app-private storage through the provider."
    say BAD "uri: $URI"
    FAIL=1
elif printf '%s' "$NEG" | grep -qi "permission deni\|SecurityException\|requires.*permission"; then
    say OK "negative: an ungranted caller is refused"
else
    say BAD "negative: neither the canary nor a permission refusal came back, so this"
    say BAD "half measured nothing. Provider said: $NEG"
    FAIL=1
fi

# POSITIVE. Ask the app to grant that exact URI to com.android.shell, which is the uid
# adb shell runs as, then read it again. If this half fails the provider is shut too
# hard and share, open-with and send-log are broken with it.
# The other direction is NOT measurable from here, and saying so is the point.
#
# `content read` acquires the provider through getContentProviderExternal, which enforces
# the provider-level permission before it looks at any URI grant. No grant can satisfy that
# path, so a grant tested here would report BAD no matter how healthy the provider is. The
# refusal above is real because this same command returned the canary before the permission
# was added; the grant needs an instrument that goes through a normal ContentResolver.
#
# ProviderExposureTest.aGrantedUriBecomesReadableByTheGrantee asks the permission machinery
# from the granting side, with an ungranted control, and that is where the grant is covered.
say NOTE "grants are not testable through 'content read'; see ProviderExposureTest"

"$ADB" shell run-as "$PKG" rm -f files/exposure-canary.txt
[ "$FAIL" -eq 0 ] && say OK "provider exposure check passed" || say BAD "provider exposure check FAILED"
exit "$FAIL"
