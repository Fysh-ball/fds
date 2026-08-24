#!/usr/bin/env bash
# Build TrueCrypt fixtures with tcplay, as an oracle independent of this codebase.
#
# Why a separate tool from mkfixtures.sh: VeraCrypt 1.26's command line cannot create a
# TrueCrypt volume. Its GUI has a TrueCrypt mode, the CLI does not, so every fixture in
# manifest.tsv is VeraCrypt and the TrueCrypt code path in this app had no oracle at all.
# tcplay writes real TrueCrypt headers and reads them back, which is exactly the missing
# half.
#
# Two things about tcplay shape this script:
#
#   1. It needs a BLOCK DEVICE. Handed a regular file it fails with "could not get disk
#      info" and exits 0 anyway, so the check for a written header below is not decorative.
#      Each fixture is therefore attached to a loop device, which is why this needs sudo.
#   2. It reads the passphrase with readpassphrase(3), which opens /dev/tty directly and
#      ignores a pipe. "printf | tcplay" answers the first prompt and then dies on the
#      second with "could not read passphrase". tools/ptydrive.py allocates a pty and
#      answers all three prompts: passphrase, repeat, and the "(y/n)" confirmation that
#      comes after the summary. Missing that third one looks exactly like a slow create.
#
# TrueCrypt's KDF is 1000 iterations (2000 for RIPEMD-160) against VeraCrypt's 500,000, so
# these fixtures open roughly 500x faster on an emulator than the VeraCrypt set.

set -euo pipefail

FIX="${FIX:-/home/user/work/fds-fixtures}"
PASS="${PASS:-fds-test-passphrase-do-not-reuse}"
SIZE_BYTES="${SIZE_BYTES:-2097152}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PTY="$HERE/ptydrive.py"
LOG="${LOG:-$FIX/mktc.log}"
MANIFEST="$FIX/tc-manifest.tsv"

# Every loop device this script attaches, so the trap can detach them even on failure.
# A leaked loop device pins the fixture file and the next run silently works on a stale
# attachment instead of the file it just wrote.
LOOPS=()

cleanup() {
    rc=$?
    for lo in ${LOOPS[@]+"${LOOPS[@]}"}; do
        sudo -n losetup -d "$lo" 2>/dev/null || true
    done
    exit $rc
}
trap cleanup EXIT

[ -f "$PTY" ] || { echo "FAIL: $PTY missing" >&2; exit 1; }
command -v tcplay >/dev/null || { echo "FAIL: tcplay not installed" >&2; exit 1; }
sudo -n true 2>/dev/null || { echo "FAIL: passwordless sudo needed for losetup" >&2; exit 1; }
mkdir -p "$FIX"
: > "$LOG"

# What THIS app supports for TrueCrypt, read off the registries rather than assumed:
#   hashes  StdLayout.getHashFuncs()                      SHA-512, Whirlpool, RIPEMD-160
#   ciphers EncryptionEnginesRegistry.getSupported...()   AES, Serpent, Twofish (XTS, single)
# Cascades are deliberately absent from that registry, so the two cascade fixtures below
# are negative controls: real TrueCrypt volumes this app is expected to refuse. Without
# them, "FDS opened everything in the manifest" would be a claim about a manifest that only
# ever contained things it supports.
#   tcplay name | manifest cipher | manifest hash | expect_fds
MATRIX=(
    "AES-256-XTS|SHA512|AES|SHA-512|yes"
    "AES-256-XTS|RIPEMD160|AES|RIPEMD-160|yes"
    "AES-256-XTS|whirlpool|AES|Whirlpool|yes"
    "SERPENT-256-XTS|SHA512|Serpent|SHA-512|yes"
    "SERPENT-256-XTS|RIPEMD160|Serpent|RIPEMD-160|yes"
    "SERPENT-256-XTS|whirlpool|Serpent|Whirlpool|yes"
    "TWOFISH-256-XTS|SHA512|Twofish|SHA-512|yes"
    "TWOFISH-256-XTS|RIPEMD160|Twofish|RIPEMD-160|yes"
    "TWOFISH-256-XTS|whirlpool|Twofish|Whirlpool|yes"
    "AES-256-XTS,TWOFISH-256-XTS,SERPENT-256-XTS|SHA512|AES-Twofish-Serpent|SHA-512|no"
    "TWOFISH-256-XTS,AES-256-XTS|SHA512|Twofish-AES|SHA-512|no"
)

make_one() {
    local tcpcipher="$1" tcpprf="$2" name="$3"
    local path="$FIX/$name.tc"

    rm -f "$path"
    head -c "$SIZE_BYTES" /dev/zero > "$path"

    local lo
    lo="$(sudo -n losetup --find --show "$path")" || { echo "  losetup failed" >&2; return 1; }
    LOOPS+=("$lo")

    sudo -n python3 "$PTY" "$PASS" "$PASS" "y" -- \
        tcplay -c -d "$lo" -a "$tcpprf" -b "$tcpcipher" -z -w >> "$LOG" 2>&1 || true

    # tcplay exits 0 on "could not get disk info", so its exit code proves nothing. What
    # proves a header was written is a header: the first 512 bytes of a fresh zero file are
    # all zero, and an encrypted TrueCrypt header is not.
    if ! xxd -l 512 "$path" | grep -qv '0000 0000 0000 0000 0000 0000 0000 0000'; then
        echo "  no header written" >&2
        sudo -n losetup -d "$lo" 2>/dev/null || true
        return 1
    fi

    # The oracle: tcplay reads back what it wrote and reports the PRF and cipher. If this
    # disagrees with what we asked for, the fixture is mislabelled and every test that
    # trusts the manifest is measuring the wrong thing.
    local info
    info="$(sudo -n python3 "$PTY" "$PASS" -- tcplay -i -d "$lo" 2>&1 || true)"
    sudo -n losetup -d "$lo" 2>/dev/null || true
    LOOPS=(${LOOPS[@]/$lo})

    echo "$info" >> "$LOG"
    if ! echo "$info" | grep -qi "PBKDF2 PRF:[[:space:]]*$tcpprf\b"; then
        echo "  readback PRF is not $tcpprf" >&2
        return 1
    fi
    if ! echo "$info" | grep -qi "Cipher:[[:space:]]*$tcpcipher\b"; then
        echo "  readback cipher is not $tcpcipher" >&2
        return 1
    fi
    return 0
}

printf 'name\tcipher\thash\tcreated\texpect_fds\n' > "$MANIFEST"
made=0
failed=0
for row in "${MATRIX[@]}"; do
    IFS='|' read -r tcpcipher tcpprf mcipher mhash expect <<< "$row"
    name="tc_$(echo "${mcipher}_${mhash}" | tr -c 'A-Za-z0-9_' '_')"
    printf '%-40s ' "$name"
    if make_one "$tcpcipher" "$tcpprf" "$name"; then
        printf '%s\t%s\t%s\tyes\t%s\n' "$name" "$mcipher" "$mhash" "$expect" >> "$MANIFEST"
        made=$((made+1))
        echo "OK"
    else
        failed=$((failed+1))
        echo "BAD"
    fi
done

echo
echo "made $made, failed $failed, manifest rows $(( $(wc -l < "$MANIFEST") - 1 ))"
echo "manifest: $MANIFEST"
echo "log:      $LOG"
[ "$failed" -eq 0 ] || exit 1
[ "$made" -eq "${#MATRIX[@]}" ] || { echo "FAIL: made $made of ${#MATRIX[@]}" >&2; exit 1; }
