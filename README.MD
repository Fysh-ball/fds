# FDS - Fysh Derived Security

Encrypted file containers on Android, with the key derived from **your passphrase**.

A maintained fork of [EDS Lite](https://github.com/sovworks/edslite) (dead since
2020-04-21), unpaywalled and modernised. Reads and writes VeraCrypt, TrueCrypt,
LUKS and EncFS containers without root.

## Why not Samsung Secure Folder

Secure Folder's data key is generated inside and wrapped by Knox Vault. Your PIN
authenticates you to the keystore that releases that key; it is not the input to a
key derivation function. So the container is bound to one device, cannot be opened
from a PC, cannot be backed up as something you can still decrypt, and its strength
rests on Knox rather than on your passphrase.

FDS derives the key from the passphrase, using the container format's own KDF.
Move the file anywhere, open it with any compatible implementation.

## Status

Not a recommended daily driver yet. What is done and measured, as of 2026-08-23:

| | |
|---|---|
| Build | Gradle 8.13, AGP 8, JDK 17 toolchain, NDK 28.2 |
| SDK | compileSdk 35, targetSdk 28, minSdk 24 |
| ABIs | armeabi-v7a, arm64-v8a, x86, x86_64 |
| Test oracle | 51 containers built by desktop VeraCrypt 1.26, opened by an instrumented suite on-device |
| End to end | added, unlocked, listed, written to, closed and reopened through the real UI on an x86_64 emulator |

`targetSdk` is deliberately held at 28 until the scoped-storage milestone; do not
raise it casually, it will break all file access at once.

### Container support

Measured from the two registries the open path actually consults, not from the
directory listing of `crypto/`: `EncryptionEnginesRegistry` for ciphers, and
`StdLayout.getSupportedHashFuncs()` plus the VeraCrypt override for hashes.

| | Supported | Absent (present in VeraCrypt 1.26) |
|---|---|---|
| Ciphers | AES-XTS, Serpent-XTS, Twofish-XTS | Camellia, Kuznyechik, every cascade |
| Hashes, VeraCrypt | SHA-512, SHA-256, Whirlpool, RIPEMD-160 | BLAKE2s-256, Streebog |
| Hashes, TrueCrypt | SHA-512, Whirlpool, RIPEMD-160 | (TrueCrypt had no others) |

That is 12 of the 60 cipher-hash combinations VeraCrypt 1.26 offers, which
understates real-world coverage: VeraCrypt's own default is AES + SHA-512.

`crypto/kdf/` also contains an HMAC-SHA1 KDF. No volume layout offers it, so a
container made with SHA-1 will not open, and counting it as supported would have
been wrong. An earlier draft of this table did exactly that.

Also inherited from upstream: `ExFat.java` declares 23 native methods and calls
`System.loadLibrary`, but no CMake target in this tree has ever produced that
library. exFAT support does not work and never did. The instrumented suite
asserts the module is absent, so a build that starts producing it turns red here
instead of quietly contradicting this paragraph.

### Unlock cost

Measured on the x86_64 emulator by `KdfTest#reportPerHashKdfCost`, debug build,
native code at `-O2`. These are the numbers for ONE hash attempt at VeraCrypt's
own iteration counts, not for the whole unlock:

| Hash | us/iteration | iterations | one attempt | was |
|---|---|---|---|---|
| SHA-512 | 72 | 500000 | 36 s | 37 s |
| SHA-256 | 64 | 500000 | 32 s | 55 s |
| Whirlpool | 103 | 500000 | 52 s | 61 s |
| RIPEMD-160 | 287 | 655331 | 188 s | 292 s |

An unlock tries the hashes in that order and stops at the one that produces a
header whose CRC checks, so a SHA-512 container costs 36 s and a Whirlpool one
costs 36 + 32 + 52. A container this fork cannot open costs the whole sweep,
twice, because the hidden header is scanned too.

The `was` column is the same test on the same emulator before two changes: the
`engineDigest(byte[],int,int)` override on the JNI RIPEMD-160 and Whirlpool, which
stopped PBKDF2 allocating a throwaway array twice per iteration, and the removal of
the `javax.crypto.Mac` path described below, which is why SHA-256 nearly halved.

Measured end to end from the app's own log, one wrong passphrase against a 5 MiB
AES/SHA-512 container on the same emulator:

| Pass | Cost |
|---|---|
| LUKS, then TrueCrypt (1000 and 2000 iterations) | about 2 s |
| VeraCrypt, normal header, all four hashes | 31 + 48 + 58 + about 290 s |
| VeraCrypt, hidden header, all four hashes | the same again |
| total before the app can say "wrong passphrase" | about 15 minutes |

That end-to-end run was measured before the two KDF changes above and has not been
repeated since, so the 15 minutes is a real stopwatch reading of code that no longer
exists. Derived from the current per-hash table the same sweep is 2 + 2*(36+32+52+188),
about 10 minutes. It is written as derived because it is: nothing has re-measured it.

That is a usability problem, and the fix was discoverability rather than crypto.
The hints already existed and were already wired: container format, hash
algorithm and encryption algorithm are per-container settings (long-press a
container in Manage containers, then Settings), and PIM is offered per-open
behind the gear button in the password dialog as well as persistently. What was
wrong is that they were off the path: three taps deep behind a long-press, unset
by default, and never suggested by the unlock flow, so the default experience was
the full sweep and a wrong passphrase that took minutes to be rejected. An
earlier draft of this section claimed the UI could not set them at all; it can,
and that claim was wrong.

**FDS now records them itself.** The first successful open already knows exactly
which format, cipher and hash worked, so `ContainerBasedLocation` writes those
three down and every later open uses them. The table above collapses to one row:
one derivation instead of a search, for a correct passphrase and a wrong one
alike. Measured as a hash count rather than a stopwatch, by
`OpenHintTest#aHashHintReplacesTheSearchWithOneDerivation`: two hashes tried
unhinted against a SHA-256 container, one hinted.

Two, not four, because that arm pins the format to VeraCrypt. A real unlock does
not: `EdsContainer.SUPPORTED_FORMATS` is TrueCrypt, VeraCrypt, LUKS in that
order, so an unhinted SHA-256 container is measured through the location as
`[SHA-512, whirlpool, ripemd160, SHA256]`. The first three are the TrueCrypt pass
at 1000 iterations and cost about a second between them, which is why they never
appeared on the stopwatch. The first draft of that test asserted two at the
location level and was wrong about the app, not the other way round.

On the wall clock, through the real UI on the same emulator, an AES/SHA-256
container: **80 s the first time, 40 s every time after.** The 80 s is a SHA-512
derivation that cannot match followed by the SHA-256 one that does; the three
cipher attempts per hash cost nothing measurable, because a wrong cipher fails
the header CRC without a KDF. The hinted open logs one `Using SHA256 hash
function` line and one cipher attempt. Those seconds are from the app's own log
under emulator load and do not match the microbenchmark row above to the second;
the hash count is the part being asserted.

Both wall-clock figures predate the two KDF changes and have not been repeated, so
they overstate the current cost: the same two derivations now measure 36 + 32 s
rather than 37 + 55 s in the microbenchmark. They are left as they were read
instead of being scaled, because a number nobody measured should not be written as
if somebody had.

Two things about that are deliberate and neither is an optimisation.

**A hidden open records nothing.** If it did, the recorded hash would be the
hidden volume's, and someone handed the outer passphrase under duress could mount
the outer volume, read its real hash out of its own header, and see that the two
disagree. That difference is proof a hidden volume exists, which is the one thing
the feature exists to deny. `EdsContainerBase.isHiddenVolumeOpened()` is the flag
that stops it, and `OpenHintTest#theHiddenFlagDistinguishesTheTwoVolumes` asserts
it in both directions on the same file. The cost is that a hidden volume keeps
paying the full search.

**An inferred hint can be thrown away; a hint you set cannot.** They are stored
in separate fields for exactly that reason. If the file at that path is replaced
by a different container the inferred hash stops matching, and nothing in
`EdsContainerBase.tryLayout` retries a failed hint on the normal pass, so the
container would be permanently unopenable. An inferred hint that fails is
therefore discarded and the full search is run once. A hint the user typed is
left in force and the open is allowed to fail, because the alternative is the app
deciding it knows the container better than the person who answered.

Two things follow. First, the hash order in `StdLayout` and `VolumeLayout` is a
cost decision and nothing else: a wrong hash cannot pass the header CRC, so
trying the cheap ones first is free. Second, the debug native build passes no
`-O` flag of its own, so clang defaults to `-O0`; `app/CMakeLists.txt` appends
`-O2` to `CMAKE_C_FLAGS_DEBUG` for that reason. Before that, RIPEMD-160 measured
about five minutes per attempt. Any timing taken from a build without it is a
measurement of `-O0`.

A phone is not this emulator and these are not phone numbers. What they are good
for is the shape: the ratios between the hashes, and the fact that an unsupported
container is by far the most expensive thing the app can be asked to do.

### The unlock that killed the app

Until 2026-08-23 an unhinted VeraCrypt open on the emulator was killed by the Android
low-memory killer before it finished. It presented as flakiness: one test in
`OpenHintTest` "failed" with an empty `<failure>` element and the run ended with
`Process crashed`, while the same test passed on its own and had passed in a full
34-test run. Two things made it look like host pressure rather than a defect, and both
were wrong.

The cause was `javax.crypto.Mac`. It had been put on the PBKDF2 inner loop in M1 as an
optimisation, on the reasoning that one native HMAC call per iteration must beat the
generic implementation's six MessageDigest calls. Conscrypt allocates a fresh native
`HMAC_CTX` inside every `doFinal()`, and PBKDF2 calls `doFinal` once per iteration. The
Java object wrapping that context is a few dozen bytes, so nothing ever provoked a GC
while the native heap filled. At the moment of the kill the process held 1.58 GB RSS
against a 108 MB Dalvik heap, with the whole balance in `[anon:scudo:primary]`, inside
a guest with 1536 MB of RAM:

```
lowmemorykiller: Kill 'site.fysh.fds' (27847), uid 10192, oom_score_adj 0
  to free 1583048kB rss, 1414692kB swap; reason: min watermark is breached
```

`HmacNativeMemoryTest` measures both implementations in the same process, three rounds,
with the order swapped on the middle round so warm-up cannot be mistaken for a property
of the code. Over 200000 iterations, two independent runs:

| | round 0 | round 1 | round 2 |
|---|---|---|---|
| generic HMAC, RSS delta | +4 MB | -124 MB | -61 MB |
| `javax.crypto.Mac`, RSS delta | +120 MB | +109 MB | +140 MB |
| generic HMAC, elapsed | 9169 ms | 7338 ms | 6112 ms |
| `javax.crypto.Mac`, elapsed | 11301 ms | 9452 ms | 8629 ms |

The negative deltas are the collector catching up with the previous round's Mac garbage
during the generic loop. The Mac path grew the process on all six rounds across both
runs and never once shrank it. It was also slower on five of those six rounds; the
exception is the first round of a run, which pays class loading in whichever arm goes
first.

So the optimisation was wrong in both directions, and the fix was to delete it.
`MacHMAC` now lives in the test sources, out of the shipped APK, doing two jobs that are
worth keeping. It is the byte-for-byte oracle `KdfTest` compares the hand-rolled
ipad/opad loop against, since an HMAC wrong by one byte produces a wrong master key and
an unopenable container with nothing reporting an error. And it is the positive control
in `HmacNativeMemoryTest`: an assertion that the production path "does not grow the
native heap" passes just as green when the loop never ran, when `/proc` stops answering,
and when the measurement itself is broken, so the same run has to contain something that
does grow and does get caught.

Peak RSS for the class that was being killed: 1.58 GB before, 286 MB after.

Two things about the diagnosis are worth writing down. A `Runtime.totalMemory()` check
would have reported this leak absent, because none of it was on the Java heap. And the
first two runs were read as host memory pressure, which was a real condition at the time
(15 GB box, 4 GB available, six concurrent sessions) and had nothing to do with it.

### The fast path that aborted the process

`LocalEncryptedFileXTS` is the fast IO path: when the container is a plain local
file and the cipher mode is XTS, reads and writes go through `liblocalxts.so`
instead of the Java stack. Its `initContext` opened the container with

```c
int fd = open(path, readOnly ? O_RDONLY : (O_RDWR | O_CREAT));
```

`O_CREAT` with no mode argument. On any bionic built with `_FORTIFY_SOURCE`,
which is every current Android, `__open_2` does not return an error for that: it
calls `__fortify_fatal` and the process takes `SIGABRT`.

```
Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid 13921 (roidJUnitRunner), pid 13902 (site.fysh.fds)
Abort message: 'FORTIFY: open: called with O_CREAT/O_TMPFILE but no mode'
  #03 pc 0000000000000d7e  liblocalxts.so (Java_com_sovworks_eds_crypto_LocalEncryptedFileXTS_initContext+78)
```

So every read-write open of a local container through the fast path killed the
app outright. It survived because the read-only branch is fine and nothing in the
existing suite opened a local container for writing; it surfaced the first time
`OuterVolumeProtectionTest` did, as an empty `<failure>` element and
`Process crashed`, which is the same shape the low-memory kill above wore.

Adding a mode would have been the wrong fix. `O_CREAT` itself does not belong
here: this call opens an existing container in order to decrypt it, and creating
an empty file when the path is missing produces a zero-length container whose
header cannot be read, turning "that file is gone" into "your container is
corrupt". The flag is gone. The same edit released the `GetStringUTFChars` copy
of the path on the success path, which every early return already released and
which therefore leaked on every successful open.

### The reveal button that erased the passphrase

`EditSB` is the password field. It holds its characters in an
`EditableSecureBuffer` rather than an ordinary `Editable` so the plaintext can be
wiped, and its `setText` clears that buffer before writing the new text, which is
the entire point of the class.

What it did not account for is the case where the incoming text IS the buffer.
`TextView.setTransformationMethod` re-sets the view's own text, and
`setInputType` routes through it whenever the masking changes, so pressing the
reveal button reached `setText(mText)` with `mText` being that very `Editable`.
It was cleared, and the now-empty buffer was then copied back over itself.

Pressing the reveal button erased the passphrase you pressed it to look at. No
message, no log line, nothing in the exception path: the field simply appeared
blank, and the obvious reading is that you had mistyped it. It is upstream
behaviour on the ordinary passphrase field, so it predates this fork.

The fix is an identity check. Every other caller passes a different
`CharSequence` and still gets the buffer wiped first:

```java
if(et != null && et != text)
    et.clear();
```

It was found by refusing to settle an argument by reasoning. The reveal button
had just been extended to unmask the protection passphrase as well, and whether
`setInputType` could reach `setText` on these fields was a question about
`TextView` internals that could be answered either way from the source. Typing
into both fields, toggling twice and reading them back answered it in one run:
`expected.length=12 actual.length=0`.

### Hidden volumes

Unlocked, and checked against a two-volume container built by desktop VeraCrypt
with deliberately different contents in each volume.

EDS Lite shipped the plumbing and answered "no" in two methods. `HiddenLayout`
and `veracrypt.HiddenVolumeLayout` point the existing layout at the second of the
four 64 KiB header slots; nothing in the crypto path changed, because the header
carries its own data-area offset. A container with no hidden volume holds random
bytes in that slot, which fail the header CRC exactly as a wrong passphrase does,
which is the property the whole feature depends on.

### Outer-volume protection

Writing to the outer volume of a container that has a hidden volume destroys the
hidden one. That is not a corner case: the outer filesystem cannot see the hidden
volume by construction, so its allocator writes straight through it the first
time you copy a file in. FDS implements VeraCrypt's answer to this, and the
passphrase field on the unlock dialog is where you turn it on.

Give the hidden volume's passphrase in the second field and the outer volume
mounts read-write with the hidden volume's extent fenced off. Three choices in it
are worth stating, because each one is a place the feature could leak:

- **Reads are never refused.** A refused read would be a distinguisher: a region
  the outer filesystem believes is free would behave differently from the rest of
  the free space, which is exactly the observation the hidden volume exists to
  deny.
- **A refusal latches.** Once one write has been turned away the whole outer
  volume goes read-only for that session. A filesystem that has had a write
  refused mid-operation no longer agrees with its own metadata, and letting the
  next write through would corrupt it for real.
- **A wrong protection passphrase refuses the mount** rather than mounting
  unprotected. "The passphrase is wrong" and "this container has no hidden
  volume" are indistinguishable by design, and neither is safe to write to.

The protection passphrase is asked for every time and stored nowhere, not even in
a saved location. A persisted "this container has a hidden volume" flag would
itself be the proof, readable by whoever is holding the phone. For the same
reason the field is offered on every container whose format supports hidden
volumes, whether or not one is there.

It is offered only where it can mean something: on the open path, never while
creating a container, and only for formats that have hidden volumes at all. LUKS
does not, and asking for a second passphrase there would invite the user to type
one and then refuse the mount, which reads as the app being broken. Gating on the
format leaks nothing, because which formats support hidden volumes is public.

The reveal button unmasks both passphrases together. It did not at first, and the
gap mattered more than it looks: the reason to reveal a passphrase is to check a
long one for a typo, and a typo in the protection passphrase does not announce
itself as one. It refuses the mount with the same message a container holding no
hidden volume gives, which is deliberate, and is exactly why looking at what was
typed is the only way to tell them apart.

Known gap: a location with a saved password skips the unlock dialog, so there is
currently no way to enter a protection passphrase for one.

### Creating a hidden volume

Implemented. The create-container wizard has a hidden volume size in megabytes
(0 for none), a passphrase and a keyfile list, all three shown only for formats
that answer `hasHiddenContainerSupport()`.

Zero by default, deliberately. A hidden volume is not a stronger container, it is
a different bargain: the outer volume's filesystem does not know the hidden one is
there, so writing enough to the outer volume destroys it. That is the same trade
described under hidden volume protection above, and nobody should be given it
without asking.

The credentials have to be the hidden volume's own. A hidden volume sharing the
outer volume's passphrase would open whenever the outer one does, which is the
single thing the construction exists to prevent: under coercion you hand over the
outer passphrase, and what it opens has to be all it opens. Creation refuses
rather than falling back, and refuses before the container file is touched.

Three numbers had to be right, and every one of them is silent when wrong:

- The hidden data area ends `RESERVED_HEADER_SIZE` (4 * 64 KiB) short of the end
  of the file, not `2 * HEADER_SIZE`. The obvious reading puts it on top of the
  outer volume's backup header. Measured from a container desktop VeraCrypt built
  before any code was written to produce one: `HiddenGeometryTest` asserts
  20709376 where the guess said 20840448.
- Header field 92 carries the hidden volume's size in the hidden header and zero
  in the outer one. A non-zero value there is a plaintext admission that a hidden
  volume exists.
- The largest hidden volume that fits leaves 384 KiB, not 256 KiB: 128 KiB of
  front headers plus the reserved region it stops short of. Whole megabytes hid
  that off-by-two-slots in every test until one asked in bytes.

The outer volume is formatted first and the hidden volume second, which is forced:
formatting the outer volume writes random data over the whole 128 KiB front header
region, and the hidden header lives at 64 KiB.

`tools/hidden-create-crosscheck.sh` is the check that matters. `HiddenCreateTest`
proves FDS reads back what FDS wrote, which a wrong implementation also passes.
The script creates a container on the device, pulls it, and hands it to
`cryptsetup`, which shares no code with this app: it finds both volumes at the
offsets it computes on its own, refuses the outer passphrase against the hidden
header, and refuses a passphrase nobody set. A container only this code can open
is a container the user cannot recover.

The wizard itself is now measured. `CreateContainerWizardTest` builds the real
fragment and calls `onCreateView`, the seam that assembles the property list and
runs the format editor's load, and reads back which rows actually reached the
screen. That closes the gap this section used to record. It matters in both
directions and neither one crashes: a hidden volume offered for LUKS collects a
size and a passphrase the formatter has nowhere to put, so the user believes in a
hidden volume that was never written, which is the whole feature failing silently
in the one situation it exists for; a hidden volume not offered for VeraCrypt is
simply unreachable from the app, and every test listed above still passes,
because none of them go through this screen.

The hidden rows are checked against `getHiddenVolumeLayout()` rather than against
`hasHiddenContainerSupport()`, which is the flag the wizard reads. Asserting the
flag would restate the line under test and would agree with a format that
answered wrongly; the layout is the object the container code actually uses to
write a hidden header, and it is a separate override on each format.

Not done: the wizard still does not cap the hidden size by what the outer
filesystem has free. The size and credential rules are enforced twice, in the
wizard before the file exists and in the layout at format time, and
`HiddenVolumeArgsTest` requires the two to agree to the sector. Two seams around
the wizard remain unmeasured: `onCreate` is not run, so the savedInstanceState
path that restores the state bundle after a rotation or a process death is not
covered, and `saveProperties` is not run, so what the editors WRITE back into the
bundle when the user edits a field sits between this class and
`HiddenVolumeArgsTest` with neither one on it.

### Keyfiles

Implemented. VeraCrypt and TrueCrypt fold a pool derived from one or more files
into the passphrase before the KDF runs, and FDS now does the same on both paths.
The pool is 64 bytes, or 128 for a VeraCrypt passphrase over 64 bytes.

Opening: the unlock dialog carries a Keyfiles button next to the passphrase
field, gated on `ContainerFormatInfo.hasKeyfilesSupport()` exactly the way the
hidden volume field is gated on `hasHiddenContainerSupport()`. It is offered for
VeraCrypt and TrueCrypt and not for LUKS, whose "key file" is a different feature
wearing the same word: LUKS key material is used directly, not mixed into a
passphrase, and running it through this pool would derive something that unlocks
nothing.

Creating: the wizard has a Keyfiles property instead, shown by the same gate.
The dialog deliberately does NOT offer keyfiles on the create path, because
`CreateContainerFragmentBase` forwards only the passphrase out of it and a
button there would be read by nobody.

Saving: the keyfile list rides the save-password switch. It goes through
`storeProtectedField`, the same settings-key encryption a saved passphrase gets,
and it is cleared when the saved passphrase is cleared. Never one without the
other, and never in the clear: a keyfile list names the files an attacker needs,
which is most of the secret.

Changing a passphrase keeps the keyfile requirement. It has to be said out loud
because the obvious implementation does not: the header is rewritten from the new
passphrase, and folding the keyfiles back in is a separate step. Skip it and a
keyfile-protected container silently becomes openable with the passphrase alone,
while the user goes on believing the opposite. Changing the keyfile SET is not
supported; the passphrase change reuses whatever the container is open with, so
it cannot alter the set by accident.

Hidden volume protection gets the fold too. The protection passphrase is a
second passphrase for a second header, so it needs the same key material the
mount passphrase does; without it, protecting a hidden volume made with keyfiles
is simply impossible. That one was a correctness gap and not a second silent
downgrade, because `initHiddenVolumeProtection` throws when no hidden volume
opens rather than mounting the outer volume read-write with protection quietly
off. One list is used for both volumes: TrueCrypt and VeraCrypt allow the outer
and the hidden volume to carry different keyfiles, this app has one list per
location and no UI for a second, so a hidden volume made with a different set
still cannot be protected here.

All four paths (open, create, change passphrase, hidden volume protection) go
through one function, `EdsContainerBase.headerPassword`, which cuts the passphrase
to the format's limit and then folds in the keyfiles. Four copies of a rule this exacting
is four chances for one to drift, and the drift would not surface as a crash. It
would surface as a container that stops opening.

An empty keyfile is refused, as in VeraCrypt: it would add nothing to the
passphrase, so the container would open without it.

An unreadable keyfile is a hard error that names the path, never a silent
fall-through to the bare passphrase. The fall-through is the tempting
implementation and it is the wrong one, because a missing keyfile and a wrong
keyfile are the same thing to the KDF: falling through would turn "your SD card
is not mounted" into "wrong password" and the user would retype a correct
passphrase forever.

Two limitations, both deliberate. Keyfiles are picked from device storage only,
not from inside another container, because a path inside a container is only
resolvable together with that container's own location and passphrase. And a
keyfile path cannot contain a line break, because the list is stored joined with
newlines; such a path is refused out loud at pick time rather than silently
mangled.

### Passphrases over 64 bytes

VeraCrypt allows 128 bytes and TrueCrypt 64. FDS cuts to the format's own limit
when it opens, creates or changes the passphrase of a container. Before, every
open cut at 64 bytes, so a VeraCrypt container with a longer passphrase did not
open, not even one FDS had created itself.

EDS Lite cut at 64 bytes on both sides, so a VeraCrypt container it made with a
long passphrase holds only the first 64 bytes. When a passphrase over 64 bytes
opens nothing, FDS tries once more with the first 64 bytes, and those containers
still open. The cost is that a wrong passphrase over 64 bytes takes twice as long
to refuse. Desktop VeraCrypt opens such a container with the first 64 bytes typed
in; changing the passphrase in FDS writes the full one.

### Branding and the About dialog

The app called itself "EDS Lite" everywhere: one string drives the launcher label,
the task title and the About dialog, and it had not been touched. It now says FDS,
along with the eight other user-visible strings that named the old program. The two
that still say "EDS Lite" are version-history entries about releases sovworks made,
and rewriting those would put words in upstream's mouth.

Three things in the About dialog were pointed at a vendor that stopped shipping in
2020 and are gone or repointed:

| Was | Now |
|---|---|
| "Make a donation" -> sovworks.com | removed |
| "Check the full version" -> the paid EDS on Google Play | removed |
| "Check the source code" -> sovworks/edslite | this repository |
| Support mail -> eds@sovworks.com | Admin@fysh.site |

A fork whose premise is that those features should not have been paywalled has no
business shipping a button that sells them. Upstream's repository is still recorded,
as `GlobalConfig.UPSTREAM_SOURCE_URL` and in NOTICE, because GPL attribution needs
somewhere to point; it is provenance, not this app's home.

### Automatic locking

Upstream had none. The only thing that ever closed a container by itself was a
per-container inactivity timer whose default is `-1`, so out of the box nothing
closed a container except the user, and a container left mounted stayed mounted
across a locked screen.

Two locks, both defaulting **on**, both switchable in Settings:

| Setting | Trigger | Why |
|---|---|---|
| Close containers when the screen turns off | `ACTION_SCREEN_OFF` | the threat model starts with a device that left its owner's hands, and a mounted container is readable by whoever picks it up |
| Close containers when the app is swiped away | `Service.onTaskRemoved` | removing the app from recents leaves the background service running, so without this the container outlives the visible app |

`ACTION_SCREEN_OFF` cannot be declared in the manifest, so the receiver is
registered by `LocationsServiceBase` at runtime and unregistered in `onDestroy`.
The close is forced, so unsaved data can be lost: that trade is stated in the
setting's own description rather than buried here.

**A lock also forgets the keys the containers did not hold.** Closing every
location wipes each container's passphrase, because `Location.close()` already
does that. Two pieces of key material outlive every location, though: the master
password the user typed to unlock protected settings, and the 32 byte settings
protection key derived from it. Before this both sat in process memory behind a
locked screen, so the lock closed the containers and left the password that
guards the saved container passwords sitting next to them. Both lock paths now
clear them.

The obvious way to write that is wrong, and the test says so rather than the
comment. `SecureBuffer.closeAll()` erases every registered buffer and looks like
exactly the right call at a lock point. It has no callers here and still does not
after this change, for two reasons. It cannot reach the field that caches the
settings key, so `getSettingsProtectionKey` would go on memoising a dead
buffer, the next protected read would throw `key is closed`, and the app would
report a wrong settings password to a user who never set one. And it is a
process-wide sweep with no notion of what is in use: one of the seven
`SecureBuffer` fields in this tree is held for the whole of a container
creation, and a screen timing out during a several-hundred-thousand-iteration
KDF is not a hypothetical. The lock clears the two holders through their own
methods, which erase the buffer *and* null the field.

Only re-derivation can fail, and only for someone who set a master password:
with none set the key comes back from the device-local automatic password with
nothing to type. For someone who did set one, being asked again after a lock is
the feature.

**Writes inside a mounted container are buffered until close.** A crash, a kill,
or a battery pull loses them. That is inherited behaviour, not something these
locks introduced, but the locks make it reachable more often, and it is not fixed
yet.

### Temp files and wiping

Opening a file from a container with another app decrypts it to a temp file,
which `WipeFilesTask` is supposed to erase. Two defects were found in that path
and neither was visible from the call site:

- It seeded `java.util.Random` from the clock. The bytes that overwrote plaintext
  were reconstructible from the seed, so the overwrite was a pattern, not noise.
  Now `SecureRandom`, which costs nothing measurable at 4 KiB a block.
- It opened the file through `getOutputStream()`, which **truncates to zero** and
  then writes the replacement bytes. A filesystem is free to place the new extent
  anywhere, so the blocks holding the plaintext were released unwritten. It also
  always wrote whole 4 KiB blocks, so a 10000-byte file came back 12288 bytes
  long. Now opened `ReadWrite` through `RandomAccessIO`, never writing past the
  original length.

Still best effort, and this is not a guarantee on flash: wear levelling can
retire the original block instead of rewriting it, and no userspace overwrite can
reach it. The real defence is that these files should not hold plaintext for
long.

The overwrite is split out of `wipeFileRnd` as `overwriteFileRnd` so that it can
be tested at all. A wipe destroys its own evidence by design, so a test of the
combined call can only observe that the file is gone, which is equally true of a
wipe that wrote nothing.

Mirror deletion in `LocationsServiceBase.deleteMirror()` now goes through the
wipe instead of unlinking.

### What the app told every other app on the device

Three separate leaks, all of them in what the app published rather than in what
it stored, and none of them visible from inside the app: an app cannot watch
itself being overheard.

**The broadcasts.** `LocationsManagerBase` announced every location change with
`context.sendBroadcast(new Intent(ACTION))` and no package on the intent, which
is a system-wide implicit broadcast. Four actions carried
`PARAM_LOCATION_URI`, which names the encrypted container file, and their timing
says exactly when a container was opened and when it was closed. Any installed
app could register a receiver for `com.sovworks.eds.android.BROADCAST_LOCATION_CHANGED`
and read both, holding no permission. The two `FILE_OPERATION_COMPLETED` senders
were the same shape. All six now go through `LocationsManager.makeInternalBroadcast`,
which calls `setPackage(getPackageName())`. That costs the in-app receivers
nothing, including the two manifest-declared widget receivers, because they are
in this package already.

**The receiver filters.** The three `ACTION_MEDIA_*` filters were registered with
no data spec, and an `IntentFilter` with no data spec matches only intents that
carry no data. The media broadcasts all carry a `file://` URI naming the volume,
so not one of those filters could ever fire: the app was never told a card had
been mounted, unmounted or pulled, and went on holding containers open on storage
that was gone. The symptom is nothing happening, which is also what a working
filter looks like when no card moves, which is why it survived. It is now one
filter with a `file` scheme, and a SEPARATE dataless filter for the two USB
actions, which carry no data and which a scheme would break in the mirror image
of the original bug. `IntentFilterMatchTest` asks `IntentFilter.match` directly,
because these are protected broadcasts a test cannot send, and it carries both
known-bad arms: a bare filter answering `NO_MATCH_DATA`, and a scheme on the USB
filter refusing a dataless intent.

**The content provider.** `MainContentProvider` was `android:exported="true"`
with no permission of any kind. Its `openFile` takes the second segment of the
URI, base64-decodes it into a whole location URI and hands it to
`LocationsManager.getLocation`, which accepts a bare path when the URI has no
scheme. There is no `checkCallingPermission`, no `getCallingPackage` and no
`Binder.getCallingUid` anywhere in its 780 lines. That is a read primitive
running as this app, callable by any installed app with none of its own
permissions, and while a container is mounted it reaches decrypted plaintext.

It now carries a signature-level `site.fysh.fds.permission.MAIN_CONTENT` and
`android:grantUriPermissions="true"`. The second half is not tidiness. The only
`<grant-uri-permission>` was `path="selection"`, so the `/content/<base64>` URIs
that `ActionSendTask`, `FileOpsServiceBase` and the about dialog's send-log hand
to other apps with `FLAG_GRANT_READ_URI_PERMISSION` were never grantable at all:
they worked because the provider was open to everyone. Adding the permission
without widening the grant would have shut share, open-with and send-log with
nothing to show for it.

The refusal cannot be tested from inside the app. Instrumentation runs in the
app's own uid, so it would pass whether the provider were open or shut.
`tools/provider-exposure-check.sh` calls in as `adb shell`, uid 2000, a genuinely
different principal: it writes a canary into app-private storage through
`run-as`, proves the shell user cannot read that file directly, and then asks the
provider for it. Against the unfixed build the canary came back. Against the
fixed one the same call is refused, which is what makes the refusal a
measurement rather than an absence.

The grant is a separate question and it needed a separate instrument, which cost
one wrong answer first. `adb shell content read` was the obvious way to check
that a granted caller still gets through, and it cannot do it: `content`
acquires the provider through `getContentProviderExternal`, which enforces the
provider-level permission before it looks at any URI grant, so no grant could
ever satisfy it. It reported the fixed provider as broken. What that instrument
sees is the provider permission, never a grant, and the two halves are not
symmetric even though they look it. So the grant is asked from the side that
issues it, in `ProviderExposureTest.aGrantedUriBecomesReadableByTheGrantee`: the
app grants one URI to `com.android.shell` and then asks the system whether that
uid may now read it, with an ungranted control on the line before, since
otherwise `GRANTED` is just what the call always says. The rest of
`ProviderExposureTest` pins the two manifest properties, which are what a later
edit would quietly undo.

**The components nobody chose.** A component with an `<intent-filter>` and no
`android:exported` is exported. Upstream never wrote the attribute on anything,
so every answer was a default rather than a decision, and one of them was wrong.
`CancelTaskActivity` cancels a file operation in progress; its filter declared
`com.sovworks.eds.android.ACTION_CANCEL_TASK`, while the constant on the class
is `com.sovworks.eds.android.CANCEL_TASK`, a different string. Nothing in the
tree sent either one through a filter: `getCancelTaskIntent` names the class
outright and the notification carries it as a `PendingIntent`, which resolves as
this app. The filter therefore matched no intent the app sends, and its only
remaining effect was to let anything on the device cancel a running file
operation. It is gone, and the activity is `exported="false"`.

The rest are now stated rather than inherited: `FileManagerActivity` and the
widget config activity and the two widget receivers stay open, because LAUNCHER,
VIEW, SEND, `APPWIDGET_CONFIGURE` and `APPWIDGET_UPDATE` all arrive from another
uid; both services are shut. Leaving the widget receivers open also leaves
`BROADCAST_LOCATION_CHANGED` reachable from outside, which `setPackage` on the
sender does not close: `setPackage` confines what this app SENDS, not what a
receiver ACCEPTS. A spoofed one only makes the widget redraw from state it reads
itself, and the two filters cannot be split without splitting the receiver.

`ManifestExportTest` reads the flags back off the installed package rather than
off the manifest source, and that is not fastidiousness: the manifest that
decides this is the merged one, and a library can put a component in it that
appears nowhere in this repo. `androidx.profileinstaller.ProfileInstallReceiver`
arrives `exported="true"` through a transitive dependency nothing here names.
It is harmless, because it sits behind `android.permission.DUMP`, and that is
the second thing the test had to learn: `exported` is only half the answer. An
exported component behind a signature permission is unreachable; an exported
component behind a NORMAL permission is wide open while the manifest reads as
though something were guarding it. So each row pins the pair, and a separate arm
asserts that every permission named on an exported component is one an ordinary
app cannot be granted.

Its list is exhaustive and a component missing from it is a failure, not a skip:
a test that checked only the rows it listed would go green on a newly added
exported activity, which is the entire case it exists for. All five arms have
been run red. One manifest carrying three defects at once (`CancelTaskActivity`
exported again, an `<activity-alias>` the list does not mention, and
`MAIN_CONTENT` demoted to `protectionLevel="normal"`) turned four of them, each
naming its own cause and none naming another's.

The fifth is the emptiness control, and it earned its place. It cannot go red
from a manifest edit, so it was proved by mutating the `PackageManager` call to
pass no component flags. On that empty list two of the other four arms went
GREEN: with nothing to enumerate, "no component escapes this list" and "no
exported component hides behind a weak permission" are both vacuously true.
That is the exact failure this repo treats as worse than no check at all, and it
is two arms wide here.

`BROADCAST_CLOSE_ALL` is a related non-finding worth writing down. It has a
registered receiver and no sender anywhere in the tree, so it looks like an
external integration point that the `RECEIVER_NOT_EXPORTED` sweep closed. It
never was one: the receiver is registered in `onStart` and unregistered in
`onStop`, so it only ever existed while the file manager was on screen, which is
the one time closing containers from outside would be pointless. Nothing was
removed. The constant and its receiver are left in place, unused.

## MILESTONES

- **M0 build resurrection** - done
- **M1 test oracle** - done. `tools/mkfixtures.sh` builds the 60-cell VeraCrypt
  matrix with a desktop VeraCrypt, `tools/mkhiddenfixture.sh` builds the
  two-volume container, `tools/run-fixture-tests.sh` pushes them and runs the
  instrumented suite. Fixtures are never created by this app, so the fork is
  never checked against its own writer.
- **M2 scoped storage** - SAF, DocumentsProvider, targetSdk 35. Measured first,
  because the ordering turns on it: on an API 34 emulator this app can still see,
  open and write a container in `/sdcard/Download` today. `dumpsys package` shows
  why, and it is not the manifest's `WRITE_EXTERNAL_STORAGE`, which has been a
  no-op since API 30. It is `PRIVATE_FLAG_REQUEST_LEGACY_EXTERNAL_STORAGE`, which
  the platform grants only to apps targeting 29 or lower. `targetSdk 28` is the
  single thing keeping the app usable on modern Android, so raising it is not a
  compliance chore that can be done first and cleaned up after: the SAF path has
  to work BEFORE the bump, or the bump takes shared storage away in the same
  commit. `tools/shared-storage-check.sh` plus `SharedStorageOpenTest` is the
  regression that will turn red the moment that happens, and it is arranged so it
  cannot pass by measuring nothing: the app cannot tell "never pushed" from
  "pushed and invisible to me" (both are `exists() == false`), so the script
  pushes the fixture as the adb shell user, a different principal, and refuses to
  run the test at all unless the byte count on the device matches the byte count
  on disk. Raising `targetSdk` past 33 also makes the `RECEIVER_EXPORTED` / `RECEIVER_NOT_EXPORTED`
  flag mandatory on every runtime `registerReceiver`, and an unflagged one throws
  on first start on Android 14 rather than at build time. Done, ahead of the bump,
  because the flag is accepted at every API level this app supports and adding it
  later means adding it under a crash. The count moved while the work was done, so
  both numbers are here. At the commit that first described this there were
  nineteen `registerReceiver` calls across `LocationsServiceBase`,
  `LocationsManagerBase`, `FileManagerActivityBase` and `LocationListBaseFragment`,
  one of them `LocalBroadcastManager`, which takes no flag at all. Merging the five
  separate `LocationsManagerBase` registrations into one media filter and one USB
  filter (see below: none of the media ones could ever match) brings it to fifteen,
  or fourteen that take a flag.

  Those fourteen are NOT one job. Five listen only to broadcasts the system sends
  (`ACTION_SHUTDOWN`, `ACTION_SCREEN_OFF`, the merged `ACTION_MEDIA_*` filter and
  the merged `ACTION_USB_DEVICE_*` one) and must stay reachable from outside the
  app; flagging those `RECEIVER_NOT_EXPORTED` compiles, ships, and silently stops
  the app ever being told the screen went off, which is one of the two automatic
  locks. The other nine carry the app's own actions and are
  `RECEIVER_NOT_EXPORTED`.

  `QUICKBOOT_POWEROFF` is the one that changed side. It is an OEM broadcast and is
  not a protected one, so an earlier reading of this put it with the app's own
  actions: any app can forge it. It is nonetheless registered `RECEIVER_EXPORTED`,
  because the two failure directions are not symmetric. Exported, a hostile app can
  forge it and force every container shut, which is the safe direction and the same
  thing the user's own lock button does. Not exported, the app never hears the real
  one and leaves containers open across a reboot. A denial of service that closes
  containers is not worth trading a missed close for. The same pass confined the
  app's own broadcasts, shut the content provider, and made every manifest
  component's `android:exported` explicit, which caught a filter that had let any
  app on the device cancel a running file operation: see "What the app told
  every other app on the device" above, which is the part of M2 that was a live
  leak rather than a compliance chore. Outstanding within M2, all of it gated on
  the SAF path landing first: `ACTION_OPEN_DOCUMENT` plus persisted URI
  permissions, finishing `ContainersDocumentProvider`, dropping
  `WRITE_EXTERNAL_STORAGE`, the `targetSdk 35` bump itself, `<queries>` (package
  visibility, which only bites past 30), `POST_NOTIFICATIONS` (past 33) and
  `foregroundServiceType` on `LocationsService` (past 34). That last one is
  deliberately not guessed at now: `dataSync` carries a six-hour cap that a
  mounted container can outlive, and `specialUse` does not, so it is a decision
  to make against the bump rather than a value to fill in early
- **M3 unlock the gated features** - done. Hidden volumes open and are now
  created too; VeraCrypt's passphrase cap raised from TrueCrypt's 64 to 128; the
  format, cipher and hash of a successful open remembered instead of being buried
  in a long-press menu. Outer-volume protection is done, core and UI, verified at
  all four levels: the container, the location, the unlock dialog, and end to end
  with a destructive control proving the unprotected write really does destroy the
  hidden volume. Keyfiles are done: the pool, all four passphrase paths, the
  picker on both sides, the saved-list plumbing. Hidden volume creation is done:
  the wizard collects a size, a passphrase and keyfiles of the hidden volume's
  own, all gated on `hasHiddenContainerSupport()`, and both refusals happen before
  the container file is touched. The geometry was measured from real VeraCrypt
  output before any code was written to produce it, and `cryptsetup` reads back
  what FDS creates. The wizard screen itself is measured now, by
  `CreateContainerWizardTest`. Outstanding within M3: the wizard does not cap the
  hidden size by the outer volume's free space, and neither the rotation path nor
  what the editors write back into the state bundle is covered. The
  standing warning still applies and is not a bug to fix: creating a hidden volume
  inside an outer volume that already holds files overwrites them, which is why
  the size field defaults to 0 and says so
- **M4 hardening** - `allowBackup=false`, `FLAG_SECURE` on by default, both
  automatic locks, the key-zeroing pass and the wipe fix are done. The zeroing
  pass covered the three paths that leaked key material on the failure branch:
  `EdsContainerBase.close()` skipped `_layout.close()` (the call that zeroes the
  master key) whenever the filesystem close threw; `EdsContainerBase.tryLayout()`
  left the cloned passphrase alive on every wrong-password attempt, which for
  LUKS is every attempt; and `luks.VolumeLayout.tryPassword()` left the
  anti-forensic buffer, the derived key and a rejected master key in the heap.
  Outstanding: no persisted trace that a container has a hidden volume,
  `SecureBuffer.closeAll()` still has zero callers, and the temp folder is
  `getWorkDir()`, which defaults to the empty string - what it resolves to and
  whether it survives a lock are still unmeasured
- **M5 release** - F-Droid

## Testing

    tools/mkfixtures.sh          # needs desktop veracrypt and passwordless sudo
    tools/mkhiddenfixture.sh
    tools/run-fixture-tests.sh   # optional argument: Class or Class#method
    tools/shared-storage-check.sh # the shared-storage probe on its own
    tools/hidden-create-crosscheck.sh # creates a hidden volume, then asks cryptsetup
    tools/provider-exposure-check.sh   # calls the content provider in as uid 2000

The suite is instrumented rather than JVM unit tests, and that is not a
preference: every cipher and hash here is a JNI call with no Java fallback, so
the crypto can only be exercised on a real ABI.

| Class | What it checks | Oracle |
|---|---|---|
| `ContainerFixtureTest` | supported containers open and round-trip; a sample of the unsupported ones do not; a wrong passphrase does not | desktop VeraCrypt 1.26 |
| `HiddenVolumeTest` | both volumes of a two-volume container open, and their contents differ | desktop VeraCrypt 1.26 |
| `KdfTest` | PBKDF2 against published vectors; the generic HMAC agrees byte for byte with the platform's own; per-hash cost | OpenSSL via Python `hashlib` |
| `CipherKatTest` | AES-XTS, RIPEMD-160 and Whirlpool known answers; Serpent and Twofish round-trip and are distinct from AES | OpenSSL |
| `UnsupportedMatrixTest` | the FULL negative matrix, all 41 | desktop VeraCrypt 1.26 |
| `HardeningTest` | both automatic locks default on and can be turned off; the wipe preserves the file length and covers the partial last block; the wipe still deletes | the filesystem itself, and a known-bad build of each arm |
| `HmacNativeMemoryTest` | the PBKDF2 inner loop does not grow the native heap, with `javax.crypto.Mac` in the same run as the positive control that proves the measurement can see a leak | `/proc/self/status` VmRSS |
| `HiddenVolumeProtectionTest` | every write that touches the protected extent is refused and every write that misses it goes through, both write paths, the refusal latches, a truncation below the hidden volume is refused, an empty protected range is rejected, and reads are never refused | an in-memory IO the test reads back byte for byte |
| `OuterVolumeProtectionTest` | a write aimed at the hidden volume is refused and the hidden volume still opens with its original contents; the SAME write with no protection destroys it; a wrong protection passphrase refuses the mount | desktop VeraCrypt 1.26, and the unprotected control |
| `ContainerLocationProtectionTest` | the second passphrase survives the trip from the location to the container and switches protection on; an identical open without it has protection off; an empty field means no protection rather than a failed mount; a wrong one refuses the mount as the message the UI shows; close() drops the passphrase | the container's own protected-range state, and the unprotected control |
| `PasswordDialogProtectionTest` | the unlock dialog offers the protection field for a VeraCrypt container and not for LUKS or while creating one; the layout this device resolves actually carries it; what is typed comes back out; a blank field reads as empty and a never-offered one as absent; the reveal button unmasks both passphrases and destroys neither; and the same gating for the keyfiles button, which LUKS must not get and the create path must not get either | the LUKS location as the format control, and known-bad builds of both reveal arms |
| `LocationOpenerBundleTest` | the two Bundle hops between the dialog and the location, for the protection passphrase and for the keyfile list: what the dialog holds reaches the result bundle and is copied onto the open request, a dialog that never offered the field puts nothing there, and the deliberate asymmetry holds (an empty protection passphrase or keyfile list overwrites a stale one, an empty password does not overwrite a saved one) | the bundle contents themselves, and a known-bad that gives the protection branch the password branch's rule |
| `SettingsKeyLockTest` | a protected setting round-trips; dropping the cached settings key costs nothing but a re-derivation and hands back a different buffer; a saved container password still opens after the lock; clearing the master password erases it rather than dropping the reference; and the WRONG lock, erasing the key buffer without dropping the cache, breaks every protected read AND throws out of the saved-password path | the protected preference itself, and the broken state as an executable known-bad |
| `KeyfileTest` | the VeraCrypt keyfile pool, byte for byte against an independent implementation, for one keyfile and for two; keyfile order does not matter; bytes past 1 MiB are ignored and bytes inside the window are not; the pool mixes into an empty, a short and a long passphrase correctly; and three real keyfile containers open with their keyfiles, refuse the wrong keyfile, and refuse the passphrase alone | an independent Python implementation of `Common/Keyfile.c`, and three desktop VeraCrypt containers |
| `KeyfileLocationTest` | keyfiles at the location rather than the container: the three real keyfile fixtures open through `Openable.setPassword` plus `ContainerLocation.setKeyfiles`, the same two setters the opener calls; the same containers stay shut with the keyfiles unset; an unreadable keyfile raises an error naming the path instead of falling through to the bare passphrase; the list round-trips through the setter, an empty list clears a previous one, and closing drops it; and changing the passphrase on a copy keeps the keyfile requirement rather than silently dropping it | desktop VeraCrypt 1.26, and the keyfiles-unset control |
| `PassphraseLengthTest` | a 100 byte passphrase opens a container made by desktop VeraCrypt, and one that differs after byte 64 does not; a container cut at 64 bytes by EDS Lite still opens; a TrueCrypt container opens after a change to a long passphrase; an empty keyfile is refused | desktop VeraCrypt 1.26 for the first two, the app itself for the rest |
| `HiddenCreateTest` | a container created with a hidden volume opens with both passphrases, each reaching its own filesystem; the geometry matches what real VeraCrypt produces; only the hidden header declares a hidden size; and a hidden volume with no credentials of its own, or one too big for the container, is refused before anything is written | `HiddenGeometryTest`'s measurements, and `cryptsetup` via `tools/hidden-create-crosscheck.sh` |
| `HiddenVolumeArgsTest` | the string keys between the wizard's Bundle and the formatter, in both directions, plus the two size rules agreeing to the sector | the layout's own `checkGeometry`, and a known-bad constant |
| `ContainerFormatterParcelTest` | `writeToParcel` and the Parcel constructor agree about every field, and a filesystem name that resolves to nothing is refused rather than defaulted | the round trip itself, which failed on every arm before the class-loader fix |
| `IntentFilterMatchTest` | the media and USB receiver filters can match the broadcasts they are registered for; a bare filter cannot; a scheme on the USB filter breaks it | `IntentFilter.match`, the same call the system makes when it decides who to deliver to |
| `InternalBroadcastTest` | every broadcast that carries a container URI names this package, so it is not delivered device-wide | the intent's own `getPackage()`, against a plain intent as the control |
| `ProviderExposureTest` | `MainContentProvider` declares a signature-level permission AND `grantUriPermissions`, which are the two manifest properties that decide who may read it | `PackageManager`, with `ContainersDocumentProvider`'s `MANAGE_DOCUMENTS` as the control. The refusal itself is measured across a uid boundary by `tools/provider-exposure-check.sh`, which this test cannot do |
| `ManifestExportTest` | which components another app may start, read off the installed package rather than the manifest source, with the list exhaustive so a newly added exported component fails rather than passes unmentioned | `PackageManager`, plus an emptiness control, since every arm reads one call and a short answer would let all of them pass |
| `CreateContainerWizardTest` | which fields the creation wizard puts on the screen, for every supported format: the hidden volume rows appear exactly where the format has a hidden volume layout, keyfiles and PIM follow their own format flags, EncFs and add-an-existing both drop the container fields, the first screen asks only which way to go, a hidden volume is not the default, and the list is exhaustive so a field added later fails rather than passes unmentioned | each format's `getHiddenVolumeLayout()`, a different authority than the flag the wizard reads, plus an emptiness control and ten known-bad builds |
| `OpenHintTest` | a hash hint replaces the search with one derivation; a successful open reports the format, cipher and hash it used; those survive the settings round-trip; a hidden open is distinguishable from an outer one | desktop VeraCrypt 1.26, and the container's own progress reporter |

Every arm of `HardeningTest` has been run against a build with that specific
behaviour reverted, because a test of a property that has no visible symptom is
worth exactly as much as the proof that it can go red. Five arms, two known-bad
builds:

| Arm | Known-bad | What it said |
|---|---|---|
| length preserved | upstream `getOutputStream()` body | `expected:<10000> but was:<12288>` |
| tail covered | whole 4 KiB blocks only, partial tail skipped | `the last partial block (bytes 8192..10000) still holds the original plaintext` |
| defaults on | `DefaultSettingsCommon` returning false | `screen-off lock must default on` |
| can be turned off | getters returning a constant instead of reading the preference | `the screen-off preference is not read` |
| wipe deletes | `file.delete()` removed from the `finally` | `wipeFileRnd left the file behind` |

The two wipe arms fail against different builds and pass against each other's,
which is the point: they are two assertions, not one test written twice.

Two more arms have been run against a known-bad state, both of them constants
that whole-megabyte arithmetic hides:

| Arm | Known-bad | What it said |
|---|---|---|
| `theHiddenVolumeLandsWhereVeraCryptPutsIt` | the hidden data area ending `2 * HEADER_SIZE` short of the end, which is what the format description reads like | `expected:<20840448> but was:<20709376>` |
| `theSizeCheckAgreesWithTheLayoutOnTheExactBoundary` | `CONTAINER_HEADER_OVERHEAD` at 4 header slots instead of 6 | the layout refused the largest size the wizard would offer, with the megabyte loop beside it still green |

`PasswordDialogProtectionTest` has two arms with known-bads, and neither needed
a build made up for the purpose, because both were written against code that was
already broken.

| Arm | Known-bad | What it said |
|---|---|---|
| reveal unmasks both | `toggleShowPassword` before the fix | `the reveal button left the protection passphrase masked` |
| reveal destroys neither | `EditSB.setText` before the fix | `revealing wiped the passphrase: array lengths differed, expected.length=12 actual.length=0` |

In both runs the other tests passed, which is the half that matters: it says the
known-bad build was still a working build, so the failure was the defect and not
a broken copy.

`CreateContainerWizardTest` was run against ten known-bad builds, one mutation at
a time, and all eleven arms turned red at least once. The full sweep is in
`tools/wizard-knownbad.py`.

| Known-bad | Arms it turned |
|---|---|
| `hidden` ignores the format | the LUKS control, and the layout arm |
| `hidden` always false | the VeraCrypt arm, keyfiles, the layout arm, and the escape arm |
| keyfiles ignore the format | keyfiles |
| PIM ignores the format | PIM |
| passphrase asked when adding an existing container | add-an-existing |
| EncFs keeps the container fields | EncFs, and four format arms besides |
| hidden size defaulting to 100 MB | a hidden volume is not the default |
| the first screen enabling the passphrase row | the first screen |
| a row carrying an id this test was never told about | the escape arm |
| `commitProperties` never adding anything to the screen | ten of the eleven |

The last row is the one worth reading. `ManifestExportTest` has the opposite
result recorded above: on an empty list two of its arms go GREEN, because an
assertion that something is ABSENT is satisfied by a screen with nothing on it.
Every absence arm here also names something that must still be there, so an empty
screen fails all four rather than passing them. The single arm that stays green,
`aHiddenVolumeIsNotOfferedByDefault`, asks the editor what value it loaded rather
than whether the row reached the screen, and the row is covered by the VeraCrypt
arm beside it.

Dropping the format check on the hidden rows does NOT turn the keyfiles arm,
which was the one expectation in the sweep that was wrong. It is the test that is
right: `hidden_volume_keyfiles` carries a second gate of its own, and LUKS
answering false to `hasKeyfilesSupport()` blocks it whatever the hidden gate
says. That arm turns under four other mutations.

One production line changed to make this measurable, and it was not a change made
to satisfy the test. `FileSystemTypePropertyEditor` resolved its two strings
through `Fragment.getString`, which goes through `getResources()` and throws the
moment the fragment is not attached to an activity. Every other property editor
in the package resolves through `getHost().getContext()`, which is the method
`PropertyEditor.Host` actually defines, and `PasswordDialogBase` already carries
the same fix with the same reasoning written next to it. This was the one site
reaching past the interface to the Fragment. The strings resolve identically at
runtime, where the host's context is the activity.

`LocationOpenerBundleTest` pins one asymmetry that looks like a copy-paste
mistake and is not. An empty PROTECTION passphrase overwrites a stale one,
because the request bundle is reused across attempts and an empty box means the
user cleared it; an empty PASSWORD does not overwrite a saved one, because a
blank password box means "use the one you have". Those two rules sit a few lines
apart, and the obvious tidy-up is to make the second look like the first. Giving
the protection branch the password branch's rule failed exactly one test with
`clearing the field left the previous protection passphrase in force
expected:<0> but was:<23>`, and the other four passed.

`SettingsKeyLockTest` carries its known-bads as tests rather than as reverted
builds, because the wrong version is a call that exists. Two arms close the key
buffer the way `SecureBuffer.closeAll()` would, require the next read to fail,
and then require the supported clear to repair it. If either ever stops
throwing, the memoisation has changed and the reasoning written beside the lock
is stale.

| Arm | Wrong lock | What it said |
|---|---|---|
| protected settings readable after a lock | `getSettingsProtectionKey().close()` | `InvalidSettingsPassword`, which is the app reporting a wrong settings password to someone who never set one |
| a saved container password survives a lock | the same one call | `RuntimeException: key is closed`, thrown out of `ExternalSettings.getPassword` |

That second pair is the one worth having. A saved container password is not
stored in the clear: `setPassword` encrypts it immediately with the SAME
settings protection key the lock drops. So "the lock forgets the settings key"
and "the lock forgets every saved container password" sit one wiring mistake
apart, and only the first is intended. The positive arm goes through a real
`VeraCryptLocation` and its real external settings, because the provider is the
part that could be wired wrong.

`OuterVolumeProtectionTest` carries its own known-bad rather than needing a
reverted build for one. `theSameWriteWithoutProtectionDestroysTheHiddenVolume`
performs the identical write on an identical copy with the wrapper absent, and
requires the hidden volume to come back damaged. Without it, the protected arm
would pass just as happily if the write had been harmless all along.

### Keyfiles

The keyfile algorithm is fixed by the on-disk format, so there is nothing to
design and three things to get wrong. All three produce a container that this
app and desktop VeraCrypt disagree about, and the disagreement looks exactly
like a wrong passphrase, which is the worst possible symptom: the user retypes
a passphrase that was right the whole time.

1. **The CRC is never finalised.** VeraCrypt feeds the running CRC-32 register
   into the pool as it goes and never applies the final xor. `java.util.zip.CRC32`
   computes the same polynomial and finalises, so it is the obvious class to
   reach for and it is wrong.
2. **The CRC restarts per keyfile, the pool does not.** Each keyfile begins at
   `0xffffffff` again, but the pool accumulates across all of them, and
   the write position resets to 0 per keyfile.
3. **The additions are mod 256.** `pool[w] += crc >>> 24` on a byte, with the
   overflow discarded, not widened.

`Keyfiles.java` carries all three, and `KeyfileTest` checks them against a
separate Python implementation of `Common/Keyfile.c` rather than against
itself. Two golden pool vectors are pinned in the test, so a future edit that
changes the algorithm has to change the vectors too, which is a decision
someone has to make on purpose.

None of that would be worth much on its own. Golden vectors prove two
implementations agree, not that either matches VeraCrypt. So
`tools/mkkeyfilefixture.sh` builds three containers with real VeraCrypt and,
for each one, verifies at creation time that it mounts WITH its keyfiles and
refuses WITHOUT. A keyfile silently ignored during creation cannot produce a
fixture that passes.

The positive arms have been run against a known-bad. Injecting mistake 1, a
finalised CRC, into `Keyfiles.mixInto` failed all three:

| Arm | What it said |
|---|---|
| the one keyfile pool | `arrays first differed at element [0]; expected:<89> but was:<-89>` |
| the two keyfile pool | `arrays first differed at element [0]; expected:<89> but was:<104>` |
| every keyfile container opens | `keyfile_single did not open with its own keyfiles (kf1.bin): WrongFileFormatException: Wrong password or unsupported container format` |

That third line is the symptom this whole section is about, produced on demand.

`aKeyfileContainerStaysShutWithoutItsKeyfiles` is `@LargeTest`. It measured 29
minutes on the emulator: three containers, each swept over every layout and
every hash, because a negative open has no early exit and always pays the full
matrix. `theWrongKeyfileDoesNotOpenIt` is one container at about seven minutes
and stays in the default run, which is enough to catch a keyfile pool that is
being ignored.

`FormatInfo.hasKeyfilesSupport()` now returns true, in `truecrypt.FormatInfo`,
which `veracrypt.FormatInfo` inherits: both formats use the identical pool.
`luks.FormatInfoBase` stays false. It flipped only once the picker existed on
both paths, because a format that advertises a field nothing consumes is worse
than one that admits it has no feature.

Three layers are measured separately, because a green result at one of them
proves nothing about the others:

| Layer | Test | What a failure there would look like |
|---|---|---|
| the pool | `KeyfileTest` | golden vectors disagree |
| the location | `KeyfileLocationTest` | a real container refuses a correct passphrase |
| the dialog and the two Bundle hops | `PasswordDialogProtectionTest`, `LocationOpenerBundleTest` | the button is offered and the selection is dropped on the way |

Four things are `@LargeTest` and the runner excludes them unless you name their
class, because every one is a negative sweep and every container in it pays the
whole layout and hash matrix twice, once against the normal header and once
against the hidden one: `UnsupportedMatrixTest` entire, plus
`KeyfileTest.aKeyfileContainerStaysShutWithoutItsKeyfiles`,
`TrueCryptFixtureTest.theUnsupportedCascadesDoNotOpen` and
`TrueCryptFixtureTest.aWrongPassphraseDoesNotOpenATrueCryptFixture`. The default
run names all four out loud when it skips them, and the sampled arm inside
`ContainerFixtureTest` prints the fixtures it did not test. A coverage cut that
leaves no trace reads afterwards as coverage.

TrueCrypt has fixtures now, and they come from a different implementation than
this one. VeraCrypt 1.26's GUI has a TrueCrypt mode but its command line does
not expose one, so `mkfixtures.sh` cannot write a TrueCrypt volume;
`tools/mktcfixture.sh` drives `tcplay` instead, through a pty because tcplay
reads its passphrase from the terminal and not from a pipe. It writes each
header and then reads it back with `tcplay -i`, so a fixture whose PRF or cipher
does not match what was asked for never reaches the manifest. Eleven volumes:
AES, Serpent and Twofish against SHA-512, RIPEMD-160 and Whirlpool, plus two
cascades that this app does not implement and must refuse.

`TrueCryptFixtureTest` asserts the reported format name, not just that the
container opened. VeraCrypt is a fork of TrueCrypt with the same header layout
and a different magic, and the app tries formats in priority order, so "it
opened" on its own is not evidence that the TrueCrypt path ran at all.

The cost runs the opposite way to the iteration counts, which is worth knowing
before you run it. TrueCrypt derives its header key in 1000 iterations (2000 for
RIPEMD-160) against VeraCrypt's 500000, so a fixture that OPENS is nearly free:
all nine supported ones open and report their cipher and hash in about 3 seconds
on the emulator. A fixture that must be REFUSED pays the entire layout and hash
sweep first, VeraCrypt's 500000 iterations against both the normal and the
hidden header included, because nothing about a TrueCrypt container tells the
search to stop early. Measured on the run that first turned this matrix green,
7 of 7 passing: 1337 s for the two cascades and 6178 s for the nine
wrong-passphrase refusals, 11 minutes 9 seconds and 11 minutes 26 seconds each.
Those two arms are 99.9 percent of the class's 7527 seconds and the other five
cost 8 seconds together, so both are `@LargeTest` and the runner names them when
it skips them.

Serpent and Twofish have no known-answer test here and that is a real gap, not
an oversight: OpenSSL implements neither, so there is no second implementation
on the build host to disagree with ours. They are covered by the container
fixtures instead, which is a weaker statement about the primitive and a stronger
one about the stack.

## Building

    ./gradlew :app:assembleDebug

Requires JDK 17+ and an Android SDK with NDK 28.2.13676358 and CMake 3.22.1. Put
`sdk.dir=/path/to/Android/Sdk` in `local.properties`.

Release signing reads `fds.release.storeFile` / `storePassword` / `keyAlias` /
`keyPassword` from `local.properties`, which is gitignored. Without them the
release variant builds unsigned. Never put signing credentials in
`gradle.properties`.

## Licence

GPL-3.0. Upstream is GPL-2.0-or-later; see NOTICE for the provenance and for why
this repository is the one Fysh project that is not AGPL-3.0.

VeraCrypt is a trademark of IDRIX; TrueCrypt of the TrueCrypt Foundation. FDS is
compatible with their container formats and affiliated with neither.
