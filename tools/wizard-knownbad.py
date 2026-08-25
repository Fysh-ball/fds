#!/usr/bin/env python3
"""Prove every arm of CreateContainerWizardTest can go red.

One mutation at a time on production code, run the class, record which arms
turned, restore. A mutation that turns nothing red is the tell that the arm it
was aimed at is not measuring what it claims.
"""
import os, re, shutil, subprocess, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETT = ROOT + "/app/src/main/java/com/sovworks/eds/android/settings"
FRAG = ROOT + "/app/src/main/java/com/sovworks/eds/android/locations/fragments"

FMT  = SETT + "/container/ContainerFormatPropertyEditorBase.java"
CCFB = FRAG + "/CreateContainerFragmentBase.java"
PV   = SETT + "/views/PropertiesView.java"
HVS  = SETT + "/container/HiddenVolumeSizePropertyEditor.java"
CELF = FRAG + "/CreateEDSLocationFragmentBase.java"

# name, file, old, new, arms expected to turn
MUTS = [
 ("hidden fields ignore the format", FMT,
  "boolean hidden = enable && cfi.hasHiddenContainerSupport();",
  "boolean hidden = enable;",
  # NOT keyfilesFollowTheFormat. hidden_volume_keyfiles carries a second gate of
  # its own and LUKS answers false to hasKeyfilesSupport(), so that row stays off
  # whatever this line says. The arm turns under four of the other mutations.
  ["aLuksContainerOffersNoHiddenVolumeFields",
   "theHiddenFieldsFollowTheFormatsOwnHiddenLayout"]),

 ("hidden fields never offered", FMT,
  "boolean hidden = enable && cfi.hasHiddenContainerSupport();",
  "boolean hidden = false;",
  ["aVeraCryptContainerOffersTheHiddenVolumeFields",
   "theHiddenFieldsFollowTheFormatsOwnHiddenLayout",
   "keyfilesFollowTheFormat"]),

 ("keyfiles ignore the format", FMT,
  "pm.setPropertyState(R.string.keyfiles, enable && cfi.hasKeyfilesSupport());",
  "pm.setPropertyState(R.string.keyfiles, enable);",
  ["keyfilesFollowTheFormat"]),

 ("PIM ignores the format", FMT,
  "pm.setPropertyState(R.string.kdf_iterations_multiplier, enable && cfi.hasCustomKDFIterationsSupport());",
  "pm.setPropertyState(R.string.kdf_iterations_multiplier, enable);",
  ["thePimFieldFollowsTheFormat"]),

 ("passphrase asked when adding an existing container", FMT,
  "pm.setPropertyState(R.string.container_password, !addExisting);",
  "pm.setPropertyState(R.string.container_password, true);",
  ["addingAnExistingContainerOffersNoCreationFields"]),

 ("EncFs keeps the container fields", FMT,
  "            updateContainerFormatProperties(!isEncFs && !addExisting, getSelectedContainerFormatInfo(formatId));",
  "            updateContainerFormatProperties(!addExisting, EdsContainer.getSupportedFormats().get(1));",
  ["anEncFsVolumeOffersNoContainerFields"]),

 ("a hidden volume by default", HVS,
  "return getHostFragment().getState().getInt(CreateContainerTaskFragmentBase.ARG_HIDDEN_SIZE, 0);",
  "return getHostFragment().getState().getInt(CreateContainerTaskFragmentBase.ARG_HIDDEN_SIZE, 100);",
  ["aHiddenVolumeIsNotOfferedByDefault"]),

 ("the first screen leaks the passphrase field", CELF,
  """        _propertiesView.setPropertiesState(false);
        _propertiesView.setPropertyState(R.string.create_new_container_or_add_existing_container, true);""",
  """        _propertiesView.setPropertiesState(false);
        _propertiesView.setPropertyState(R.string.create_new_container_or_add_existing_container, true);
        _propertiesView.setPropertyState(R.string.container_password, true);""",
  ["theFirstScreenOnlyAsksWhichWayToGo"]),

 ("a field this test was never told about", CCFB,
  """        super.showCreateNewLocationProperties();
        _propertiesView.setPropertyState(R.string.container_format, true);""",
  """        super.showCreateNewLocationProperties();
        _propertiesView.addProperty(new ContainerSizePropertyEditor(this){{ setId(R.string.free_space); }});
        _propertiesView.setPropertyState(R.string.free_space, true);
        _propertiesView.setPropertyState(R.string.container_format, true);""",
  ["noPropertyEscapesThisList"]),

 ("nothing is ever put on the screen", PV,
  """			if(pi.isEnabled && !added.contains(pi.property.getId()))
				displayProperty(pi.property);""",
  """			if(false && pi.isEnabled && !added.contains(pi.property.getId()))
				displayProperty(pi.property);""",
  ["theWizardActuallyBuildsItsProperties"]),
]

XML = ROOT + "/app/build/outputs/androidTest-results/connected/debug"

def run():
    for f in glob.glob(XML + "/*.xml"):
        os.remove(f)
    p = subprocess.run(
        ["./gradlew", ":app:connectedDebugAndroidTest",
         "-Pandroid.testInstrumentationRunnerArguments.class="
         "com.sovworks.eds.fdstest.CreateContainerWizardTest"],
        cwd=ROOT, capture_output=True, text=True, timeout=1800)
    files = glob.glob(XML + "/*.xml")
    if not files:
        return None, "no results xml: " + p.stdout[-1500:]
    d = open(files[0]).read()
    total = re.search(r'tests="(\d+)"', d)
    failed = re.findall(r'<testcase name="([^"]+)"[^/>]*>\s*<failure', d)
    return (int(total.group(1)) if total else -1, sorted(set(failed)))

only = sys.argv[1:] 
rows = []
for name, path, old, new, expect in MUTS:
    if only and not any(o in name for o in only):
        continue
    src = open(path).read()
    if old not in src:
        rows.append((name, "PATCH DID NOT APPLY", []))
        print("BAD  %-52s patch text not found in %s" % (name, os.path.basename(path)))
        continue
    bak = src
    open(path, "w").write(src.replace(old, new, 1))
    try:
        total, failed = run()
    finally:
        open(path, "w").write(bak)
    if total is None:
        print("BAD  %-52s %s" % (name, failed))
        rows.append((name, "NO RESULTS", []))
        continue
    got = set(failed)
    want = set(expect)
    verdict = "OK " if want <= got else "BAD"
    print("%s  %-52s %d tests, red: %s" % (verdict, name, total, ", ".join(failed) or "(none)"))
    if not want <= got:
        print("     expected red and were not: %s" % ", ".join(sorted(want - got)))
    rows.append((name, verdict, failed))

print()
print("=== summary")
turned = set()
for name, v, failed in rows:
    turned |= set(failed)
    print("%-4s %s" % (v, name))
print()
print("arms proven able to fail: %d" % len(turned))
for t in sorted(turned):
    print("  " + t)
