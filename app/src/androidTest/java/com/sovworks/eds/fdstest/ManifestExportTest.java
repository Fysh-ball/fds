package com.sovworks.eds.fdstest;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Which components another app on the device may actually reach.
 *
 * A component with an intent-filter and no android:exported is exported. Upstream never wrote
 * the attribute anywhere, so every answer was a default nobody chose, and one of them was
 * wrong: CancelTaskActivity's filter let anything on the device cancel a file operation in
 * progress.
 *
 * This reads the flags back off the INSTALLED package rather than off the manifest source,
 * for two reasons that both bit during this work. The manifest that decides the question is
 * the merged one, and a library can put a component in it that appears nowhere in this repo:
 * androidx.profileinstaller.ProfileInstallReceiver arrives exported through a transitive
 * dependency nothing here names. And exported is only half the answer. That receiver is
 * exported and unreachable, because it sits behind android.permission.DUMP, while an exported
 * component behind a NORMAL permission is exported and wide open even though the manifest
 * reads as though something were guarding it. So each row below pins the pair, and a separate
 * arm asserts that every permission named on an exported component is one an ordinary app
 * cannot be granted.
 */
@RunWith(AndroidJUnit4.class)
public class ManifestExportTest
{
    /** Reachable by any app: exported with no permission in front of it. */
    private static final String OPEN = "";
    /** Not reachable from outside at all. */
    private static final String INTERNAL = null;

    /**
     * name -> INTERNAL, OPEN, or the permission a foreign caller must hold.
     *
     * INTERNAL is the interesting column. Every one of those was startable by anything on
     * the device before this pass, because nobody had written the attribute down.
     */
    private static Map<String, String> expected()
    {
        Map<String, String> m = new TreeMap<>();
        String a = "com.sovworks.eds.android.";

        // LAUNCHER, VIEW and SEND. The front door, and it has to be open.
        m.put(a + "filemanager.activities.FileManagerActivity", OPEN);
        // APPWIDGET_CONFIGURE arrives from the launcher, another uid.
        m.put(a + "activities.LocationShortcutWidgetConfigActivity", OPEN);
        // APPWIDGET_UPDATE arrives from the system. This is also what leaves
        // BROADCAST_LOCATION_CHANGED reachable from outside: setPackage confines what this
        // app SENDS, not what a receiver ACCEPTS, and the two filters cannot be split
        // without splitting the receiver. A spoofed one only redraws the widget.
        m.put(a + "widgets.LocationShortcutWidget", OPEN);
        m.put(a + "widgets.CloseAllContainersWidget", OPEN);

        // Exported, behind a signature permission nothing outside this signing key holds.
        m.put(a + "providers.MainContentProvider", "site.fysh.fds.permission.MAIN_CONTENT");
        // A DocumentsProvider is reached by the system picker, which holds MANAGE_DOCUMENTS.
        m.put(a + "providers.ContainersDocumentProvider", "android.permission.MANAGE_DOCUMENTS");

        // Cancels a file operation in progress. Reached only as a PendingIntent from this
        // app's own notification, which resolves as this app, so the export bought nothing.
        m.put(a + "activities.CancelTaskActivity", INTERNAL);
        m.put(a + "service.FileOpsService", INTERNAL);
        m.put(a + "service.LocationsService", INTERNAL);

        // No filters, never had any: exported defaults to false. Listed so the exhaustiveness
        // arm below can actually be exhaustive.
        for(String n: new String[]{
                "locations.activities.LocationListActivity",
                "locations.activities.CreateLocationActivity",
                "locations.activities.LocationSettingsActivity",
                "filemanager.activities.ImageViewerActivity",
                "locations.activities.CloseLocationsActivity",
                "locations.activities.OpenLocationsActivity",
                "activities.VersionHistory",
                "settings.activities.ProgramSettingsActivity",
                "settings.activities.OpeningOptionsActivity"})
            m.put(a + n, INTERNAL);

        // Merged in by libraries nothing in this repo names directly. They are in the
        // shipped manifest, so they are this app's attack surface whoever wrote them.
        m.put("androidx.profileinstaller.ProfileInstallReceiver", "android.permission.DUMP");
        m.put("androidx.startup.InitializationProvider", INTERNAL);

        return m;
    }

    private static Map<String, ComponentInfo> installed() throws Exception
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(),
                PackageManager.GET_ACTIVITIES | PackageManager.GET_RECEIVERS
                        | PackageManager.GET_SERVICES | PackageManager.GET_PROVIDERS
                        | PackageManager.MATCH_DISABLED_COMPONENTS);

        Map<String, ComponentInfo> m = new HashMap<>();
        if(pi.activities != null) for(ActivityInfo i: pi.activities) m.put(i.name, i);
        if(pi.receivers != null) for(ActivityInfo i: pi.receivers) m.put(i.name, i);
        if(pi.services != null) for(ServiceInfo i: pi.services) m.put(i.name, i);
        if(pi.providers != null) for(ProviderInfo i: pi.providers) m.put(i.name, i);
        return m;
    }

    /**
     * What a foreign caller must hold to reach this component, or INTERNAL if it cannot.
     *
     * The permission lives on a different field per component type, and a provider has two.
     * Reading the wrong one would report every provider as unguarded.
     */
    private static String reachability(ComponentInfo ci)
    {
        if(!ci.exported)
            return INTERNAL;
        String p = null;
        if(ci instanceof ProviderInfo)
        {
            ProviderInfo pr = (ProviderInfo) ci;
            // The read side is the one that matters here: everything guarded in this app is
            // guarded against being read. A write-only guard would be a finding, not a pass.
            p = pr.readPermission != null ? pr.readPermission : pr.writePermission;
        }
        else if(ci instanceof ServiceInfo)
            p = ((ServiceInfo) ci).permission;
        else if(ci instanceof ActivityInfo)
            p = ((ActivityInfo) ci).permission;
        return p == null ? OPEN : p;
    }

    private static String describe(String r)
    {
        if(r == INTERNAL) return "not exported";
        if(OPEN.equals(r)) return "exported, NO permission";
        return "exported, behind " + r;
    }

    /**
     * The control. Every arm below reads one PackageManager call, so an empty or short
     * answer would let all of them pass while measuring nothing. MATCH_DISABLED_COMPONENTS
     * is here because ContainersDocumentProvider sits behind android:enabled and would
     * otherwise vanish on some builds, taking its assertion with it.
     */
    @Test
    public void theComponentListIsActuallyPopulated() throws Exception
    {
        Map<String, ComponentInfo> got = installed();
        assertTrue("PackageManager returned " + got.size() + " components for this package, "
                        + "fewer than the " + expected().size() + " this test names. Every "
                        + "other arm reads that list, so a short one makes them pass without "
                        + "measuring anything.",
                got.size() >= expected().size());
    }

    @Test
    public void everyComponentIsReachableByExactlyWhoItShouldBe() throws Exception
    {
        Map<String, ComponentInfo> got = installed();
        StringBuilder wrong = new StringBuilder();

        for(Map.Entry<String, String> e: expected().entrySet())
        {
            ComponentInfo ci = got.get(e.getKey());
            assertNotNull(e.getKey() + " is not in the installed package at all. Renamed, "
                    + "removed, or this list is stale.", ci);

            String actual = reachability(ci);
            boolean same = actual == INTERNAL ? e.getValue() == INTERNAL
                                              : actual.equals(e.getValue());
            if(!same)
                wrong.append("\n  ").append(e.getKey())
                     .append("\n      is:       ").append(describe(actual))
                     .append("\n      expected: ").append(describe(e.getValue()));
        }

        if(wrong.length() > 0)
            fail("a component is reachable by a different set of callers than intended."
                    + wrong
                    + "\n  If that is deliberate, say so in expected() and say why there.");
    }

    /**
     * An exported component behind a permission any app can ask for is an exported component.
     * Nothing else here would notice: the row above would match, because the permission is
     * the one the row names.
     */
    @Test
    public void noExportedComponentHidesBehindAPermissionAnyoneCanHold() throws Exception
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        StringBuilder weak = new StringBuilder();

        for(Map.Entry<String, ComponentInfo> e: new TreeMap<>(installed()).entrySet())
        {
            String perm = reachability(e.getValue());
            if(perm == INTERNAL || OPEN.equals(perm))
                continue;

            PermissionInfo pi;
            try
            {
                pi = ctx.getPackageManager().getPermissionInfo(perm, 0);
            }
            catch(PackageManager.NameNotFoundException nf)
            {
                weak.append("\n  ").append(e.getKey()).append(" names ").append(perm)
                    .append(", which is not declared on this device (")
                    .append(nf.getMessage())
                    .append("). An undeclared permission guards nothing.");
                continue;
            }

            int base = pi.protectionLevel & PermissionInfo.PROTECTION_MASK_BASE;
            if(base != PermissionInfo.PROTECTION_SIGNATURE
                    && base != PermissionInfo.PROTECTION_SIGNATURE_OR_SYSTEM)
                weak.append("\n  ").append(e.getKey()).append(" is exported behind ")
                    .append(perm).append(", protectionLevel base ").append(base)
                    .append(", which an ordinary app can simply request.");
        }

        if(weak.length() > 0)
            fail("an exported component is guarded by a permission that does not guard it."
                    + weak);
    }

    /**
     * Fails on a component this file does not mention. Without it a newly added exported
     * activity, or one a library merges in, lands green: which is the whole case the file
     * exists for.
     */
    @Test
    public void noComponentEscapesThisList() throws Exception
    {
        Map<String, String> exp = expected();
        StringBuilder missing = new StringBuilder();

        for(Map.Entry<String, ComponentInfo> e: new TreeMap<>(installed()).entrySet())
        {
            // The instrumentation apk's own components are not this app's manifest.
            if(e.getKey().startsWith("androidx.test.")
                    || e.getKey().startsWith("android.support.test.")
                    || e.getKey().startsWith("com.sovworks.eds.fdstest."))
                continue;
            if(!exp.containsKey(e.getKey()))
                missing.append("\n  ").append(e.getKey())
                       .append(" (").append(describe(reachability(e.getValue()))).append(')');
        }

        if(missing.length() > 0)
            fail("the installed package declares components this test does not account for."
                    + missing
                    + "\n  Add each to expected() with the answer to: who should be able to"
                    + " reach this, and what stops everyone else?");
    }

    /**
     * Stated on its own so a failure names the consequence rather than a row in a table.
     */
    @Test
    public void cancellingAFileOperationIsNotSomethingOtherAppsCanDo() throws Exception
    {
        ComponentInfo ci = installed()
                .get("com.sovworks.eds.android.activities.CancelTaskActivity");
        assertNotNull("CancelTaskActivity is not installed", ci);
        assertEquals("any app on the device can cancel a file operation in progress. This "
                        + "activity is only ever reached as a PendingIntent from this app's "
                        + "own notification, which resolves as this app, so exporting it "
                        + "bought nothing and cost that.",
                "not exported", describe(reachability(ci)));
    }
}
