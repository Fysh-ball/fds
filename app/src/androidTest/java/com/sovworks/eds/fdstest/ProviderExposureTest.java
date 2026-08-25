package com.sovworks.eds.fdstest;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * MainContentProvider takes the second segment of its URI, base64-decodes it into a whole
 * location URI, and opens it. That is a read primitive running as this app's uid, so who may
 * call it is not a detail. Upstream shipped it exported with no permission at all.
 *
 * These arms run inside the app's own uid and therefore CANNOT observe a foreign caller being
 * refused: they would pass whether the provider were open or shut. What they pin is the
 * manifest, which is the thing that decides it. The refusal itself is measured across a real
 * uid boundary by tools/provider-exposure-check.sh, which calls in as `adb shell`.
 *
 * Both properties below are load-bearing and they pull in opposite directions:
 *   a permission     stops any app reading the provider uninvited
 *   grantUriPermissions lets the apps we DO hand a URI to read that one URI
 * Drop the second and share, open-with and send-log break with no error anyone would see.
 */
@RunWith(AndroidJUnit4.class)
public class ProviderExposureTest
{
    private static final String AUTHORITY = "com.sovworks.eds.android.providers.main.lite";
    private static final String DOCS_AUTHORITY = "com.sovworks.eds.android.providers.documents.lite";

    private static ProviderInfo info(String authority)
    {
        PackageManager pm = InstrumentationRegistry.getInstrumentation()
                .getTargetContext().getPackageManager();
        return pm.resolveContentProvider(authority, 0);
    }

    @Test
    public void theProviderIsActuallyDeclared()
    {
        // Without this every other arm could pass by resolving nothing at all.
        assertNotNull("no provider is registered for " + AUTHORITY + ", so the arms below "
                + "measured nothing", info(AUTHORITY));
    }

    @Test
    public void anUninvitedCallerNeedsAPermission()
    {
        ProviderInfo pi = info(AUTHORITY);
        assertNotNull(pi);
        String read = pi.readPermission != null ? pi.readPermission : pi.writePermission;
        assertNotNull("MainContentProvider is exported=" + pi.exported + " with no permission. "
                + "Its openFile takes a base64 location uri and opens it as this app, so any "
                + "installed app can read whatever this app can read, mounted containers "
                + "included.", read);
    }

    @Test
    public void thatPermissionIsSignatureLevel()
    {
        ProviderInfo pi = info(AUTHORITY);
        assertNotNull(pi);
        String name = pi.readPermission != null ? pi.readPermission : pi.writePermission;
        assertNotNull(name);
        PackageManager pm = InstrumentationRegistry.getInstrumentation()
                .getTargetContext().getPackageManager();
        try
        {
            PermissionInfo perm = pm.getPermissionInfo(name, 0);
            int level = perm.protectionLevel & PermissionInfo.PROTECTION_MASK_BASE;
            assertEquals("guarding the provider with a permission any app may simply request "
                    + "protects nothing", PermissionInfo.PROTECTION_SIGNATURE, level);
        }
        catch (PackageManager.NameNotFoundException e)
        {
            // Preserve the name: a permission declared on the provider but nowhere defined
            // is not enforced, and the failure would otherwise read as a missing test.
            throw new AssertionError("the provider names permission " + name
                    + " but nothing declares it, so it is not enforced: " + e.getMessage(), e);
        }
    }

    @Test
    public void grantsStillWork()
    {
        ProviderInfo pi = info(AUTHORITY);
        assertNotNull(pi);
        assertTrue("grantUriPermissions is false, so the content:// uris that ActionSendTask, "
                + "FileOpsServiceBase and the about-dialog log share hand to other apps with "
                + "FLAG_GRANT_READ_URI_PERMISSION cannot be granted. With a permission on the "
                + "provider that silently breaks share, open-with and send-log.",
                pi.grantUriPermissions);
    }

    /**
     * The control. ContainersDocumentProvider has always carried MANAGE_DOCUMENTS, so if the
     * assertions above were vacuous this one would be too, and it is here to show a provider
     * whose permission the same code path reads correctly.
     */
    @Test
    public void theDocumentsProviderIsSystemOnly()
    {
        ProviderInfo pi = info(DOCS_AUTHORITY);
        assertNotNull("no provider registered for " + DOCS_AUTHORITY, pi);
        assertEquals("android.permission.MANAGE_DOCUMENTS",
                pi.readPermission != null ? pi.readPermission : pi.writePermission);
    }

    /**
     * The other direction, and it needs its own instrument.
     *
     * tools/provider-exposure-check.sh measures the REFUSAL across a real uid boundary by
     * calling in as `adb shell`. It cannot measure the grant: `content read` acquires the
     * provider through getContentProviderExternal, which enforces the provider-level
     * permission before any URI grant is looked at, so no grant could ever satisfy it. The
     * refusal it reports is real; a grant it reported would be meaningless.
     *
     * So the grant is asked of the same permission machinery from the side that issues it,
     * which is also the side that issues it in production: the app grants, and then asks
     * the system whether that other uid may now read that one URI. The arm is worthless
     * without the line before the grant, which is why it is there: an unrelated URI must
     * come back DENIED first, or "GRANTED" would just be what this call always says.
     */
    @Test
    public void aGrantedUriBecomesReadableByTheGrantee() throws Exception
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        int shellUid = ctx.getPackageManager().getPackageUid("com.android.shell", 0);

        Uri uri = Uri.parse("content://" + AUTHORITY + "/content/"
                + android.util.Base64.encodeToString("/data/local/tmp/nothing".getBytes("UTF-8"),
                        android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING
                        | android.util.Base64.URL_SAFE));

        // The control. If this is already GRANTED the assertion after the grant proves
        // nothing at all.
        assertNotEquals("uid " + shellUid + " could already read " + uri + " with no grant, "
                        + "so this arm cannot tell a working grant from an open provider",
                PackageManager.PERMISSION_GRANTED,
                ctx.checkUriPermission(uri, -1, shellUid,
                        Intent.FLAG_GRANT_READ_URI_PERMISSION));

        ctx.grantUriPermission("com.android.shell", uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try
        {
            assertEquals("the provider takes a permission but will not honour a grant, so "
                            + "share, open-with and the about-dialog's send-log hand other "
                            + "apps uris they cannot open. grantUriPermissions is the "
                            + "manifest flag that decides this.",
                    PackageManager.PERMISSION_GRANTED,
                    ctx.checkUriPermission(uri, -1, shellUid,
                            Intent.FLAG_GRANT_READ_URI_PERMISSION));
        }
        finally
        {
            ctx.revokeUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        }
    }
}
