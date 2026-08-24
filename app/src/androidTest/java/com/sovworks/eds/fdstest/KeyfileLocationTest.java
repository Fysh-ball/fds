package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.android.locations.ExternalStorageLocation;
import com.sovworks.eds.android.tasks.ChangeContainerPasswordTask;
import com.sovworks.eds.android.locations.VeraCryptLocation;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.fs.File.AccessMode;
import com.sovworks.eds.fs.RandomAccessIO;
import com.sovworks.eds.locations.ContainerLocation;
import com.sovworks.eds.locations.Location;
import com.sovworks.eds.locations.Openable;

import android.os.Bundle;

import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Keyfiles at the LOCATION, which is the layer the app actually opens through.
 *
 * KeyfileTest proves the pool algorithm matches desktop VeraCrypt and that EdsContainer opens
 * these fixtures when the mixed passphrase is handed to it directly. That leaves the wiring
 * unmeasured, and the wiring is where this feature fails silently: the dialog collects paths,
 * the opener copies them onto the location, and ContainerBasedLocation.getFinalPassword folds
 * them in. Drop any one of those and the app does not report a missing keyfile. It reports a
 * wrong passphrase, against a passphrase that was right, and there is no way for the user to
 * tell the two apart.
 *
 * So every arm here goes through Openable.setPassword and ContainerLocation.setKeyfiles, the
 * same two setters LocationOpenerFragmentCommon calls, and never through EdsContainer.
 */
@RunWith(AndroidJUnit4.class)
public class KeyfileLocationTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");

    private static Context sCtx;
    private static File sDir;
    /** name -> {passphrase, comma separated keyfile basenames} */
    private static final Map<String, String[]> sRows = new LinkedHashMap<>();

    @BeforeClass
    public static void loadManifest() throws Exception
    {
        sCtx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sDir = FixtureSet.locate(sCtx);
        assertNotNull("no external files dir on this device", sDir);
        File m = new File(sDir, "keyfile-manifest.tsv");
        if(!m.isFile())
            throw new IOException("keyfile manifest missing: " + m.getAbsolutePath()
                    + " (run tools/mkkeyfilefixture.sh then tools/run-fixture-tests.sh)");
        for(String line: readLines(m))
        {
            String[] p = line.split("\t", -1);
            if(p.length < 3 || "name".equals(p[0]))
                continue;
            sRows.put(p[0], new String[]{ p[1], p[2] });
        }
        // Empty here rather than an empty work list in every arm below, which would report
        // green while measuring nothing.
        if(sRows.isEmpty())
            throw new IOException("keyfile-manifest.tsv has no data rows");
    }

    /**
     * The whole point. Set the passphrase and the keyfile paths on the location, open it, and
     * require it to have opened.
     */
    @Test
    public void aKeyfileContainerOpensThroughTheLocation() throws Exception
    {
        int opened = 0;
        List<String> failures = new ArrayList<>();
        for(Map.Entry<String, String[]> e: sRows.entrySet())
        {
            VeraCryptLocation loc = locationFor(e.getKey());
            try
            {
                loc.setPassword(new SecureBuffer(e.getValue()[0].toCharArray()));
                loc.setKeyfiles(keyfilePaths(e.getValue()[1]));
                loc.open();
                assertNotNull(e.getKey() + " opened without producing a container",
                        loc.getEdsContainer());
                opened++;
            }
            catch (Throwable t)
            {
                failures.add(e.getKey() + ": " + t);
            }
            finally
            {
                closeQuietly(loc);
            }
        }
        assertTrue("keyfile fixtures did not open through the location: " + failures,
                failures.isEmpty());
        assertEquals("not every fixture was attempted", sRows.size(), opened);
    }

    /**
     * The control, and it is the one that matters.
     *
     * Without it the arm above would pass just as happily against a getFinalPassword that
     * ignored the keyfile list entirely, PROVIDED the passphrase alone were enough. It is not
     * enough for these fixtures, and proving that requires actually trying: desktop VeraCrypt
     * refused the same containers with the passphrase alone when tools/mkkeyfilefixture.sh
     * created them.
     *
     * keyfile_only carries an empty passphrase, so this arm covers the case where the keyfile
     * pool is the whole secret.
     */
    @Test
    public void theSameContainerStaysShutWithTheKeyfilesUnset() throws Exception
    {
        int checked = 0;
        for(Map.Entry<String, String[]> e: sRows.entrySet())
        {
            VeraCryptLocation loc = locationFor(e.getKey());
            try
            {
                loc.setPassword(new SecureBuffer(e.getValue()[0].toCharArray()));
                // Deliberately NOT calling setKeyfiles. That is the exact state a dropped
                // bundle hop produces.
                loc.open();
                fail(e.getKey() + " opened with no keyfiles set, so the keyfile pool is not "
                        + "reaching the KDF and the fixture's keyfiles are decorative");
            }
            catch (AssertionError ae)
            {
                throw ae;
            }
            catch (Throwable expected)
            {
                checked++;
            }
            finally
            {
                closeQuietly(loc);
            }
        }
        assertEquals("not every fixture was checked", sRows.size(), checked);
    }

    /**
     * A keyfile that cannot be read must raise, never fall through to the bare passphrase.
     *
     * The fall-through is the tempting implementation and it is the wrong one: a missing
     * keyfile and a wrong keyfile are indistinguishable to the KDF, so falling through turns
     * "your SD card is not mounted" into "wrong password" and the user retypes a correct
     * passphrase forever. The assertion is on the message naming the path, because an
     * exception that does not say which file is barely better than the fall-through.
     */
    @Test
    public void anUnreadableKeyfileIsAnErrorThatNamesThePath() throws Exception
    {
        String name = sRows.keySet().iterator().next();
        String missing = new File(sDir, "no-such-keyfile-" + name + ".bin").getAbsolutePath();
        VeraCryptLocation loc = locationFor(name);
        try
        {
            loc.setPassword(new SecureBuffer(sRows.get(name)[0].toCharArray()));
            loc.setKeyfiles(new String[]{ missing });
            loc.open();
            fail("a missing keyfile was silently ignored and the open proceeded");
        }
        catch (AssertionError ae)
        {
            throw ae;
        }
        catch (Throwable t)
        {
            String msg = collectMessages(t);
            assertTrue("the failure did not name the unreadable keyfile, so the user cannot "
                            + "tell it from a wrong passphrase. Got: " + msg,
                    msg.contains(missing));
        }
        finally
        {
            closeQuietly(loc);
        }
    }

    /**
     * The list survives the setter, which is not free: ContainerBasedLocation stores it joined
     * with newlines in the external settings and splits it back out. A round trip that lost an
     * entry would open nothing and say wrong passphrase.
     */
    @Test
    public void theKeyfileListRoundTripsThroughTheSetter() throws Exception
    {
        String name = "keyfile_double";
        if(!sRows.containsKey(name))
            name = sRows.keySet().iterator().next();
        String[] want = keyfilePaths(sRows.get(name)[1]);
        VeraCryptLocation loc = locationFor(name);
        loc.setKeyfiles(want);
        assertArrayEquals("the keyfile list did not survive the setter", want, loc.getKeyfiles());
    }

    /**
     * Clearing has to actually clear. If it did not, a user who picked the wrong files once
     * would keep failing with the old list folded in, and nothing on screen would say so.
     */
    @Test
    public void anEmptyListClearsAPreviousOne() throws Exception
    {
        String name = sRows.keySet().iterator().next();
        VeraCryptLocation loc = locationFor(name);
        loc.setKeyfiles(keyfilePaths(sRows.get(name)[1]));
        loc.setKeyfiles(new String[0]);
        String[] got = loc.getKeyfiles();
        assertTrue("the keyfile list was not cleared", got == null || got.length == 0);
    }

    /**
     * The list is per-mount and must not outlive it, exactly like the hidden volume
     * protection passphrase. It is dropped rather than wiped, because these are Strings and
     * there is no array to zero, which is itself the reason this field holds paths and not
     * contents.
     *
     * The saved case is the deliberate exception and is not exercised here: getKeyfiles()
     * falls back to the external settings, so a list the user chose to save survives a close
     * and a list they picked for one mount does not.
     */
    @Test
    public void closingDropsTheKeyfileList() throws Exception
    {
        String name = sRows.keySet().iterator().next();
        VeraCryptLocation loc = locationFor(name);
        try
        {
            loc.setPassword(new SecureBuffer(sRows.get(name)[0].toCharArray()));
            loc.setKeyfiles(keyfilePaths(sRows.get(name)[1]));
            loc.open();
            assertEquals("the list should still be set while the container is open",
                    keyfilePaths(sRows.get(name)[1]).length, loc.getKeyfiles().length);
            loc.close(true);
            String[] after = loc.getKeyfiles();
            assertTrue("the keyfile list outlived the mount: nothing saved it, so it should "
                            + "have gone with the container",
                    after == null || after.length == 0);
        }
        finally
        {
            closeQuietly(loc);
        }
    }

    /**
     * Exposes the one protected method under test. Nothing here needs an activity: the base
     * class only ever uses _context to reach the LocationsManager, and
     * ChangeContainerPasswordTaskBase reads the new passphrase straight out of its arguments.
     */
    static class ProbeChangeTask extends ChangeContainerPasswordTask
    {
        ProbeChangeTask(android.content.Context ctx, Bundle args)
        {
            _context = ctx;
            setArguments(args);
        }

        void changeTo(ContainerLocation c) throws IOException
        {
            setContainerPassword(c);
        }
    }

    /**
     * Changing the passphrase must not quietly remove the keyfile requirement.
     *
     * The header is rewritten from the NEW passphrase, and if the keyfiles are not folded in
     * again the container becomes openable with that passphrase alone. Nothing fails and
     * nothing warns: the user changes their passphrase and their keyfiles stop mattering,
     * while they go on believing the opposite. This is the arm that catches it, and the
     * assertion that matters is the negative one at the end.
     *
     * Runs on a COPY. Rewriting a fixture's header would leave the rest of the suite opening
     * a container the manifest no longer describes.
     */
    @Test
    public void changingThePassphraseKeepsTheKeyfileRequirement() throws Exception
    {
        String name = "keyfile_single";
        if(!sRows.containsKey(name))
            name = sRows.keySet().iterator().next();
        String[] kf = keyfilePaths(sRows.get(name)[1]);
        String oldPass = sRows.get(name)[0];
        String newPass = oldPass + "-changed";

        File copy = copyFixture(name);
        VeraCryptLocation loc = locationFor(copy);
        try
        {
            loc.setPassword(new SecureBuffer(oldPass.toCharArray()));
            loc.setKeyfiles(kf);
            loc.open();

            Bundle args = new Bundle();
            args.putParcelable(Openable.PARAM_PASSWORD, new SecureBuffer(newPass.toCharArray()));
            new ProbeChangeTask(sCtx, args).changeTo(loc);

            VolumeLayout vl = loc.getEdsContainer().getVolumeLayout();
            RandomAccessIO io = loc.getLocation().getCurrentPath().getFile()
                    .getRandomAccessIO(AccessMode.ReadWrite);
            try
            {
                vl.writeHeader(io);
            }
            finally
            {
                io.close();
            }
        }
        finally
        {
            closeQuietly(loc);
        }

        // Positive: the new passphrase WITH the keyfiles still opens it. Without this the
        // negative below would pass against a change that simply corrupted the header.
        VeraCryptLocation ok = locationFor(copy);
        try
        {
            ok.setPassword(new SecureBuffer(newPass.toCharArray()));
            ok.setKeyfiles(kf);
            ok.open();
            assertNotNull("the re-keyed container did not open with its new passphrase and "
                    + "its keyfiles", ok.getEdsContainer());
        }
        finally
        {
            closeQuietly(ok);
        }

        // The regression guard. This is what a header rewritten without the keyfile pool
        // would allow, and it is a silent security downgrade rather than a failure.
        VeraCryptLocation bare = locationFor(copy);
        try
        {
            bare.setPassword(new SecureBuffer(newPass.toCharArray()));
            bare.open();
            fail("the container opened with the new passphrase and NO keyfiles: changing the "
                    + "passphrase dropped the keyfile requirement without saying so");
        }
        catch (AssertionError ae)
        {
            throw ae;
        }
        catch (Throwable expected)
        {
            // Correct: the keyfiles are still required.
        }
        finally
        {
            closeQuietly(bare);
        }
    }

    private static File copyFixture(String name) throws IOException
    {
        File src = new File(sDir, name + ".hc");
        File dstDir = new File(sCtx.getCacheDir(), "keyfilechange");
        if(!dstDir.isDirectory() && !dstDir.mkdirs())
            throw new IOException("could not create " + dstDir);
        File dst = new File(dstDir, name + "-copy.hc");
        java.io.FileInputStream in = new java.io.FileInputStream(src);
        try
        {
            java.io.FileOutputStream out = new java.io.FileOutputStream(dst);
            try
            {
                byte[] buf = new byte[64 * 1024];
                int n;
                while((n = in.read(buf)) > 0)
                    out.write(buf, 0, n);
            }
            finally
            {
                out.close();
            }
        }
        finally
        {
            in.close();
        }
        return dst;
    }

    private static String[] keyfilePaths(String basenames)
    {
        List<String> res = new ArrayList<>();
        for(String kf: basenames.split(","))
            if(!kf.trim().isEmpty())
                res.add(new File(sDir, kf.trim()).getAbsolutePath());
        return res.toArray(new String[0]);
    }

    private static VeraCryptLocation locationFor(String name) throws Exception
    {
        return locationFor(new File(sDir, name + ".hc"));
    }

    private static VeraCryptLocation locationFor(File f) throws Exception
    {
        // mountPath is the root, currentPath is relative to it. Same trap as
        // ContainerLocationProtectionTest: an absolute second argument concatenates.
        Location file = new ExternalStorageLocation(
                sCtx, "fdstest", f.getParent(), f.getName());
        VeraCryptLocation loc = new VeraCryptLocation(file, sCtx);
        // Pinned purely for cost. tools/mkkeyfilefixture.sh creates every one of these with
        // --hash=sha512, and an unpinned open sweeps four hash functions at 500,000
        // iterations each. The negative arm above is unaffected: a refusal pays the whole
        // matrix regardless, because there is no early exit on a failed open.
        loc.getExternalSettings().setHashFuncName("SHA-512");
        return loc;
    }

    /** The path is on the cause, not the top exception, once the open path wraps it. */
    private static String collectMessages(Throwable t)
    {
        StringBuilder sb = new StringBuilder();
        for(Throwable c = t; c != null; c = c.getCause())
        {
            sb.append(c).append(" | ");
            if(c.getCause() == c)
                break;
        }
        return sb.toString();
    }

    private static void closeQuietly(VeraCryptLocation loc)
    {
        try
        {
            if(loc != null)
                loc.close(true);
        }
        catch (Throwable t)
        {
            // The verdict is already decided by here; a teardown failure must not replace a
            // real assertion message with its own.
        }
    }

    private static List<String> readLines(File f) throws IOException
    {
        List<String> res = new ArrayList<>();
        BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(f), UTF8));
        try
        {
            String line;
            while((line = r.readLine()) != null)
                if(!line.trim().isEmpty())
                    res.add(line);
        }
        finally
        {
            r.close();
        }
        return res;
    }
}
