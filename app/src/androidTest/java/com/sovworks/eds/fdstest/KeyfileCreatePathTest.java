package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.container.ContainerFormatter;
import com.sovworks.eds.container.EdsContainerBase;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.truecrypt.Keyfiles;

import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.util.Arrays;

/**
 * The CREATE path's keyfile fold, at the formatter.
 *
 * KeyfileLocationTest covers opening and KeyfileTest covers the pool itself, which between
 * them leave the one direction that cannot be caught later: a container CREATED without the
 * keyfiles the user chose. That failure is silent in the worst possible way. Nothing errors,
 * the container is made, it opens, and it goes on opening on the passphrase alone forever
 * while the user believes their keyfiles are required. There is no later test that fails and
 * no symptom to notice, because the container behaves exactly as a passphrase-only container
 * should: it is only wrong against what the user asked for.
 *
 * Asserted against Keyfiles.applyPaths rather than against a hardcoded vector, deliberately.
 * The vectors live in KeyfileTest and are checked against VeraCrypt's own Keyfile.c there.
 * What this class asks is a different question: does the formatter USE the fold at all, and
 * does it use the same one everything else uses.
 */
@RunWith(AndroidJUnit4.class)
public class KeyfileCreatePathTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final String PASS = "fds-create-path-passphrase";

    private static File sDir;

    /** Exposes the one protected method under test. */
    private static class ProbeFormatter extends ContainerFormatter
    {
        void handOver(VolumeLayout layout) throws IOException
        {
            setVolumeLayoutPassword(layout);
        }
    }

    /**
     * A real VeraCrypt layout rather than a stub, because the thing being read back is the
     * protected _password field that VolumeLayoutBase RETAINS, and a stub would be asserting
     * against the test's own idea of the contract instead of the code's.
     */
    private static class ProbeLayout extends com.sovworks.eds.veracrypt.VolumeLayout
    {
        byte[] seenPassword()
        {
            return _password;
        }
    }

    @BeforeClass
    public static void locateFixtures()
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sDir = FixtureSet.locate(ctx);
        assertNotNull("no external files dir on this device", sDir);
    }

    private static ProbeFormatter formatter(String[] keyfiles)
    {
        ProbeFormatter f = new ProbeFormatter();
        f.setContainerFormat(new com.sovworks.eds.veracrypt.FormatInfo());
        f.setPassword(new SecureBuffer(PASS.toCharArray()));
        f.setKeyfiles(keyfiles);
        return f;
    }

    private static String[] paths(String... basenames)
    {
        String[] r = new String[basenames.length];
        for(int i = 0; i < basenames.length; i++)
        {
            File f = new File(sDir, basenames[i]);
            assertTrue("keyfile fixture missing: " + f + ". Run tools/mkkeyfilefixture.sh then "
                    + "tools/run-fixture-tests.sh.", f.isFile());
            r[i] = f.getAbsolutePath();
        }
        return r;
    }

    private static byte[] expected(String[] keyfiles) throws IOException
    {
        byte[] mixed = Keyfiles.applyPaths(PASS.getBytes(UTF8), keyfiles);
        return EdsContainerBase.cutPassword(mixed,
                new com.sovworks.eds.veracrypt.FormatInfo().getMaxPasswordLength());
    }

    @Test
    public void theFormatterFoldsItsKeyfilesIntoTheLayoutPassword() throws Exception
    {
        String[] kf = paths("kf1.bin");
        ProbeLayout layout = new ProbeLayout();
        formatter(kf).handOver(layout);

        byte[] seen = layout.seenPassword();
        assertNotNull("the formatter handed the layout no password at all", seen);
        assertArrayEquals("the layout got something other than the keyfile-folded passphrase, "
                        + "so a container created this way would not need the keyfiles",
                expected(kf), seen);
        assertFalse("the layout got the bare passphrase: the keyfiles were dropped on the "
                        + "create path and the container would open without them",
                Arrays.equals(PASS.getBytes(UTF8), seen));
    }

    /**
     * The control. Without it the arm above would pass against a formatter that mangles the
     * passphrase for every container, keyfiles or not.
     */
    @Test
    public void aFormatterWithNoKeyfilesHandsOverThePassphraseUnchanged() throws Exception
    {
        ProbeLayout layout = new ProbeLayout();
        formatter(null).handOver(layout);
        assertArrayEquals("a container created with no keyfiles got a folded passphrase anyway",
                expected(null), layout.seenPassword());
    }

    /** An empty list is the same statement as no list, and must not fold anything. */
    @Test
    public void anEmptyKeyfileListIsTheSameAsNone() throws Exception
    {
        ProbeLayout layout = new ProbeLayout();
        formatter(new String[0]).handOver(layout);
        assertArrayEquals(expected(null), layout.seenPassword());
    }

    /**
     * Two keyfiles are not the same as one. A fold that only ever reads the first file would
     * pass every arm above.
     */
    @Test
    public void twoKeyfilesProduceADifferentPasswordFromOne() throws Exception
    {
        String[] one = paths("kf1.bin");
        String[] two = paths("kf1.bin", "kf2.bin");

        ProbeLayout a = new ProbeLayout();
        formatter(one).handOver(a);
        ProbeLayout b = new ProbeLayout();
        formatter(two).handOver(b);

        assertArrayEquals(expected(two), b.seenPassword());
        assertFalse("adding a second keyfile changed nothing, so only the first is being read",
                Arrays.equals(a.seenPassword(), b.seenPassword()));
    }

    /**
     * A keyfile that cannot be read stops the create. The tempting implementation carries on
     * with the bare passphrase, and that one is worse than a crash: it creates a container
     * that is not the container the user asked for, and nothing anywhere ever says so.
     */
    @Test
    public void anUnreadableKeyfileStopsTheCreateAndNamesThePath()
    {
        String missing = new File(sDir, "no-such-keyfile-b7f2.bin").getAbsolutePath();
        try
        {
            formatter(new String[]{missing}).handOver(new ProbeLayout());
            fail("the formatter accepted a keyfile that does not exist, so it would have "
                    + "created a passphrase-only container while the user believed otherwise");
        }
        catch (IOException e)
        {
            String msg = String.valueOf(e.getMessage());
            assertTrue("the error does not name the keyfile it could not read: " + msg,
                    msg.contains(missing));
        }
    }
}
