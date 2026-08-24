package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.filters.LargeTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.EdsContainer;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.fs.std.StdFs;
import com.sovworks.eds.truecrypt.EncryptionEnginesRegistry;

import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The TrueCrypt format, against an oracle that is not this codebase.
 *
 * Until these fixtures existed, every container in the whole suite was VeraCrypt. That was
 * not a choice about which format matters, it was a limitation of the tool: VeraCrypt 1.26's
 * GUI can write a TrueCrypt volume but its command line cannot, so there was no way to
 * generate a TrueCrypt fixture from a script. The TrueCrypt code path shipped untested,
 * which is worth saying plainly because the app advertises the format, offers it in the
 * open dialog, and registers .tc in its manifest intent filter.
 *
 * tools/mktcfixture.sh closes that with tcplay, an independent TrueCrypt implementation.
 * It writes the header and then reads it back with "tcplay -i", so a fixture whose PRF or
 * cipher does not match what was asked for never reaches the manifest.
 *
 * The arm this class exists for is theOpenedFixturesReportTrueCryptNotVeraCrypt. VeraCrypt
 * is a fork of TrueCrypt with the same header layout and a different magic and iteration
 * count, and this app tries formats in priority order, so "it opened" is not by itself
 * evidence that the TrueCrypt path ran. Asserting the reported format name is what
 * separates the two.
 *
 * The positive arms are cheap and the negative arms are not, which is not what the
 * iteration counts suggest and is worth writing down. TrueCrypt derives its header key in
 * 1000 iterations (2000 for RIPEMD-160) against VeraCrypt's 500,000, so a fixture that
 * opens is nearly free: theOpenedFixturesReportTrueCryptNotVeraCrypt measured 3 seconds
 * for all nine on the x86_64 emulator, because EdsContainer reaches the TrueCrypt layout
 * before it has done any expensive work.
 *
 * A REFUSAL pays for every layout the search offers, and that includes VeraCrypt at
 * 500,000 iterations against both the normal and the hidden header. There is no early
 * exit: nothing about a TrueCrypt container tells the search to stop before the VeraCrypt
 * layouts have been tried and failed. Measured on the same run that this matrix first went
 * green: theUnsupportedCascadesDoNotOpen 1337 s for two fixtures and
 * aWrongPassphraseDoesNotOpenATrueCryptFixture 6178 s for nine, which is 11 minutes 9
 * seconds and 11 minutes 26 seconds per refusal. The two of them are 99.9 percent of the
 * class's 7527 s. Both carry @LargeTest for that reason and both are excluded from the
 * default run by tools/run-fixture-tests.sh, which leaves the five arms that matter costing
 * 8 seconds together.
 */
@RunWith(AndroidJUnit4.class)
public class TrueCryptFixtureTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");

    /** One row of tc-manifest.tsv. */
    private static final class Row
    {
        final String name;
        final String cipher;
        final String hash;
        final boolean expectFds;

        Row(String name, String cipher, String hash, boolean expectFds)
        {
            this.name = name;
            this.cipher = cipher;
            this.hash = hash;
            this.expectFds = expectFds;
        }

        @Override
        public String toString()
        {
            return name + " (" + cipher + "/" + hash + ", expect_fds=" + expectFds + ")";
        }
    }

    private static File sDir;
    private static final Map<String, Row> sRows = new LinkedHashMap<>();

    @BeforeClass
    public static void loadManifest() throws Exception
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sDir = FixtureSet.locate(ctx);
        assertNotNull("no external files dir on this device", sDir);
        File m = new File(sDir, "tc-manifest.tsv");
        if(!m.isFile())
            throw new IOException("TrueCrypt manifest missing: " + m.getAbsolutePath()
                    + " (run tools/mktcfixture.sh then tools/run-fixture-tests.sh)");
        for(String line: readLines(m))
        {
            String[] p = line.split("\t", -1);
            if(p.length < 5 || "name".equals(p[0]))
                continue;
            sRows.put(p[0], new Row(p[0], p[1], p[2], "yes".equals(p[4])));
        }
        // A manifest that parsed to nothing has to fail HERE. Left to the arms below it
        // would give every one of them an empty work list and a green result, which is the
        // one outcome worse than a red one.
        if(sRows.isEmpty())
            throw new IOException("tc-manifest.tsv has no data rows");
    }

    /**
     * Both polarities have to be present or the suite measures less than it looks like it
     * does. All-supported would never exercise a refusal; all-unsupported would never
     * exercise an open.
     */
    @Test
    public void theManifestCoversBothSupportedAndUnsupportedCombinations()
    {
        int supported = 0, unsupported = 0;
        for(Row r: sRows.values())
        {
            if(r.expectFds)
                supported++;
            else
                unsupported++;
        }
        assertTrue("no supported combinations in tc-manifest.tsv", supported > 0);
        assertTrue("no unsupported combinations in tc-manifest.tsv, so nothing here ever "
                + "exercises a refusal", unsupported > 0);
    }

    @Test
    public void everyFixtureNamedByTheManifestIsOnTheDevice()
    {
        List<String> missing = new ArrayList<>();
        for(Row r: sRows.values())
        {
            File f = new File(sDir, r.name + ".tc");
            if(!f.isFile() || f.length() == 0)
                missing.add(r.name + ".tc");
        }
        assertTrue("fixtures named by tc-manifest.tsv are missing from " + sDir + ": "
                + missing + ". Push them with tools/run-fixture-tests.sh.",
                missing.isEmpty());
    }

    @Test
    public void everySupportedTrueCryptFixtureOpens() throws Exception
    {
        int opened = 0;
        List<String> failures = new ArrayList<>();
        for(Row r: sRows.values())
        {
            if(!r.expectFds)
                continue;
            EdsContainer c = container(r);
            try
            {
                c.open(FixtureSet.PASSPHRASE.getBytes(UTF8));
                opened++;
            }
            catch (Throwable e)
            {
                failures.add(r + ": " + e);
            }
            finally
            {
                ContainerPayload.closeQuietly(c);
            }
        }
        assertTrue("supported TrueCrypt fixtures did not open: " + failures,
                failures.isEmpty());
        assertTrue("no supported fixtures were opened", opened > 0);
    }

    /**
     * VeraCrypt shares TrueCrypt's header layout, so a container opening proves a header was
     * decrypted, not which format did it. If the VeraCrypt layout were ever to accept these,
     * every other arm here would still pass while the TrueCrypt path went untested.
     */
    @Test
    public void theOpenedFixturesReportTrueCryptNotVeraCrypt() throws Exception
    {
        int checked = 0;
        for(Row r: sRows.values())
        {
            if(!r.expectFds)
                continue;
            EdsContainer c = container(r);
            try
            {
                c.open(FixtureSet.PASSPHRASE.getBytes(UTF8));
                ContainerFormatInfo cfi = c.getContainerFormat();
                assertNotNull(r + ": opened but reports no container format", cfi);
                assertEquals(r + ": wrong format reported", "TrueCrypt", cfi.getFormatName());
                checked++;
            }
            finally
            {
                ContainerPayload.closeQuietly(c);
            }
        }
        assertTrue("no fixtures were checked", checked > 0);
    }

    /**
     * The manifest says what tcplay put in the header. This asserts the app reads back the
     * same thing, which is the difference between "some cipher decrypted it" and "the cipher
     * the volume was actually made with decrypted it".
     */
    @Test
    public void everyOpenedFixtureReportsTheCipherAndHashTheManifestNames() throws Exception
    {
        int checked = 0;
        List<String> wrong = new ArrayList<>();
        for(Row r: sRows.values())
        {
            if(!r.expectFds)
                continue;
            EdsContainer c = container(r);
            try
            {
                c.open(FixtureSet.PASSPHRASE.getBytes(UTF8));
                VolumeLayout vl = c.getVolumeLayout();
                assertNotNull(r + ": opened but reports no volume layout", vl);
                assertNotNull(r + ": layout reports no engine", vl.getEngine());
                assertNotNull(r + ": layout reports no hash function", vl.getHashFunc());

                String cipher = EncryptionEnginesRegistry.getEncEngineName(vl.getEngine());
                if(!r.cipher.equalsIgnoreCase(cipher))
                    wrong.add(r + ": cipher read back as " + cipher);

                // Names differ by source: the manifest carries tcplay's spelling
                // ("RIPEMD-160"), the layout carries the implementation's ("RIPEMD160",
                // "SHA-512", "Whirlpool"). Compare with the separators stripped rather than
                // pinning either spelling and breaking on the other.
                String want = normalise(r.hash);
                String got = normalise(vl.getHashFunc().getAlgorithm());
                if(!want.equals(got))
                    wrong.add(r + ": hash read back as " + vl.getHashFunc().getAlgorithm());
                checked++;
            }
            finally
            {
                ContainerPayload.closeQuietly(c);
            }
        }
        assertTrue("header contents disagree with the manifest: " + wrong, wrong.isEmpty());
        assertTrue("no fixtures were checked", checked > 0);
    }

    /**
     * Cascades are real TrueCrypt volumes that this app's registry does not implement:
     * EncryptionEnginesRegistry offers AES, Serpent and Twofish, singly. A cascade opening
     * would mean the registry is being bypassed somewhere.
     */
    @Test
    @LargeTest
    public void theUnsupportedCascadesDoNotOpen() throws Exception
    {
        int checked = 0;
        for(Row r: sRows.values())
        {
            if(r.expectFds)
                continue;
            EdsContainer c = container(r);
            try
            {
                c.open(FixtureSet.PASSPHRASE.getBytes(UTF8));
                fail(r + " opened, but its cipher is not in EncryptionEnginesRegistry");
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
                ContainerPayload.closeQuietly(c);
            }
        }
        assertTrue("no unsupported fixtures were checked", checked > 0);
    }

    /**
     * The control for everySupportedTrueCryptFixtureOpens. Without it that arm would pass
     * just as happily against an implementation that opened anything handed to it.
     */
    @Test
    @LargeTest
    public void aWrongPassphraseDoesNotOpenATrueCryptFixture() throws Exception
    {
        int checked = 0;
        for(Row r: sRows.values())
        {
            if(!r.expectFds)
                continue;
            EdsContainer c = container(r);
            try
            {
                c.open(("not-" + FixtureSet.PASSPHRASE).getBytes(UTF8));
                fail(r + " opened with the wrong passphrase");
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
                ContainerPayload.closeQuietly(c);
            }
        }
        assertTrue("no fixtures were checked", checked > 0);
    }

    private static EdsContainer container(Row r) throws IOException
    {
        return new EdsContainer(
                StdFs.makePath(new File(sDir, r.name + ".tc").getAbsolutePath()));
    }

    /** Strip separators and case so "RIPEMD-160" and "RIPEMD160" compare equal. */
    private static String normalise(String s)
    {
        return s.toLowerCase().replace("-", "").replace("_", "").replace(" ", "");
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
            {
                if(!line.trim().isEmpty())
                    res.add(line);
            }
        }
        finally
        {
            r.close();
        }
        return res;
    }
}
