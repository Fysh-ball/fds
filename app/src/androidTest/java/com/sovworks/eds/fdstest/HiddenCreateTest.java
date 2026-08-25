package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.container.ContainerFormatter;
import com.sovworks.eds.container.EdsContainer;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.fs.File.AccessMode;
import com.sovworks.eds.fs.FileSystem;
import com.sovworks.eds.fs.RandomAccessIO;
import com.sovworks.eds.fs.fat.FATInfo;
import com.sovworks.eds.fs.std.StdFs;
import com.sovworks.eds.truecrypt.StdLayout;
import com.sovworks.eds.container.VolumeLayout;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.util.Map;

/**
 * Creates a container with a hidden volume through the real formatter and then reads both
 * volumes back out of it.
 *
 * Every number a creation path writes is silent when wrong: a container whose hidden data area
 * overlaps the outer volume's backup header still formats and still opens, and only destroys
 * something later. HiddenGeometryTest measured the correct arithmetic from a container real
 * VeraCrypt built; this class asserts the code we wrote reproduces it, which is the half that
 * measurement could not cover.
 *
 * TrueCrypt, not VeraCrypt, on purpose: identical creation code (veracrypt.FormatInfo extends
 * the TrueCrypt one and only changes the KDF iteration count), 1000 iterations instead of
 * 500000, so the class costs seconds rather than the ten minutes the VeraCrypt equivalent
 * would. tools/mktcfixture.sh proves real TrueCrypt containers open here, so the format is not
 * the untested part; the hidden geometry is.
 */
@RunWith(AndroidJUnit4.class)
public class HiddenCreateTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final long HEADER_SIZE = 64L * 1024L;
    private static final long CONTAINER_SIZE = 8L * 1024L * 1024L;
    private static final long HIDDEN_SIZE = 3L * 1024L * 1024L;
    private static final byte[] OUTER_PASS = "outer-passphrase".getBytes(UTF8);
    private static final byte[] HIDDEN_PASS = "hidden-passphrase".getBytes(UTF8);
    private static final String OUTER_FILE = "decoy.txt";
    private static final String HIDDEN_FILE = "real.txt";

    private static File sContainer;
    private static Geometry sOuter;
    private static Geometry sHidden;
    private static Map<String, String> sOuterFiles;
    private static Map<String, String> sHiddenFiles;

    /**
     * Reaches formatTCBasedContainer without a Location.
     *
     * createLocation needs an EDSLocation to hand back and a registered Locations manager to
     * put it in, none of which the geometry depends on. prepareNewLayout was extracted from
     * createLocation so this drives the same layout setup the app does rather than a copy of
     * it that could drift.
     */
    private static final class Probe extends ContainerFormatter
    {
        void formatInto(File target) throws Exception
        {
            RandomAccessIO io = StdFs.makePath(target.getAbsolutePath())
                    .getFile().getRandomAccessIO(AccessMode.ReadWrite);
            try
            {
                format(io, prepareNewLayout());
            }
            finally
            {
                io.close();
            }
        }
    }

    private static Probe newFormatter()
    {
        Probe p = new Probe();
        p.setContainerFormat(new com.sovworks.eds.truecrypt.FormatInfo());
        p.setContainerSize(CONTAINER_SIZE);
        p.setFileSystemType(new FATInfo());
        p.setPassword(new SecureBuffer(OUTER_PASS.clone()));
        return p;
    }

    @BeforeClass
    public static void createTheContainer() throws Exception
    {
        File dir = InstrumentationRegistry.getInstrumentation().getTargetContext().getFilesDir();
        sContainer = new File(dir, "hidden-create-test.tc");
        if (sContainer.exists() && !sContainer.delete())
            throw new IllegalStateException("could not remove the previous container at "
                    + sContainer.getAbsolutePath());
        if (!sContainer.createNewFile())
            throw new IllegalStateException("could not create " + sContainer.getAbsolutePath());

        Probe p = newFormatter();
        p.setHiddenVolumeSize(HIDDEN_SIZE);
        p.setHiddenVolumePassword(new SecureBuffer(HIDDEN_PASS.clone()));
        p.setHiddenVolumeFileSystemType(new FATInfo());
        p.formatInto(sContainer);

        // Three opens for the whole class, not one per arm. Reaching a hidden volume means
        // trying and rejecting every cheaper layout first, so a hidden open costs orders of
        // magnitude more than an outer one and the arms below are assertions on what these
        // three found. The order matters: the hidden volume is listed after the outer file
        // exists and the outer volume after the hidden file does, so both "must not see the
        // other one" assertions are answering a question that could have gone the other way.
        sOuter = writeAndMeasure(OUTER_PASS, OUTER_FILE, "this is the volume you hand over", false);
        sHidden = writeAndMeasure(HIDDEN_PASS, HIDDEN_FILE, "this is the one you do not", true);
        sHiddenFiles = sPayload;
        sOuter = measureAndList(OUTER_PASS, sOuter);
        sOuterFiles = sPayload;
    }

    /**
     * Leaves the created container on the device when asked, so a real VeraCrypt can be the
     * judge of it.
     *
     * -Pandroid.testInstrumentationRunnerArguments.fdsExportContainer=1 turns this on;
     * tools/hidden-create-crosscheck.sh passes it, pulls the file out of app-private storage
     * with run-as, and mounts both volumes with cryptsetup. Nothing in this class can tell
     * whether the bytes we wrote are what ANOTHER implementation reads as a hidden volume,
     * and that is the only claim that matters: a container only this code can open is a
     * container the user cannot recover.
     *
     * App-private storage, not /sdcard: shared storage is owned by whichever app created the
     * directory and a write into someone else's is refused, which reads exactly like an
     * export that never happened.
     */
    @AfterClass
    public static void removeTheContainer()
    {
        if (sContainer == null || !sContainer.exists())
            return;
        String export = InstrumentationRegistry.getArguments().getString("fdsExportContainer");
        System.out.println("HiddenCreateTest: fdsExportContainer=" + export
                + " container=" + sContainer.getAbsolutePath());
        if (export != null && !export.isEmpty())
            return;
        if (!sContainer.delete())
            System.err.println("HiddenCreateTest: could not delete " + sContainer.getAbsolutePath());
    }

    /** Set by the two helpers below, read immediately after. */
    private static Map<String, String> sPayload;

    private static Geometry writeAndMeasure(byte[] password, String name, String body,
            boolean list) throws Exception
    {
        EdsContainer c = new EdsContainer(StdFs.makePath(sContainer.getAbsolutePath()));
        try
        {
            c.open(password);
            FileSystem fs = c.getEncryptedFS(false);
            try (OutputStream out = fs.getRootPath().getDirectory().createFile(name)
                    .getOutputStream())
            {
                out.write(body.getBytes(UTF8));
            }
            sPayload = list ? ContainerPayload.list(fs) : null;
            return geometryOf(c);
        }
        finally
        {
            ContainerPayload.closeQuietly(c);
        }
    }

    private static Geometry measureAndList(byte[] password, Geometry previous) throws Exception
    {
        EdsContainer c = new EdsContainer(StdFs.makePath(sContainer.getAbsolutePath()));
        try
        {
            c.open(password);
            sPayload = ContainerPayload.list(c.getEncryptedFS(true));
            Geometry now = geometryOf(c);
            if(previous != null && (previous.start != now.start || previous.size != now.size))
                throw new IllegalStateException("the same passphrase reached a different volume "
                        + "on the second open: " + previous.start + "+" + previous.size + " then "
                        + now.start + "+" + now.size);
            return now;
        }
        finally
        {
            ContainerPayload.closeQuietly(c);
        }
    }

    private static final class Geometry
    {
        final long start;
        final long size;
        final long declaredHidden;

        Geometry(long start, long size, long declaredHidden)
        {
            this.start = start;
            this.size = size;
            this.declaredHidden = declaredHidden;
        }
    }

    private static Geometry geometryOf(EdsContainer c)
    {
        VolumeLayout l = c.getVolumeLayout();
        return new Geometry(l.getEncryptedDataOffset(),
                l.getEncryptedDataSize(sContainer.length()),
                ((StdLayout) l).getDeclaredHiddenVolumeSize());
    }

    @Test
    public void theContainerIsExactlyTheRequestedSize()
    {
        assertEquals("formatContainer sets the file length; a container that is not the "
                        + "requested size means the hidden volume was placed against the wrong end",
                CONTAINER_SIZE, sContainer.length());
    }

    @Test
    public void theOuterVolumeStartsAfterBothFrontHeaders()
    {
        Geometry outer = sOuter;
        assertEquals("outer data must start after the normal header and the hidden header slot",
                2L * HEADER_SIZE, outer.start);
        assertEquals("outer data runs up to the first backup header, 2*HEADER_SIZE short of "
                        + "the end, NOT 4: only the HIDDEN area stops a further 128 KiB back. "
                        + "Measured in HiddenGeometryTest against a real VeraCrypt container",
                CONTAINER_SIZE - 2L * HEADER_SIZE, outer.start + outer.size);
    }

    @Test
    public void theHiddenVolumeLandsWhereVeraCryptPutsIt()
    {
        Geometry hidden = sHidden;
        assertEquals("a hidden volume is exactly the size that was asked for",
                HIDDEN_SIZE, hidden.size);
        assertEquals("the hidden data area ends RESERVED_HEADER_SIZE short of the end of the "
                        + "file, not 2*HEADER_SIZE: measured from a real VeraCrypt container in "
                        + "HiddenGeometryTest, and getting it wrong puts the hidden data area on "
                        + "top of the outer volume's backup header",
                CONTAINER_SIZE - 4L * HEADER_SIZE, hidden.start + hidden.size);
    }

    @Test
    public void onlyTheHiddenHeaderDeclaresAHiddenVolumeSize()
    {
        assertEquals("the outer header must not name a hidden size: a non-zero field 92 there "
                        + "is a plaintext admission that a hidden volume exists, which is the "
                        + "one thing the whole construction is for",
                0L, sOuter.declaredHidden);
        assertEquals("the hidden header names its own size",
                HIDDEN_SIZE, sHidden.declaredHidden);
    }

    @Test
    public void thePassphrasesReachTwoSeparateFilesystems()
    {
        Map<String, String> outer = sOuterFiles;
        Map<String, String> hidden = sHiddenFiles;
        assertTrue("the outer volume should hold the file written with the outer passphrase, "
                + "found " + outer.keySet(), outer.containsKey(OUTER_FILE));
        assertTrue("the hidden volume should hold the file written with the hidden passphrase, "
                + "found " + hidden.keySet(), hidden.containsKey(HIDDEN_FILE));
        assertFalse("the outer volume must not see into the hidden one, found " + outer.keySet(),
                outer.containsKey(HIDDEN_FILE));
        assertFalse("the hidden volume must not see the outer volume's files, found "
                + hidden.keySet(), hidden.containsKey(OUTER_FILE));
    }

    @Test
    public void aHiddenVolumeWithoutItsOwnPassphraseIsRefused() throws Exception
    {
        File target = new File(sContainer.getParentFile(), "hidden-create-refusal.tc");
        try
        {
            if (target.exists() && !target.delete())
                throw new IllegalStateException("could not remove " + target.getAbsolutePath());
            if (!target.createNewFile())
                throw new IllegalStateException("could not create " + target.getAbsolutePath());
            Probe p = newFormatter();
            p.setHiddenVolumeSize(HIDDEN_SIZE);
            // no setHiddenVolumePassword, no setHiddenVolumeKeyfiles
            try
            {
                p.formatInto(target);
                fail("a hidden volume with no passphrase of its own was accepted: the outer "
                        + "passphrase would then open the hidden volume too");
            }
            catch (IllegalStateException expected)
            {
                assertTrue("the refusal should say what is missing, said: "
                                + expected.getMessage(),
                        expected.getMessage() != null
                                && expected.getMessage().contains("passphrase or keyfiles"));
            }
        }
        finally
        {
            if (target.exists() && !target.delete())
                System.err.println("HiddenCreateTest: could not delete " + target.getAbsolutePath());
        }
    }

    @Test
    public void aHiddenVolumeTooBigForTheContainerIsRefused() throws Exception
    {
        File target = new File(sContainer.getParentFile(), "hidden-create-oversize.tc");
        try
        {
            if (target.exists() && !target.delete())
                throw new IllegalStateException("could not remove " + target.getAbsolutePath());
            if (!target.createNewFile())
                throw new IllegalStateException("could not create " + target.getAbsolutePath());
            Probe p = newFormatter();
            // leaves no room for the front headers the outer volume needs
            p.setHiddenVolumeSize(CONTAINER_SIZE - 4L * HEADER_SIZE);
            p.setHiddenVolumePassword(new SecureBuffer(HIDDEN_PASS.clone()));
            try
            {
                p.formatInto(target);
                fail("a hidden volume that starts before the outer volume's own headers was "
                        + "accepted: it would overwrite the header that opens the container");
            }
            catch (IllegalArgumentException expected)
            {
                assertTrue("the refusal should name the overlap, said: " + expected.getMessage(),
                        expected.getMessage() != null);
            }
        }
        finally
        {
            if (target.exists() && !target.delete())
                System.err.println("HiddenCreateTest: could not delete " + target.getAbsolutePath());
        }
    }
}
