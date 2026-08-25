package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.filters.LargeTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.container.EdsContainer;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.fs.std.StdFs;
import com.sovworks.eds.truecrypt.StdLayout;

import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Where the two volumes actually sit inside the file, measured from a container a desktop
 * VeraCrypt built rather than derived from anyone's reading of the format document.
 *
 * This is groundwork for hidden volume creation, and it is deliberately a separate step.
 * Creating a hidden volume means computing an encrypted-area start and length and writing
 * them into a header, and every one of those numbers is silent when wrong: a container with
 * a misplaced hidden data area still formats, still opens, and destroys outer files or gets
 * destroyed by them later. So the arithmetic gets pinned against real VeraCrypt output
 * first, and the creation code is then written to satisfy the numbers this test asserts.
 *
 * The reserved region is four 64 KiB header slots: outer header at 0, hidden header at
 * 64 KiB, and the two backups in the same order at the end of the file. The outer data area
 * stops at fileLength - 2*HEADER_SIZE. The hidden one does NOT stop there, which is the
 * whole reason this test exists: it stops at fileLength - 4*HEADER_SIZE. That was measured
 * here after the obvious guess failed, and it is the number creation has to respect.
 */
@RunWith(AndroidJUnit4.class)
@LargeTest
public class HiddenGeometryTest
{
    private static HiddenFixture sFixture;
    private static Geometry sOuter, sHidden;
    private static long sLength;

    /**
     * Both opens happen once, here, because opening the HIDDEN volume is expensive in a way
     * that is easy to pay for by accident. EdsContainer.open tries every cheaper layout and
     * rejects it before it reaches the hidden one, so a hidden open costs about 500 s on this
     * emulator against 29 s for the outer. Opening per assertion cost 17 minutes for three
     * arms; opening once costs 9.
     */
    @BeforeClass
    public static void load() throws Exception
    {
        Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sFixture = HiddenFixture.load(ctx);
        sLength = sFixture.container.length();
        sOuter = geometryOf(sFixture.outerPassphrase);
        sHidden = geometryOf(sFixture.hiddenPassphrase);
    }

    @Before
    public void requireRealFixture()
    {
        String missing = sFixture.whatIsMissing();
        assertTrue("the fixture cannot answer this: " + missing, missing == null);
    }

    @Test
    public void theOuterVolumeStartsAfterBothFrontHeadersAndStopsBeforeBothBackups()
    {
        assertEquals("outer data does not start after the two front header slots",
                2L * StdLayout.HEADER_SIZE, sOuter.offset);
        assertEquals("outer data does not stop before the two backup header slots",
                sLength - 2L * StdLayout.HEADER_SIZE, sOuter.offset + sOuter.size);
    }

    @Test
    public void theHiddenVolumeStopsFourHeaderSlotsBeforeTheEndOfTheFile()
    {
        // MEASURED, and it contradicts the obvious reading of the format. The reserved
        // region is four 64 KiB slots, two at the front and two at the back, so the natural
        // guess is that the hidden data area runs up to the first backup header at
        //     len - 2*HEADER_SIZE
        // the same bound the outer data area stops at. It does not. Real VeraCrypt stops it
        // a further 128 KiB short, at
        //     len - 4*HEADER_SIZE
        // Writing the guess instead would have put the hidden data area straight over the
        // outer volume's backup header, and nothing would have complained: the container
        // still formats, still opens, and only loses data later.
        assertEquals("the hidden data area does not stop 4 header slots before the end",
                sLength - 4L * StdLayout.HEADER_SIZE, sHidden.offset + sHidden.size);
        assertEquals("the hidden start is not containerSize - 4*HEADER_SIZE - hiddenSize",
                sLength - 4L * StdLayout.HEADER_SIZE - sHidden.size, sHidden.offset);
    }

    @Test
    public void theHiddenVolumeSitsInsideTheOuterOneAndIsSmaller()
    {
        // Without these two the arm above would still pass on a fixture whose "hidden"
        // volume was the same size as the outer one, where a correct start offset and a
        // wrong one produce the same number.
        assertTrue("the hidden volume is not smaller than the outer one, so this fixture "
                        + "cannot tell a correct start offset from a wrong one: hidden="
                        + sHidden.size + " outer=" + sOuter.size,
                sHidden.size < sOuter.size);
        assertTrue("the hidden data area starts before the outer one, which is impossible: "
                        + sHidden.offset + " < " + sOuter.offset,
                sHidden.offset > sOuter.offset);
        assertTrue("the hidden data area runs past the end of the outer one: "
                        + (sHidden.offset + sHidden.size) + " > "
                        + (sOuter.offset + sOuter.size),
                sHidden.offset + sHidden.size <= sOuter.offset + sOuter.size);
    }

    @Test
    public void bothVolumesAreASectorMultiple()
    {
        // 512 is what StdLayout.calcVolumeSize rounds to, and a hidden size that is not a
        // sector multiple would put the data area on a boundary the cipher cannot address.
        for(Geometry g : new Geometry[]{sOuter, sHidden})
        {
            assertEquals("data area start is not sector aligned: " + g.offset,
                    0, g.offset % 512);
            assertEquals("data area size is not a sector multiple: " + g.size,
                    0, g.size % 512);
        }
    }

    @Test
    public void onlyTheHiddenHeaderDeclaresAHiddenVolumeSize()
    {
        // Offset 92 is the one header field creation has to write that the open path never
        // reads, so nothing else in this suite would notice it being wrong. This says what a
        // desktop VeraCrypt actually puts there, and it is the spec's rule rather than a
        // convenient one: the OUTER header of a container that has a hidden volume still
        // carries zero. Only the hidden header names a size, and it names its own.
        assertEquals("the outer header declares a hidden volume size, so a container with a "
                        + "hidden volume is distinguishable from one without by that field "
                        + "alone, which would defeat the entire feature",
                0L, sOuter.declaredHiddenSize);
        assertEquals("the hidden header does not declare its own size at offset 92",
                sHidden.size, sHidden.declaredHiddenSize);
    }

    private static class Geometry
    {
        final long offset, size, declaredHiddenSize;

        Geometry(long offset, long size, long declaredHiddenSize)
        {
            this.offset = offset;
            this.size = size;
            this.declaredHiddenSize = declaredHiddenSize;
        }
    }

    private static Geometry geometryOf(String passphrase) throws Exception
    {
        EdsContainer c = new EdsContainer(
                StdFs.makePath(sFixture.container.getAbsolutePath()));
        try
        {
            c.open(passphrase.getBytes(HiddenFixture.UTF8));
            VolumeLayout l = c.getVolumeLayout();
            return new Geometry(l.getEncryptedDataOffset(),
                    l.getEncryptedDataSize(sFixture.container.length()),
                    ((StdLayout) l).getDeclaredHiddenVolumeSize());
        }
        finally
        {
            ContainerPayload.closeQuietly(c);
        }
    }
}
