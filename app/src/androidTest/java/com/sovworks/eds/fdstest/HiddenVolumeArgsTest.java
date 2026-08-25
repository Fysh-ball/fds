package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.os.Bundle;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.sovworks.eds.android.locations.tasks.CreateContainerTaskFragmentBase;
import com.sovworks.eds.container.ContainerFormatterBase;
import com.sovworks.eds.crypto.SecureBuffer;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.charset.Charset;

/**
 * The wizard collects hidden volume settings into a Bundle and the task fragment reads them
 * back out. Between those two points there is nothing but string keys.
 *
 * A key that does not match is not an error: getInt returns 0, getParcelable returns null, and
 * the formatter makes an ordinary container. The user sees a wizard that offered a hidden
 * volume and a container that has none, and the only symptom is the hidden passphrase not
 * working, which is indistinguishable from typing it wrong.
 */
@RunWith(AndroidJUnit4.class)
public class HiddenVolumeArgsTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final byte[] PASS = "hidden-passphrase".getBytes(UTF8);
    private static final String[] KEYFILES = {"/sdcard/kf1.bin"};

    /** Reads back what the args put in. The fields are protected, so a subclass can. */
    private static final class Probe extends ContainerFormatterBase
    {
        long hiddenSize() { return _hiddenVolumeSize; }

        byte[] hiddenPassword()
        {
            return _hiddenPassword == null ? null : _hiddenPassword.getDataArray();
        }

        String[] hiddenKeyfiles() { return _hiddenKeyfiles; }
    }

    private static Bundle args(int hiddenSizeMb)
    {
        Bundle b = new Bundle();
        b.putInt(CreateContainerTaskFragmentBase.ARG_HIDDEN_SIZE, hiddenSizeMb);
        b.putParcelable(CreateContainerTaskFragmentBase.ARG_HIDDEN_PASSWORD,
                new SecureBuffer(PASS.clone()));
        b.putStringArray(CreateContainerTaskFragmentBase.ARG_HIDDEN_KEYFILES, KEYFILES);
        return b;
    }

    private static Probe applied(Bundle b)
    {
        Probe p = new Probe();
        CreateContainerTaskFragmentBase.applyHiddenVolumeArgs(b, p);
        return p;
    }

    @Test
    public void theHiddenSizeArrivesInBytes()
    {
        assertEquals("the wizard collects megabytes and the formatter wants bytes",
                3L * 1024L * 1024L, applied(args(3)).hiddenSize());
    }

    @Test
    public void theHiddenPassphraseArrives()
    {
        assertArrayEquals("a passphrase lost in transit means the formatter refuses, or worse, "
                + "the hidden volume is created with credentials the user never chose",
                PASS, applied(args(3)).hiddenPassword());
    }

    @Test
    public void theHiddenKeyfilesArrive()
    {
        assertArrayEquals(KEYFILES, applied(args(3)).hiddenKeyfiles());
    }

    @Test
    public void aSizeOfZeroLeavesTheFormatterWithNoHiddenVolumeAtAll()
    {
        // Not just size 0: no passphrase either. The formatter decides whether to make a
        // hidden volume from the size alone, so a stale passphrase left behind by a user who
        // set one and then changed the size back to 0 must not travel with it.
        Probe p = applied(args(0));
        assertEquals(0L, p.hiddenSize());
        assertNull("a passphrase reached a formatter that is not making a hidden volume",
                p.hiddenPassword());
        assertNull(p.hiddenKeyfiles());
    }

    @Test
    public void anEmptyBundleIsANormalContainer()
    {
        Probe p = applied(new Bundle());
        assertEquals(0L, p.hiddenSize());
        assertNull(p.hiddenPassword());
    }

    @Test
    public void aHiddenVolumeMustLeaveRoomForTheHeaders()
    {
        // 384 KiB of headers and reserved region means a hidden volume can never be the whole
        // container, and whole megabytes make the first size that fits one megabyte smaller.
        assertTrue("9 MiB fits in a 10 MiB container",
                CreateContainerTaskFragmentBase.hiddenVolumeFits(10, 9));
        assertFalse("a hidden volume the size of the container leaves nowhere for the headers",
                CreateContainerTaskFragmentBase.hiddenVolumeFits(10, 10));
        assertFalse("a hidden volume bigger than the container",
                CreateContainerTaskFragmentBase.hiddenVolumeFits(10, 11));
        assertFalse("zero is not a hidden volume", CreateContainerTaskFragmentBase.hiddenVolumeFits(10, 0));
        assertFalse("negative is not a hidden volume",
                CreateContainerTaskFragmentBase.hiddenVolumeFits(10, -1));
    }

    @Test
    public void theSizeCheckAgreesWithTheOneTheFormatterEnforces()
    {
        // Two checks, one rule: the wizard's is in megabytes and runs before the file exists,
        // HiddenLayout.checkGeometry is in bytes and runs at format time. If they disagree,
        // one of them is decoration. Walk the boundary and require the same answer.
        //
        // Whole megabytes are coarse enough to hide a wrong constant here: the wizard used
        // 4 header slots where the layout rule needs 6, and every megabyte-sized case still
        // agreed. The byte-level arm below is the one that would have caught it.
        for (int hiddenMb = 1; hiddenMb <= 12; hiddenMb++)
        {
            boolean wizardSaysFits = CreateContainerTaskFragmentBase.hiddenVolumeFits(10, hiddenMb);
            boolean layoutSaysFits;
            try
            {
                com.sovworks.eds.truecrypt.HiddenLayout.checkGeometry(
                        10L * 1024L * 1024L, hiddenMb * 1024L * 1024L);
                layoutSaysFits = true;
            }
            catch (IllegalArgumentException e)
            {
                layoutSaysFits = false;
            }
            assertEquals("the two size checks disagree at " + hiddenMb + " MiB",
                    layoutSaysFits, wizardSaysFits);
        }
    }

    @Test
    public void theSizeCheckAgreesWithTheLayoutOnTheExactBoundary()
    {
        // The megabyte loop above cannot see a boundary that is 128 KiB out. This can: it
        // asks both checks about the largest hidden volume that fits and the one sector
        // above it, in bytes.
        long container = 10L * 1024L * 1024L;
        long largestThatFits = container - CreateContainerTaskFragmentBase.CONTAINER_HEADER_OVERHEAD;
        com.sovworks.eds.truecrypt.HiddenLayout.checkGeometry(container, largestThatFits);
        try
        {
            com.sovworks.eds.truecrypt.HiddenLayout.checkGeometry(container, largestThatFits + 512);
            org.junit.Assert.fail("the layout accepted a hidden volume one sector larger than "
                    + "the wizard's largest, so the wizard would offer sizes that fail at "
                    + "format time with the container already half written");
        }
        catch (IllegalArgumentException expected)
        {
            // the two agree to the sector
        }
    }
}
