package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;
import android.os.Bundle;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.android.locations.ContainerBasedLocation;
import com.sovworks.eds.android.locations.ExternalStorageLocation;
import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.ContainerFormatter;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.fs.File.AccessMode;
import com.sovworks.eds.fs.RandomAccessIO;
import com.sovworks.eds.fs.std.StdFs;
import com.sovworks.eds.locations.Openable;
import com.sovworks.eds.truecrypt.Keyfiles;

import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;

/**
 * Passphrases over 64 bytes, through the location. The app used to cut every passphrase to 64
 * bytes on open, whatever the format. long_passphrase.hc comes from desktop VeraCrypt
 * (tools/mkkeyfilefixture.sh); keyfile_long.hc, the same with a keyfile, is opened by
 * KeyfileLocationTest.
 */
@RunWith(AndroidJUnit4.class)
public class PassphraseLengthTest
{
    /** 100 bytes. Kept in step with LONG_PW in tools/mkkeyfilefixture.sh. */
    private static final String LONG = "fds-long-passphrase-fds-long-passphrase-"
            + "fds-long-passphrase-fds-long-passphrase-fds-long-passphrase-";

    private static Context sCtx;
    private static File sDesktopContainer;

    @BeforeClass
    public static void findTheFixture()
    {
        sCtx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sDesktopContainer = new File(FixtureSet.locate(sCtx), "long_passphrase.hc");
        assertTrue("missing " + sDesktopContainer + ". Run tools/mkkeyfilefixture.sh then "
                + "tools/run-fixture-tests.sh.", sDesktopContainer.isFile());
        assertEquals(100, LONG.length());
    }

    @Test
    public void aLongPassphraseOpensADesktopContainer() throws Exception
    {
        open(sDesktopContainer, "VeraCrypt", LONG).close(true);
    }

    @Test
    public void aDifferenceAfterByte64IsAWrongPassphrase() throws Exception
    {
        assertRefused(sDesktopContainer, "VeraCrypt", LONG.substring(0, 99) + "X");
    }

    /** EDS Lite cut at 64 bytes on create and on open, so its user types the long one. */
    @Test
    public void aContainerFromEdsLiteStillOpens() throws Exception
    {
        File f = create(new com.sovworks.eds.veracrypt.FormatInfo(), LONG.substring(0, 64));
        open(f, "VeraCrypt", LONG).close(true);
    }

    @Test
    public void aTrueCryptContainerOpensAfterAChangeToALongPassphrase() throws Exception
    {
        File f = create(new com.sovworks.eds.truecrypt.FormatInfo(), "short");
        ContainerBasedLocation loc = open(f, "TrueCrypt", "short");
        try
        {
            Bundle args = new Bundle();
            args.putParcelable(Openable.PARAM_PASSWORD, new SecureBuffer(LONG.toCharArray()));
            new KeyfileLocationTest.ProbeChangeTask(sCtx, args).changeTo(loc);
            try(RandomAccessIO io = io(f))
            {
                loc.getEdsContainer().getVolumeLayout().writeHeader(io);
            }
        }
        finally
        {
            loc.close(true);
        }
        open(f, "TrueCrypt", LONG).close(true);
        assertRefused(f, "TrueCrypt", "short");
    }

    @Test
    public void anEmptyKeyfileIsRefused()
    {
        InputStream empty = new ByteArrayInputStream(new byte[0]);
        try
        {
            Keyfiles.apply(new byte[]{ 1 }, Collections.singletonList(empty));
        }
        catch(IOException expected)
        {
            return;
        }
        fail("an empty keyfile was accepted and protects nothing");
    }

    private static class Creator extends ContainerFormatter
    {
        void formatInto(File f) throws Exception
        {
            try(RandomAccessIO io = io(f))
            {
                format(io, prepareNewLayout());
            }
        }
    }

    private static File create(ContainerFormatInfo format, String pass) throws Exception
    {
        File f = File.createTempFile("passphrase-length", ".hc", sCtx.getCacheDir());
        f.deleteOnExit();
        Creator c = new Creator();
        c.setContainerFormat(format);
        c.setContainerSize(2 * 1024 * 1024);
        c.setHashFunc("SHA-512");
        c.setPassword(new SecureBuffer(pass.toCharArray()));
        c.formatInto(f);
        return f;
    }

    private static RandomAccessIO io(File f) throws IOException
    {
        return StdFs.makePath(f.getAbsolutePath()).getFile().getRandomAccessIO(AccessMode.ReadWrite);
    }

    private static ContainerBasedLocation open(File f, String format, String pass) throws Exception
    {
        ContainerBasedLocation loc = new ContainerBasedLocation(
                new ExternalStorageLocation(sCtx, "fdstest", f.getParent(), f.getName()), sCtx);
        // Pinned for cost: an unpinned refusal sweeps every hash at 500,000 iterations.
        loc.getExternalSettings().setContainerFormatName(format);
        loc.getExternalSettings().setHashFuncName("SHA-512");
        loc.getExternalSettings().setEncEngineName("aes-xts-plain64");
        loc.setPassword(new SecureBuffer(pass.toCharArray()));
        loc.open();
        assertNotNull(loc.getEdsContainer());
        return loc;
    }

    private static void assertRefused(File f, String format, String pass) throws Exception
    {
        try
        {
            open(f, format, pass).close(true);
        }
        catch(com.sovworks.eds.android.errors.WrongPasswordOrBadContainerException expected)
        {
            return;
        }
        fail("opened with the wrong passphrase");
    }
}
