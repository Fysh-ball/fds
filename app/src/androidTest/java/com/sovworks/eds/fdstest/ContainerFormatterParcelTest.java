package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

import android.os.Parcel;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.sovworks.eds.container.ContainerFormatterBase;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.fs.exfat.ExFATInfo;
import com.sovworks.eds.fs.fat.FATInfo;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.charset.Charset;

/**
 * writeToParcel and the Parcel constructor must agree about every field.
 *
 * Nothing in this build restores a formatter from a Parcel: the hierarchy declares Parcelable
 * but ships no CREATOR, and the create-container task builds a fresh formatter and configures
 * it directly. So this covers a path no user takes today, deliberately. The two halves are
 * hand-written, order-dependent and forty lines apart, and the failure mode when they drift is
 * a hidden volume that is silently not created: nothing throws, the container is valid, and
 * only the hidden passphrase not working says anything is wrong. That is worth a test that
 * costs milliseconds, and it is the test that fails the moment someone adds the CREATOR
 * without checking.
 */
@RunWith(AndroidJUnit4.class)
public class ContainerFormatterParcelTest
{
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final byte[] HIDDEN_PASS = "hidden-passphrase".getBytes(UTF8);
    private static final String[] KEYFILES = {"/sdcard/kf1.bin", "/sdcard/kf2.bin"};
    private static final long HIDDEN_SIZE = 3L * 1024L * 1024L;

    /** Reads back what the parcel restored. The fields are protected, so a subclass can. */
    private static final class Probe extends ContainerFormatterBase
    {
        Probe() {}

        Probe(Parcel in) { super(in); }

        long hiddenSize() { return _hiddenVolumeSize; }

        byte[] hiddenPassword()
        {
            return _hiddenPassword == null ? null : _hiddenPassword.getDataArray();
        }

        String[] hiddenKeyfiles() { return _hiddenKeyfiles; }

        String hiddenFsName() { return _hiddenFileSystemType.getFileSystemName(); }

        String fsName() { return _fileSystemType.getFileSystemName(); }
    }

    private static Probe roundTrip(Probe source)
    {
        Parcel p = Parcel.obtain();
        try
        {
            source.writeToParcel(p, 0);
            p.setDataPosition(0);
            return new Probe(p);
        }
        finally
        {
            p.recycle();
        }
    }

    private static Probe configured()
    {
        Probe p = new Probe();
        p.setContainerFormat(new com.sovworks.eds.truecrypt.FormatInfo());
        p.setContainerSize(8L * 1024L * 1024L);
        p.setPassword(new SecureBuffer("outer-passphrase".getBytes(UTF8)));
        p.setHiddenVolumeSize(HIDDEN_SIZE);
        p.setHiddenVolumePassword(new SecureBuffer(HIDDEN_PASS.clone()));
        p.setHiddenVolumeKeyfiles(KEYFILES);
        p.setHiddenVolumeFileSystemType(new FATInfo());
        p.setFileSystemType(new FATInfo());
        return p;
    }

    @Test
    public void theHiddenVolumeSizeSurvivesAParcel()
    {
        assertEquals("a hidden size that does not survive means no hidden volume is created "
                        + "at all, since the formatter only makes one when the size is set",
                HIDDEN_SIZE, roundTrip(configured()).hiddenSize());
    }

    @Test
    public void theHiddenPassphraseSurvivesAParcel()
    {
        byte[] got = roundTrip(configured()).hiddenPassword();
        assertNotNull("the hidden passphrase was dropped by the parcel: creation would then "
                + "refuse, or worse, fall back to the outer volume's", got);
        assertArrayEquals("the hidden passphrase came back changed", HIDDEN_PASS, got);
    }

    @Test
    public void theHiddenKeyfilesSurviveAParcel()
    {
        assertArrayEquals("keyfiles dropped in transit make a container that the user's "
                        + "keyfiles cannot open, and nothing reports it",
                KEYFILES, roundTrip(configured()).hiddenKeyfiles());
    }

    @Test
    public void bothFilesystemChoicesSurviveAParcel()
    {
        Probe p = roundTrip(configured());
        assertEquals("outer filesystem", new FATInfo().getFileSystemName(), p.fsName());
        assertEquals("hidden filesystem", new FATInfo().getFileSystemName(), p.hiddenFsName());
    }

    @Test
    public void aFilesystemThatIsNotSupportedHereIsRefusedRatherThanDefaulted()
    {
        // exFAT is only offered when its module is installed. A parcel naming it on a side
        // where it is not must not quietly become FAT: that hands back a different container
        // than the one that was asked for.
        String exfat = new ExFATInfo().getFileSystemName();
        Parcel p = Parcel.obtain();
        try
        {
            configured().writeToParcel(p, 0);
            p.setDataPosition(0);
            Parcel forged = Parcel.obtain();
            try
            {
                // rewrite just the filesystem name, leaving every other field intact
                Probe original = new Probe(p);
                original.setFileSystemType(new NamedOnly(exfat + "-not-installed"));
                original.writeToParcel(forged, 0);
                forged.setDataPosition(0);
                try
                {
                    new Probe(forged);
                    fail("a filesystem name that resolves to nothing was accepted, so the "
                            + "container would be formatted with whatever the default is");
                }
                catch (IllegalStateException expected)
                {
                    assertEquals("the refusal should name the filesystem it could not find",
                            true, expected.getMessage() != null
                                    && expected.getMessage().contains("not-installed"));
                }
            }
            finally
            {
                forged.recycle();
            }
        }
        finally
        {
            p.recycle();
        }
    }

    /** A filesystem that exists only as a name, standing in for one whose module is absent. */
    private static final class NamedOnly extends com.sovworks.eds.fs.FileSystemInfo
    {
        private final String _name;

        NamedOnly(String name) { _name = name; }

        @Override
        public String getFileSystemName() { return _name; }

        @Override
        public void makeNewFileSystem(com.sovworks.eds.fs.RandomAccessIO img)
        {
            throw new UnsupportedOperationException("stand-in, never formatted");
        }

        @Override
        public com.sovworks.eds.fs.FileSystem openFileSystem(
                com.sovworks.eds.fs.RandomAccessIO img, boolean readOnly)
        {
            throw new UnsupportedOperationException("stand-in, never opened");
        }

        @Override
        public int describeContents() { return 0; }

        @Override
        public void writeToParcel(Parcel dest, int flags) { dest.writeString(_name); }
    }
}
