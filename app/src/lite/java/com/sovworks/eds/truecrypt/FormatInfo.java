package com.sovworks.eds.truecrypt;

import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.crypto.EncryptedFileWithCache;
import com.sovworks.eds.exceptions.ApplicationException;
import com.sovworks.eds.fs.FileSystemInfo;
import com.sovworks.eds.fs.RandomAccessIO;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Random;


public class FormatInfo implements ContainerFormatInfo
{
	public static final String FORMAT_NAME = "TrueCrypt";

	@Override
	public String getFormatName()
	{
		return FORMAT_NAME;
	}

	@Override
	public VolumeLayout getVolumeLayout()
	{
		return new StdLayout();
	}

	@Override
	public boolean hasHiddenContainerSupport()
	{
		// Unpaywalled. EdsContainerBase.tryLayout consults this before it will even try the
		// hidden header, and nothing on the container CREATION path reads it, so turning it on
		// widens what can be opened and cannot produce a malformed container. The cost is that
		// a failed unlock now also scans the hidden header slot, which is what VeraCrypt itself
		// does and is the reason a hidden volume is deniable in the first place.
		return true;
	}
	
	@Override
	public boolean hasKeyfilesSupport()
	{
		// Unpaywalled. truecrypt.Keyfiles now implements the format's own pool algorithm and
		// ContainerBasedLocation folds it into the passphrase in getFinalPassword(), so this
		// no longer advertises a field nothing reads. Inherited by veracrypt.FormatInfo,
		// which is correct: both formats use the identical pool.
		//
		// LUKS stays false. Its FormatInfoBase answers the same question about a different
		// feature: a LUKS key file IS key material, it is not mixed into a passphrase, and
		// this code path would silently corrupt that meaning.
		return true;
	}

	@Override
	public boolean hasCustomKDFIterationsSupport()
	{
		return false;
	}

	@Override
	public int getMaxPasswordLength()
	{
		// The TrueCrypt format's real limit, not a paywall. VeraCrypt raised it and overrides
		// this.
		return 64;
	}

	@Override
	public VolumeLayout getHiddenVolumeLayout()
	{
		return new HiddenLayout();
	}
	
	@Override
	public int getOpeningPriority()
	{		
		return 3;
	}

	@Override
	public void formatContainer(RandomAccessIO io, VolumeLayout layout, FileSystemInfo fsType) throws IOException, ApplicationException
	{
		StdLayout tcLayout = ((StdLayout)layout);
		io.seek(tcLayout.getEncryptedDataSize(io.length()) + tcLayout.getEncryptedDataOffset() - 1);
		io.write(0);
		prepareHeaderLocations(getRandom(), io, tcLayout);
		tcLayout.writeHeader(io);
		RandomAccessIO et = getEncryptedRandomAccessIO(io,tcLayout);
		tcLayout.formatFS(et, fsType);
		et.close();
	}
	
	/**
	 * Writes a hidden volume's header and filesystem into a container whose OUTER volume is
	 * already formatted.
	 *
	 * Deliberately not a variant of formatContainer. That method sets the file length, then
	 * writes random data over the whole 128 KiB front header region, then writes the header.
	 * Doing any of that here would destroy the outer volume it is supposed to hide inside:
	 * the random fill covers the outer header at offset 0, and the length change would move
	 * the backup headers. The only writes this makes are the hidden header, at offset 64 KiB
	 * and again in the last 64 KiB, and the hidden volume's own filesystem inside its data
	 * area.
	 *
	 * The caller owns the hard part. The layout must already carry a data area that fits in
	 * the outer volume's FREE space, which nothing at this level can verify.
	 */
	public void formatHiddenVolume(RandomAccessIO io, VolumeLayout layout, FileSystemInfo fsType)
			throws IOException, ApplicationException
	{
		StdLayout hidden = (StdLayout) layout;
		hidden.writeHeader(io);
		RandomAccessIO et = getEncryptedRandomAccessIO(io, hidden);
		try
		{
			hidden.formatFS(et, fsType);
		}
		finally
		{
			et.close();
		}
	}

	@Override
	public String toString()
	{
		return getFormatName();
	}

	protected Random getRandom()
	{
		return new SecureRandom();
	}

    protected RandomAccessIO getEncryptedRandomAccessIO(RandomAccessIO base, VolumeLayout layout) throws IOException
    {
        return new EncryptedFileWithCache(base, layout)
        {
            @Override
            public void close() throws IOException
            {
                close(false);
            }
        };
    }
	
	protected void prepareHeaderLocations(Random sr, RandomAccessIO io, StdLayout layout) throws IOException
	{
		writeRandomData(sr, io, layout.getHeaderOffset(), getReservedHeadersSpace(layout));
	}
	
	protected void writeRandomData(Random sr, RandomAccessIO io, long start, long length) throws IOException
	{
		io.seek(start);
		byte[] tbuf = new byte[8*512];
		for(int i=0;i<length;i+=tbuf.length)
		{
			sr.nextBytes(tbuf);
			io.write(tbuf,0,tbuf.length);
		}
	}
	
	protected int getReservedHeadersSpace(StdLayout layout)
	{
		return 2*layout.getHeaderSize();
	}
}
