package com.sovworks.eds.container;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Parcel;

import com.sovworks.eds.android.errors.UserException;
import com.sovworks.eds.android.locations.ContainerBasedLocation;
import com.sovworks.eds.android.locations.LUKSLocation;
import com.sovworks.eds.android.locations.TrueCryptLocation;
import com.sovworks.eds.android.locations.VeraCryptLocation;
import com.sovworks.eds.crypto.FileEncryptionEngine;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.exceptions.ApplicationException;
import com.sovworks.eds.fs.File.AccessMode;
import com.sovworks.eds.fs.FileSystemInfo;
import com.sovworks.eds.fs.Path;
import com.sovworks.eds.fs.RandomAccessIO;
import com.sovworks.eds.fs.fat.FATInfo;
import com.sovworks.eds.truecrypt.HiddenLayout;
import com.sovworks.eds.fs.fat.FatFS;
import com.sovworks.eds.locations.ContainerLocation;
import com.sovworks.eds.locations.EDSLocation;
import com.sovworks.eds.locations.Location;
import com.sovworks.eds.settings.Settings;
import com.sovworks.eds.truecrypt.Keyfiles;
import com.sovworks.eds.truecrypt.StdLayout;


import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;

public abstract class ContainerFormatterBase extends EDSLocationFormatter
{
	public static ContainerLocation createBaseContainerLocationFromFormatInfo(
			String formatName,
			Location containerLocation,
			EdsContainer cont,
			Context context,
			Settings settings)
	{

		switch (formatName)
		{
			case com.sovworks.eds.luks.FormatInfo.FORMAT_NAME:
				return new LUKSLocation(containerLocation, cont, context, settings);
			case com.sovworks.eds.truecrypt.FormatInfo.FORMAT_NAME:
				return new TrueCryptLocation(containerLocation, cont, context, settings);
			case com.sovworks.eds.veracrypt.FormatInfo.FORMAT_NAME:
				return new VeraCryptLocation(containerLocation, cont, context, settings);
			default:
				return new ContainerBasedLocation(containerLocation, cont, context, settings);
		}
	}

	protected ContainerFormatterBase(Parcel in)
	{
		super(in);
		String s = in.readString();
		if(s!=null)
			_containerFormat = getContainerFormatByName(s);
		_containerSize = in.readLong();
		_randFreeSpace = in.readByte() != 0;
		s = in.readString();
		String s2 = in.readString();
		if(s!=null && s2!=null)
			setEncryptionEngine(s, s2);
		s = in.readString();
		if(s!=null)
			setHashFunc(s);
		// Nothing restores a formatter from a Parcel today: this hierarchy declares
		// Parcelable but ships no CREATOR, and CreateContainerTaskFragmentBase builds a
		// fresh ContainerFormatter and configures it from the task's arguments instead. The
		// two halves are kept symmetric anyway, because a writeToParcel that quietly drops
		// fields is a landmine for whoever adds that CREATOR: a field missing here arrives
		// as its default with no error anywhere, and for a hidden volume that means a
		// container created without one.
		_keyfiles = in.createStringArray();
		_fileSystemType = readFileSystemInfo(in, _fileSystemType);
		_hiddenVolumeSize = in.readLong();
		_hiddenPassword = in.readParcelable(SecureBuffer.class.getClassLoader());
		_hiddenKeyfiles = in.createStringArray();
		_hiddenFileSystemType = readFileSystemInfo(in, _hiddenFileSystemType);
	}

	/**
	 * FileSystemInfo declares Parcelable but ships no CREATOR, so readParcelable on one
	 * throws. By name through the supported list instead.
	 *
	 * An unresolvable name is not defaulted away: the wizard only offers exFAT when its
	 * module is installed, so a name that does not resolve means the two sides disagree
	 * about what is installed, and quietly making a FAT container instead hands the user a
	 * different container than the one they asked for.
	 */
	private static FileSystemInfo readFileSystemInfo(Parcel in, FileSystemInfo fallback)
	{
		String name = in.readString();
		if(name == null)
			return fallback;
		for(FileSystemInfo fs: FileSystemInfo.getSupportedFileSystems())
			if(name.equals(fs.getFileSystemName()))
				return fs;
		throw new IllegalStateException("the filesystem this container was to be formatted "
				+ "with, " + name + ", is not supported on this side of the parcel");
	}

	private static void writeFileSystemInfo(Parcel dest, FileSystemInfo fs)
	{
		dest.writeString(fs == null ? null : fs.getFileSystemName());
	}

	@Override
	public void writeToParcel(Parcel dest, int flags)
	{
		super.writeToParcel(dest, flags);
		dest.writeString(_containerFormat == null ? null : _containerFormat.getFormatName());
		dest.writeLong(_containerSize);
		dest.writeByte((byte) (_randFreeSpace ? 1 : 0));
		if(_encryptionEngine!=null)
		{
			dest.writeString(_encryptionEngine.getCipherName());
			dest.writeString(_encryptionEngine.getCipherModeName());
		}
		else
		{
			dest.writeString(null);
			dest.writeString(null);
		}
		dest.writeString(_hashFunc != null ? _hashFunc.getAlgorithm() : null);
		dest.writeStringArray(_keyfiles);
		writeFileSystemInfo(dest, _fileSystemType);
		dest.writeLong(_hiddenVolumeSize);
		dest.writeParcelable(_hiddenPassword, 0);
		dest.writeStringArray(_hiddenKeyfiles);
		writeFileSystemInfo(dest, _hiddenFileSystemType);
	}

	protected ContainerFormatterBase()
	{

	}

	public void setContainerFormat(ContainerFormatInfo containerFormat)
	{
		_containerFormat = containerFormat;
	}

	public void setNumKDFIterations(int num)
	{
		_numKDFIterations = num;
	}
	
	public void setEncryptionEngine(String encAlgName, String hashFuncName)
	{
		setEncryptionEngine((FileEncryptionEngine) VolumeLayoutBase.findCipher(getLayout().getSupportedEncryptionEngines(), encAlgName, hashFuncName));
	}
	
	public void setEncryptionEngine(FileEncryptionEngine engine)
	{
		_encryptionEngine = engine;
	}
	
	public void setHashFunc(String name)
	{
		setHashFunc(VolumeLayoutBase.findHashFunc(getLayout().getSupportedHashFuncs(), name));
	}
	
	public void setHashFunc(MessageDigest md)
	{
		_hashFunc = md;
	}
	
	public void setContainerSize(long containerSize)
	{
		_containerSize = containerSize;
	}

	public void enableFreeSpaceRand(boolean val)
	{
		_randFreeSpace = val;
	}

	public void setFileSystemType(FileSystemInfo fsInfo)
	{
		_fileSystemType = fsInfo;
	}

	protected ContainerFormatInfo _containerFormat;
	private String[] _keyfiles;
	/** Zero means "no hidden volume", which is what every existing caller gets. */
	protected long _hiddenVolumeSize;
	protected SecureBuffer _hiddenPassword;
	protected String[] _hiddenKeyfiles;
	protected FileSystemInfo _hiddenFileSystemType = new FATInfo();
	protected FileSystemInfo _fileSystemType = new FATInfo();
	protected FileEncryptionEngine _encryptionEngine;
	protected MessageDigest _hashFunc;
	protected long _containerSize;
	protected boolean _randFreeSpace;
	protected int _numKDFIterations;

	@Override
	protected EDSLocation createLocation(Location location) throws IOException, ApplicationException, UserException
	{
		if(_containerFormat == null)
			throw new IllegalStateException("Container format is not specified");
		if (_containerSize < 1024L * 1024L)
			throw new IllegalStateException("Container size is too small");

		VolumeLayout layout = prepareNewLayout();

		/*Path contPath = location.getCurrentPath();
		if(!contPath.isFile())
		{
			Path parentPath = contPath.getParentPath();
			if(parentPath!=null)
			{
				String fn = PathUtil.getNameFromPath(contPath);
				if(fn!=null)
					parentPath.getDirectory().createFile(fn);
			}
		}*/
		RandomAccessIO io = getIO(location);
		try
		{
			format(io, layout);
		}
		finally
		{
			io.close();
		}
		return createContainerBasedLocation(location, layout);

	}

	/**
	 * The outer volume's layout, configured from this formatter's settings and ready to be
	 * formatted.
	 *
	 * Extracted from createLocation so that the container creation path can be exercised
	 * without a Location. A test that assembled its own layout instead would be testing its
	 * own assembly, and the ordering here is exactly the part worth covering.
	 */
	protected VolumeLayout prepareNewLayout() throws IOException
	{
		VolumeLayout layout = getLayout();
		setVolumeLayoutPassword(layout);
		if(_numKDFIterations > 0)
			layout.setNumKDFIterations(_numKDFIterations);
		if(_encryptionEngine!=null)
			layout.setEngine(_encryptionEngine);
		if(_hashFunc!=null)
			layout.setHashFunc(_hashFunc);
		return layout;
	}

	protected RandomAccessIO getIO(Location targetLocation) throws IOException
	{
		return targetLocation.getCurrentPath().getFile().getRandomAccessIO(AccessMode.ReadWrite);
	}

	protected ContainerLocation createContainerBasedLocation(Location containerLocation, VolumeLayout layout) throws IOException
	{
		EdsContainer cont = getEdsContainer(containerLocation.getCurrentPath(), layout);
		return createBaseContainerLocationFromFormatInfo(
				containerLocation,
				cont,
				getContext(),
				getSettings()
		);
	}

	protected ContainerLocation createBaseContainerLocationFromFormatInfo(Location containerLocation,
																		  EdsContainer cont,
																		  Context context,
																		  Settings settings)
	{
		return createBaseContainerLocationFromFormatInfo(
				_containerFormat.getFormatName(),
				containerLocation,
				cont,
				context,
				settings
		);
	}

	protected EdsContainer getEdsContainer(Path pathToContainer, VolumeLayout layout)
	{
		return new EdsContainer(pathToContainer, _containerFormat, layout);
	}
	
	protected void format(RandomAccessIO io, VolumeLayout layout) throws IOException, ApplicationException, UserException
    {
		if(layout instanceof StdLayout)
			formatTCBasedContainer(
					io,
					(com.sovworks.eds.truecrypt.FormatInfo)_containerFormat,
					(StdLayout)layout,
					_containerSize,
					_randFreeSpace);
		else if(layout instanceof com.sovworks.eds.luks.VolumeLayout)
			formatLUKSContainer(
				io,
				(com.sovworks.eds.luks.FormatInfo)_containerFormat,
				(com.sovworks.eds.luks.VolumeLayout)layout,
				_containerSize,
				_randFreeSpace);
	}

	protected void formatLUKSContainer(RandomAccessIO io, com.sovworks.eds.luks.FormatInfo containerFormat, com.sovworks.eds.luks.VolumeLayout layout, long containerSize, boolean randFreeSpace) throws IOException, ApplicationException
	{
		if(randFreeSpace)
		{
			io.seek(0);
			fillFreeSpace(io, containerSize);
		}
		else
		{
			io.seek(containerSize - 1);
			io.write(0);
		}
		layout.initNew();
		//setContainerSize should be called after initNew
		layout.setContainerSize(containerSize);
		containerFormat.formatContainer(io, layout, _fileSystemType);
	}

	protected VolumeLayout getLayout()
	{
		return _containerFormat.getVolumeLayout();
	}
	
	/**
	 * The create-path counterpart of ContainerBasedLocation.getFinalPassword(). Keyfiles are
	 * folded in here, before the truncation, because that is the order VeraCrypt uses: the
	 * pool is mixed into the passphrase and the RESULT is what the length limit applies to.
	 * Reversing the two would produce a container that opens on the desktop and not here, or
	 * the reverse, and the symptom of either is an apparently wrong passphrase.
	 *
	 * The same rule as on the open path: an unreadable keyfile is an error, never a silent
	 * fall-through. Creating a container with keyfiles the user believes were applied and
	 * which were not is worse than failing, because they will not find out until the day they
	 * cannot open it.
	 */
	protected void setVolumeLayoutPassword(VolumeLayout layout) throws IOException
	{
		byte[] pass = _password != null ? _password.getDataArray() : null;
		// getDataArray returns null for a buffer that was never allocated or has been
		// closed. Reading .length off that is an NPE where an empty password is meant.
		if(pass == null)
			pass = new byte[0];
		try
		{
			byte[] mixed = Keyfiles.applyPaths(pass, _keyfiles);
			if(mixed != pass)
			{
				SecureBuffer.eraseData(pass);
				pass = mixed;
			}
			layout.setPassword(EdsContainerBase.cutPassword(
					pass, _containerFormat.getMaxPasswordLength()
			));
		}
		finally
		{
			SecureBuffer.eraseData(pass);
		}
	}

	public void setKeyfiles(String[] paths)
	{
		_keyfiles = paths;
	}

	/**
	 * Asks for a hidden volume of this many bytes inside the container being created.
	 *
	 * Zero, the default, means no hidden volume, so nothing about the existing create path
	 * changes until a caller sets this.
	 *
	 * The size is NOT checked against the outer volume's free space here, and cannot be: a
	 * hidden volume that overlaps outer file data is well formed and opens correctly right up
	 * until either volume is written to. Choosing a size the outer filesystem can actually
	 * spare is the caller's job.
	 */
	public void setHiddenVolumeSize(long sizeInBytes)
	{
		_hiddenVolumeSize = sizeInBytes;
	}

	/**
	 * The hidden volume's passphrase, which must differ from the outer volume's.
	 *
	 * If the two matched, the outer passphrase would open the hidden volume and the whole
	 * point of the arrangement would be lost. That is checked at format time rather than
	 * here, because the keyfile fold can make two different passphrases produce the same key
	 * material and two identical ones produce different key material.
	 */
	public void setHiddenVolumePassword(SecureBuffer pass)
	{
		_hiddenPassword = pass;
	}

	/** The hidden volume's keyfiles, which may differ from the outer volume's. */
	public void setHiddenVolumeKeyfiles(String[] paths)
	{
		_hiddenKeyfiles = paths;
	}

	public void setHiddenVolumeFileSystemType(FileSystemInfo fsInfo)
	{
		_hiddenFileSystemType = fsInfo;
	}

	protected void setHints(ContainerLocation cont)
	{
		cont.getExternalSettings().setContainerFormatName(_containerFormat.getFormatName());
		if(_encryptionEngine!=null)
			cont.getExternalSettings().setEncEngineName(VolumeLayoutBase.getEncEngineName(_encryptionEngine));
		if(_hashFunc!=null)
			cont.getExternalSettings().setHashFuncName(_hashFunc.getAlgorithm());
	}

	protected void setExternalContainerSettings(EDSLocation loc) throws ApplicationException, IOException
	{
		setHints((ContainerLocation)loc);
		super.setExternalContainerSettings(loc);
	}

	protected void formatTCBasedContainer(RandomAccessIO io, com.sovworks.eds.truecrypt.FormatInfo containerFormat, StdLayout layout, long containerSize, boolean randFreeSpace) throws IOException, ApplicationException
	{
		// Before anything is written. Every reason a hidden volume request can be refused is
		// known from the settings alone, and refusing after the outer volume is formatted
		// leaves a container the user neither asked for nor can tell apart from a good one.
		if(_hiddenVolumeSize > 0)
		{
			requireHiddenVolumeCredentials();
			HiddenLayout.checkGeometry(containerSize, _hiddenVolumeSize);
		}
		if(randFreeSpace)
		{
			io.seek(0);
			fillFreeSpace(io, containerSize);
		}
		else
		{
			io.setLength(containerSize);
			//io.seek(containerSize - 1);
			//io.write(0);
		}			
		layout.setContainerSize(containerSize);
		layout.initNew();
		containerFormat.formatContainer(io, layout, _fileSystemType);
		if(_hiddenVolumeSize > 0)
			formatHiddenVolume(io, containerFormat, containerSize);
	}

	/**
	 * Writes a hidden volume into the container the outer volume was just formatted into.
	 *
	 * Order matters and it is the only order that works. The outer volume is formatted first
	 * because formatting it writes random data over the entire 128 KiB front header region,
	 * which includes the hidden volume's header slot at 64 KiB. Doing the hidden volume first
	 * would see its header overwritten and the volume silently lost, and the container would
	 * still open as a perfectly ordinary one, so nothing would report it.
	 *
	 * The hidden volume gets its OWN engine and hash instances rather than the outer volume's.
	 * The formatter holds one FileEncryptionEngine object and hands it to whatever layout asks;
	 * sharing it here would mean initialising it with the hidden volume's master key while the
	 * outer layout still holds a reference to it, and the outer layout is used immediately
	 * afterwards to build the location that gets returned to the caller.
	 */
	protected void formatHiddenVolume(RandomAccessIO io,
			com.sovworks.eds.truecrypt.FormatInfo containerFormat, long containerSize)
			throws IOException, ApplicationException
	{
		VolumeLayout vl = containerFormat.getHiddenVolumeLayout();
		if(!(vl instanceof HiddenLayout))
			throw new IllegalStateException(containerFormat.getFormatName()
					+ " does not provide a hidden volume layout, so a hidden volume cannot "
					+ "be created in it");
		HiddenLayout hidden = (HiddenLayout) vl;

		if(_encryptionEngine != null)
		{
			FileEncryptionEngine ownCopy = (FileEncryptionEngine) VolumeLayoutBase.findCipher(
					hidden.getSupportedEncryptionEngines(),
					_encryptionEngine.getCipherName(),
					_encryptionEngine.getCipherModeName());
			if(ownCopy == null)
				throw new IllegalStateException("the hidden volume layout does not support "
						+ _encryptionEngine.getCipherName() + "-"
						+ _encryptionEngine.getCipherModeName()
						+ ", which the outer volume was created with");
			hidden.setEngine(ownCopy);
		}
		if(_hashFunc != null)
		{
			MessageDigest ownCopy = VolumeLayoutBase.findHashFunc(
					hidden.getSupportedHashFuncs(), _hashFunc.getAlgorithm());
			if(ownCopy == null)
				throw new IllegalStateException("the hidden volume layout does not support "
						+ _hashFunc.getAlgorithm()
						+ ", which the outer volume was created with");
			hidden.setHashFunc(ownCopy);
		}
		if(_numKDFIterations > 0)
			hidden.setNumKDFIterations(_numKDFIterations);

		setHiddenVolumeLayoutPassword(hidden);
		hidden.initNewHiddenVolume(containerSize, _hiddenVolumeSize);
		hidden.initNew();
		containerFormat.formatHiddenVolume(io, hidden, _hiddenFileSystemType);
	}

	/**
	 * The hidden volume's counterpart of setVolumeLayoutPassword, with its own passphrase and
	 * its own keyfile list.
	 *
	 * A hidden volume with no passphrase of its own is refused rather than defaulted to the
	 * outer one. Keyfiles alone are valid key material, so an empty passphrase is allowed once
	 * keyfiles are present, and only the both-empty case is rejected.
	 */
	/**
	 * One site for one rule. Called early, from formatTCBasedContainer, so a bad request
	 * costs nothing, and again where the password is actually used, so the rule cannot be
	 * bypassed by a caller that reaches the layout another way.
	 */
	protected void requireHiddenVolumeCredentials()
	{
		if((_hiddenPassword == null || _hiddenPassword.length() == 0)
				&& (_hiddenKeyfiles == null || _hiddenKeyfiles.length == 0))
			throw new IllegalStateException("a hidden volume needs a passphrase or keyfiles of "
					+ "its own: sharing the outer volume's would let the outer passphrase open "
					+ "it, which is the one thing a hidden volume exists to prevent");
	}

	protected void setHiddenVolumeLayoutPassword(VolumeLayout layout) throws IOException
	{
		requireHiddenVolumeCredentials();
		byte[] pass = _hiddenPassword != null ? _hiddenPassword.getDataArray() : null;
		if(pass == null)
			pass = new byte[0];
		try
		{
			byte[] mixed = Keyfiles.applyPaths(pass, _hiddenKeyfiles);
			if(mixed != pass)
			{
				SecureBuffer.eraseData(pass);
				pass = mixed;
			}
			layout.setPassword(EdsContainerBase.cutPassword(
					pass, _containerFormat.getMaxPasswordLength()
			));
		}
		finally
		{
			SecureBuffer.eraseData(pass);
		}
	}
	

	@SuppressLint("TrulyRandom")
	protected void fillFreeClustersWithRandomData(FatFS fat) throws IOException
	{			
		RandomAccessIO f = fat.getContainerFile();
		int[] clusterTable = fat.getClusterTable();			
		byte[] buf = new byte[fat.getSectorsPerCluster()*fat.getBytesPerSector()];
		SecureRandom rand = new SecureRandom();
		for (int i = 2; i < clusterTable.length; i++)
		{				
			if (clusterTable[i] == 0)
			{
				rand.nextBytes(buf);
				f.seek(fat.getClusterOffset(i));
				f.write(buf,0,buf.length);
			}	
			if(!reportProgress((byte)(i*100/clusterTable.length)))
				break;
		}
	}
	
	@SuppressLint("TrulyRandom")
	protected void fillFreeSpace(RandomAccessIO f, long size) throws IOException
	{
		SecureRandom r = new SecureRandom();
		byte[] buf=new byte[512];
		for(long i=0;i<size;i+=buf.length)
		{				
			r.nextBytes(buf);
			f.write(buf,0,buf.length);
			if(!reportProgress((byte)(i*100/size)))
				break;
		}		
	}

	private ContainerFormatInfo getContainerFormatByName(String name)
	{
		for (ContainerFormatInfo ci : EdsContainer.getSupportedFormats())
			if (ci.getFormatName().equals(name))
				return ci;
		return null;
	}
}
