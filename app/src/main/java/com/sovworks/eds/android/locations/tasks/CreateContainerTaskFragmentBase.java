package com.sovworks.eds.android.locations.tasks;

import android.os.Bundle;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.errors.UserException;
import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.ContainerFormatter;
import com.sovworks.eds.container.ContainerFormatterBase;
import com.sovworks.eds.container.EDSLocationFormatter;
import com.sovworks.eds.container.EdsContainer;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.fs.FileSystemInfo;
import com.sovworks.eds.fs.Path;
import com.sovworks.eds.locations.Location;
import com.sovworks.eds.locations.Openable;

public abstract class CreateContainerTaskFragmentBase extends CreateEDSLocationTaskFragment
{
    public static ContainerFormatInfo getContainerFormatByName(String name)
    {
        for (ContainerFormatInfo ci : EdsContainer.getSupportedFormats())
            if (ci.getFormatName().equals(name))
                return ci;
        return null;
    }

    public static final String ARG_CONTAINER_FORMAT = "com.sovworks.eds.android.CONTAINER_FORMAT";
    public static final String ARG_CIPHER_MODE_NAME = "com.sovworks.eds.android.CIPHER_MODE_NAME";
    public static final String ARG_HASHING_ALG = "com.sovworks.eds.android.HASHING_ALG";
    public static final String ARG_SIZE = "com.sovworks.eds.android.SIZE";
    public static final String ARG_FILL_FREE_SPACE = "com.sovworks.eds.android.FILL_FREE_SPACE";
    public static final String ARG_FILE_SYSTEM_TYPE = "com.sovworks.eds.android.FILE_SYSTEM_TYPE";
    public static final String ARG_HIDDEN_SIZE = "com.sovworks.eds.android.HIDDEN_SIZE";
    public static final String ARG_HIDDEN_PASSWORD = "com.sovworks.eds.android.HIDDEN_PASSWORD";
    public static final String ARG_HIDDEN_KEYFILES = "com.sovworks.eds.android.HIDDEN_KEYFILES";

    /**
     * Bytes a hidden volume can never have: 128 KiB of front headers plus the 256 KiB
     * reserved region it has to stop short of.
     *
     * Six 64 KiB slots, not four. Four is the number of header slots in the container, and it
     * is the wrong number here: the hidden data area ends 256 KiB before the end of the file
     * AND cannot start before the outer volume's own header region at 128 KiB. Whole
     * megabytes hide the difference, which is exactly why it is written down.
     */
    public static final long CONTAINER_HEADER_OVERHEAD = 6L * 64L * 1024L;

    @Override
    protected EDSLocationFormatter createFormatter()
    {
        return new ContainerFormatter();
    }

    @Override
    protected void initFormatter(TaskState state, EDSLocationFormatter formatter, SecureBuffer password) throws Exception
    {
        super.initFormatter(state, formatter, password);
        Bundle args = getArguments();
        ContainerFormatterBase cf = (ContainerFormatterBase)formatter;
        cf.setContainerFormat(getContainerFormatByName(args.getString(ARG_CONTAINER_FORMAT)));
        cf.setContainerSize(args.getInt(ARG_SIZE) * 1024L * 1024L);
        cf.setNumKDFIterations(args.getInt(Openable.PARAM_KDF_ITERATIONS, 0));
        cf.setKeyfiles(args.getStringArray(Openable.PARAM_KEYFILES));
        FileSystemInfo fst = args.getParcelable(ARG_FILE_SYSTEM_TYPE);
        if(fst!=null)
            cf.setFileSystemType(fst);
        String encAlgName = args.getString(ARG_CIPHER_NAME);
        String encModeName = args.getString(ARG_CIPHER_MODE_NAME);
        if (encAlgName != null && encModeName != null)
            cf.setEncryptionEngine(encAlgName, encModeName);
        String hashAlgName = args.getString(ARG_HASHING_ALG);
        if (hashAlgName != null)
            cf.setHashFunc(hashAlgName);
        cf.enableFreeSpaceRand(args.getBoolean(ARG_FILL_FREE_SPACE));
        applyHiddenVolumeArgs(args, cf);
    }

    /**
     * The hidden volume half of the settings, separated so it can be tested against a Bundle
     * without a fragment, an activity or a device.
     *
     * Every field here is silent when it goes missing: a hidden size that does not arrive
     * makes a container with no hidden volume, and nothing reports it. The user finds out
     * when the hidden passphrase opens nothing, which is also what a wrong passphrase looks
     * like.
     */
    public static void applyHiddenVolumeArgs(Bundle args, ContainerFormatterBase cf)
    {
        int hiddenSizeMb = args.getInt(ARG_HIDDEN_SIZE, 0);
        if(hiddenSizeMb <= 0)
            return;
        cf.setHiddenVolumeSize(hiddenSizeMb * 1024L * 1024L);
        cf.setHiddenVolumePassword((SecureBuffer) args.getParcelable(ARG_HIDDEN_PASSWORD));
        cf.setHiddenVolumeKeyfiles(args.getStringArray(ARG_HIDDEN_KEYFILES));
    }

    /**
     * Whether a hidden volume of {@code hiddenSizeMb} fits in a container of
     * {@code containerSizeMb}, with the headers both volumes need.
     *
     * The wizard asks this before the file is created. HiddenLayout.checkGeometry asks the
     * same question again in bytes at format time, because it is the last thing standing
     * between a bad size and a container whose hidden data area sits on top of the outer
     * volume's backup header.
     */
    public static boolean hiddenVolumeFits(int containerSizeMb, int hiddenSizeMb)
    {
        long container = containerSizeMb * 1024L * 1024L;
        long hidden = hiddenSizeMb * 1024L * 1024L;
        return hidden > 0 && hidden <= container - CONTAINER_HEADER_OVERHEAD;
    }

    @Override
    protected boolean checkParams(TaskState state, Location locationLocation) throws Exception
    {
        Bundle args = getArguments();
        Path path = locationLocation.getCurrentPath();
        if (path.exists() && path.isDirectory())
            throw new UserException(_context,
                    R.string.container_file_name_is_not_specified);
        if (args.getInt(ARG_SIZE) < 1)
            throw new UserException(getActivity(),
                    R.string.err_container_size_is_too_small);

        int hiddenSizeMb = args.getInt(ARG_HIDDEN_SIZE, 0);
        if (hiddenSizeMb > 0)
        {
            // Before the container file is touched. The formatter refuses too, but by then
            // the outer volume is written and the user has a container they did not ask for.
            if (!hiddenVolumeFits(args.getInt(ARG_SIZE), hiddenSizeMb))
                throw new UserException(getActivity(), R.string.err_hidden_volume_is_too_big);
            SecureBuffer hiddenPass = args.getParcelable(ARG_HIDDEN_PASSWORD);
            String[] hiddenKeyfiles = args.getStringArray(ARG_HIDDEN_KEYFILES);
            if ((hiddenPass == null || hiddenPass.length() == 0)
                    && (hiddenKeyfiles == null || hiddenKeyfiles.length == 0))
                throw new UserException(getActivity(),
                        R.string.err_hidden_volume_needs_password);
        }

        if (!getArguments().getBoolean(ARG_OVERWRITE, false))
        {
            if (path.exists()
                    && path.isFile()
                    && path.getFile().getSize() > 0)
            {
                state.setResult(RESULT_REQUEST_OVERWRITE);
                return false;
            }
        }
        return true;
    }

}
