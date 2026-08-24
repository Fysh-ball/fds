package com.sovworks.eds.android.tasks;

import android.os.Bundle;

import com.sovworks.eds.android.helpers.Util;
import com.sovworks.eds.container.VolumeLayout;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.exceptions.ApplicationException;
import com.sovworks.eds.fs.File;
import com.sovworks.eds.fs.RandomAccessIO;
import com.sovworks.eds.locations.ContainerLocation;
import com.sovworks.eds.locations.LocationsManager;
import com.sovworks.eds.locations.Openable;
import com.sovworks.eds.truecrypt.Keyfiles;

import java.io.IOException;

public abstract class ChangeContainerPasswordTaskBase extends ChangeEDSLocationPasswordTask
{
    public static final String TAG = "com.sovworks.eds.android.tasks.ChangeContainerPasswordTask";
    //public static final String ARG_FIN_ACTIVITY = "fin_activity";

	@Override
	protected void changeLocationPassword() throws IOException, ApplicationException
    {
        ContainerLocation cont = (ContainerLocation)_location;
        setContainerPassword(cont);
        RandomAccessIO io = cont.getLocation().getCurrentPath().getFile().getRandomAccessIO(File.AccessMode.ReadWrite);
        try
        {
            VolumeLayout vl = cont.getEdsContainer().getVolumeLayout();
            vl.writeHeader(io);
        }
        finally
        {
            io.close();
        }
	}

	/**
     * The new header is derived from the new passphrase with the SAME keyfiles the container
     * is currently open with.
     *
     * Without this, changing the passphrase on a keyfile-protected container rewrites its
     * header from the raw new passphrase and quietly turns it into a passphrase-only
     * container. Nothing fails, nothing warns, and the user goes on believing their keyfiles
     * are still required while the container opens without them. That is a security downgrade
     * performed by an unrelated feature, which is the worst kind.
     *
     * The keyfiles come from the location rather than from the dialog on purpose: changing a
     * passphrase must not also change the keyfile set. Changing the SET is not supported yet,
     * and doing it by accident would be indistinguishable from doing it on purpose.
     */
    protected void setContainerPassword(ContainerLocation container) throws IOException
    {
        VolumeLayout vl = container.getEdsContainer().getVolumeLayout();
        Bundle args  = getArguments();
        SecureBuffer sb = Util.getPassword(args, LocationsManager.getLocationsManager(_context));
        byte[] pass = sb.getDataArray();
        byte[] mixed = Keyfiles.applyPaths(pass, container.getKeyfiles());
        // VolumeLayoutBase.setPassword RETAINS the array it is given rather than copying it,
        // and zeroes the previous one. So the array handed over must not be erased here: only
        // the intermediate is, and only when the keyfiles actually produced a new one.
        vl.setPassword(mixed);
        if(mixed != pass)
            SecureBuffer.eraseData(pass);
        sb.close();
        if(args.containsKey(Openable.PARAM_KDF_ITERATIONS))
            vl.setNumKDFIterations(args.getInt(Openable.PARAM_KDF_ITERATIONS));
    }
}
