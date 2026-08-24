package com.sovworks.eds.android.locations.opener.fragments;

import android.os.Bundle;

import com.sovworks.eds.android.dialogs.PasswordDialog;
import com.sovworks.eds.android.dialogs.PasswordDialogBase;
import com.sovworks.eds.android.errors.WrongPasswordOrBadContainerException;
import com.sovworks.eds.android.fragments.TaskFragment;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.exceptions.WrongPasswordException;
import com.sovworks.eds.locations.Location;
import com.sovworks.eds.locations.LocationsManager;
import com.sovworks.eds.locations.ContainerLocation;
import com.sovworks.eds.locations.Openable;

public class LocationOpenerFragmentCommon extends LocationOpenerBaseFragment implements PasswordDialog.PasswordReceiver
{


    public static class OpenLocationTaskFragment extends LocationOpenerBaseFragment.OpenLocationTaskFragment
    {

        @Override
        protected void procLocation(TaskState state, Location location, Bundle param) throws Exception
        {
            try
            {
                openLocation((Openable) location, param);
                regLocation((Openable)location);
            }
            catch(WrongPasswordException e)
            {
                throw new WrongPasswordOrBadContainerException(_context);
            }
            super.procLocation(state, location, param);
        }

        protected void openLocation(Openable location, Bundle param) throws Exception
        {
            if(location.isOpen())
                return;

            location.setOpeningProgressReporter(_openingProgressReporter);

            if(param.containsKey(Openable.PARAM_PASSWORD))
                location.setPassword(param.getParcelable(Openable.PARAM_PASSWORD));
            // Containers only. Nothing else can hold a second volume, so nothing else has a
            // second passphrase to be given, and an instanceof here keeps the concept off
            // every other Openable rather than adding a method they would all answer no to.
            if(location instanceof ContainerLocation && param.containsKey(Openable.PARAM_PROTECTION_PASSWORD))
                ((ContainerLocation) location).setHiddenVolumeProtectionPassword(
                        param.getParcelable(Openable.PARAM_PROTECTION_PASSWORD));
            // Containers only, same reason as the protection passphrase above: nothing else
            // has a KDF to fold a keyfile pool into.
            if(location instanceof ContainerLocation && param.containsKey(Openable.PARAM_KEYFILES))
                ((ContainerLocation) location).setKeyfiles(
                        param.getStringArray(Openable.PARAM_KEYFILES));
            if(param.containsKey(Openable.PARAM_KDF_ITERATIONS))
                location.setNumKDFIterations(param.getInt(Openable.PARAM_KDF_ITERATIONS));

            location.open();

        }

        protected void regLocation(Openable location)
        {
            _locationsManager.regOpenedLocation(location);
        }
    }

    @Override
    public void onPasswordEntered(PasswordDialog dlg)
    {
        usePassword(getPasswordDialogResultBundle(dlg));
    }

    @Override
    public void onPasswordNotEntered(PasswordDialog dlg)
    {
        finishOpener(false, getTargetLocation());
    }

    @Override
	protected TaskFragment getOpenLocationTask()
	{
		return new OpenLocationTaskFragment();
	}

    protected Bundle getAskPasswordArgs()
    {
        Bundle args = new Bundle();
        args.putString(PasswordDialogBase.ARG_RECEIVER_FRAGMENT_TAG, getTag());
        Openable loc = getTargetLocation();
        LocationsManager.storePathsInBundle(args, loc, null);
        return args;
    }

    @Override
    protected Openable getTargetLocation()
    {
        return (Openable)super.getTargetLocation();
    }

    @Override
    protected void openLocation()
    {
        Openable ol = getTargetLocation();
        Bundle defaultArgs = getArguments();
        if(defaultArgs == null)
            defaultArgs = new Bundle();
        if(ol.isOpen())
            super.openLocation();
        else if (needPasswordDialog(ol, defaultArgs))
            askPassword();
        else
            startOpeningTask(initOpenLocationTaskParams(getTargetLocation()));
    }

    @Override
    protected Bundle initOpenLocationTaskParams(Location location)
    {
        Bundle args = super.initOpenLocationTaskParams(location);
        Bundle defaultArgs = getArguments();
        if(defaultArgs != null)
        {
            if(defaultArgs.containsKey(Openable.PARAM_PASSWORD)
                    && !args.containsKey(Openable.PARAM_PASSWORD))
            {
                String val = defaultArgs.getString(Openable.PARAM_PASSWORD);
                if(val!=null)
                    args.putParcelable(
                            Openable.PARAM_PASSWORD,
                            new SecureBuffer(val.toCharArray())
                    );
            }
            if(defaultArgs.containsKey(Openable.PARAM_KDF_ITERATIONS)
                    && !args.containsKey(Openable.PARAM_KDF_ITERATIONS))
                args.putInt(Openable.PARAM_KDF_ITERATIONS, args.getInt(Openable.PARAM_KDF_ITERATIONS));
        }
        return args;
    }

    protected void usePassword(Bundle passwordDialogResultBundle)
	{
        Bundle args = initOpenLocationTaskParams(getTargetLocation());
        updateOpenLocationTaskParams(args, passwordDialogResultBundle);
		startOpeningTask(args);
	}

	protected void updateOpenLocationTaskParams(Bundle args, Bundle passwordDialogResultBundle)
    {
        if(passwordDialogResultBundle.containsKey(Openable.PARAM_PASSWORD))
        {
            SecureBuffer sb = passwordDialogResultBundle.getParcelable(Openable.PARAM_PASSWORD);
            if(sb!=null && (sb.length() > 0 || !args.containsKey(Openable.PARAM_PASSWORD)))
                args.putParcelable(Openable.PARAM_PASSWORD, sb);
        }
        if(passwordDialogResultBundle.containsKey(Openable.PARAM_PROTECTION_PASSWORD))
        {
            SecureBuffer sb = passwordDialogResultBundle.getParcelable(Openable.PARAM_PROTECTION_PASSWORD);
            // Copied across even when empty, unlike the passphrase above. An empty one is the
            // user clearing a field they filled in on a previous attempt, and dropping it
            // would silently keep protecting with the old value.
            if(sb != null)
                args.putParcelable(Openable.PARAM_PROTECTION_PASSWORD, sb);
        }
        if(passwordDialogResultBundle.containsKey(Openable.PARAM_KEYFILES))
        {
            // Copied even when empty, like the protection passphrase and unlike the
            // passphrase itself. An empty array is the user clearing a selection, and
            // dropping it would keep folding the old keyfiles into the next attempt.
            String[] kf = passwordDialogResultBundle.getStringArray(Openable.PARAM_KEYFILES);
            if(kf != null)
                args.putStringArray(Openable.PARAM_KEYFILES, kf);
        }
        if(passwordDialogResultBundle.containsKey(Openable.PARAM_KDF_ITERATIONS))
            args.putInt(Openable.PARAM_KDF_ITERATIONS, passwordDialogResultBundle.getInt(Openable.PARAM_KDF_ITERATIONS));
    }

	protected void askPassword()
    {
        PasswordDialog pd = new PasswordDialog();
        pd.setArguments(getAskPasswordArgs());
        pd.show(getFragmentManager(), PasswordDialog.TAG);
    }

    protected boolean needPasswordDialog(Openable ol, Bundle defaultArgs)
    {
        if(defaultArgs == null)
            defaultArgs = new Bundle();
        return (ol.requirePassword() && !defaultArgs.containsKey(Openable.PARAM_PASSWORD)) ||
                (ol.requireCustomKDFIterations() && !defaultArgs.containsKey(Openable.PARAM_KDF_ITERATIONS));
    }

    protected Bundle getPasswordDialogResultBundle(PasswordDialog pd)
    {
        Bundle res = new Bundle();
        res.putAll(pd.getOptions());
        res.putParcelable(Openable.PARAM_PASSWORD, new SecureBuffer(pd.getPassword()));
        char[] prot = pd.getProtectionPassword();
        if(prot != null)
            res.putParcelable(Openable.PARAM_PROTECTION_PASSWORD, new SecureBuffer(prot));
        String[] kf = pd.getKeyfiles();
        if(kf != null)
            res.putStringArray(Openable.PARAM_KEYFILES, kf);
        return res;
    }
}
