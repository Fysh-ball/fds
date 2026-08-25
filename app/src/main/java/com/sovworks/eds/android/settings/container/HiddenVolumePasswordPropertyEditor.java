package com.sovworks.eds.android.settings.container;

import android.os.Bundle;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.dialogs.PasswordDialog;
import com.sovworks.eds.android.locations.fragments.CreateEDSLocationFragment;
import com.sovworks.eds.android.locations.tasks.CreateContainerTaskFragmentBase;
import com.sovworks.eds.android.settings.ButtonPropertyEditor;
import com.sovworks.eds.android.settings.PropertyEditor;
import com.sovworks.eds.crypto.SecureBuffer;

/**
 * The hidden volume's own passphrase.
 *
 * It has to be its own. A hidden volume that shared the outer volume's credentials would open
 * whenever the outer one does, which is the single thing the construction exists to prevent:
 * under coercion you hand over the outer passphrase, and what it opens must be all it opens.
 * The formatter refuses to create one without this, rather than falling back.
 *
 * The dialog routes its result back by property id, so this and the outer password editor
 * coexist without either knowing about the other.
 */
public class HiddenVolumePasswordPropertyEditor extends ButtonPropertyEditor
        implements PasswordDialog.PasswordReceiver
{
    public HiddenVolumePasswordPropertyEditor(CreateEDSLocationFragment createEDSLocationFragment)
    {
        super(createEDSLocationFragment, R.string.hidden_volume_password, 0, R.string.change);
    }

    @Override
    public void onPasswordEntered(PasswordDialog dlg)
    {
        getHostFragment().getState().putParcelable(
                CreateContainerTaskFragmentBase.ARG_HIDDEN_PASSWORD,
                new SecureBuffer(dlg.getPassword()));
    }

    @Override
    public void onPasswordNotEntered(PasswordDialog dlg){}

    @Override
    protected void onButtonClick()
    {
        Bundle args = new Bundle();
        args.putBoolean(PasswordDialog.ARG_HAS_PASSWORD, true);
        args.putBoolean(PasswordDialog.ARG_VERIFY_PASSWORD, true);
        args.putInt(PropertyEditor.ARG_PROPERTY_ID, getId());
        args.putString(PasswordDialog.ARG_RECEIVER_FRAGMENT_TAG, getHostFragment().getTag());
        PasswordDialog pd = new PasswordDialog();
        pd.setArguments(args);
        pd.show(getHost().getFragmentManager(), PasswordDialog.TAG);
    }

    CreateEDSLocationFragment getHostFragment()
    {
        return (CreateEDSLocationFragment)getHost();
    }
}
