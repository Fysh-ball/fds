package com.sovworks.eds.android.settings.container;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.locations.tasks.CreateContainerTaskFragmentBase;
import com.sovworks.eds.android.settings.PropertiesHostWithStateBundle;

/** Keyfiles for the hidden volume, kept separate from the outer volume's. */
public class HiddenVolumeKeyfilesPropertyEditor extends KeyfilesPropertyEditor
{
    public HiddenVolumeKeyfilesPropertyEditor(PropertiesHostWithStateBundle hostFragment)
    {
        super(hostFragment,
                R.string.hidden_volume_keyfiles,
                R.string.hidden_volume_keyfiles_descr,
                CreateContainerTaskFragmentBase.ARG_HIDDEN_KEYFILES);
    }
}
