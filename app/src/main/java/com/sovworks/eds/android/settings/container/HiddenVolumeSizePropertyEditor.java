package com.sovworks.eds.android.settings.container;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.locations.fragments.CreateContainerFragmentBase;
import com.sovworks.eds.android.locations.tasks.CreateContainerTaskFragmentBase;
import com.sovworks.eds.android.settings.IntPropertyEditor;

/**
 * How big the hidden volume is, in megabytes. Zero means the container has none.
 *
 * Zero by default on purpose. A hidden volume is not a better container, it is a different
 * bargain: the outer volume's filesystem does not know the hidden one is there, so writing
 * enough to the outer volume destroys it. Someone who has not chosen that trade should not
 * get it by default.
 */
public class HiddenVolumeSizePropertyEditor extends IntPropertyEditor
{
    public HiddenVolumeSizePropertyEditor(CreateContainerFragmentBase createContainerFragment)
    {
        super(createContainerFragment, R.string.hidden_volume_size, R.string.hidden_volume_size_desc,
                createContainerFragment.getTag());
    }

    @Override
    protected int loadValue()
    {
        return getHostFragment().getState().getInt(CreateContainerTaskFragmentBase.ARG_HIDDEN_SIZE, 0);
    }

    @Override
    protected void saveValue(int value)
    {
        getHostFragment().getState().putInt(CreateContainerTaskFragmentBase.ARG_HIDDEN_SIZE, value);
    }

    protected CreateContainerFragmentBase getHostFragment()
    {
        return (CreateContainerFragmentBase) getHost();
    }
}
