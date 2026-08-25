package com.sovworks.eds.android.settings.container;

import android.app.Fragment;
import android.content.Intent;
import android.text.TextUtils;
import android.widget.Toast;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.filemanager.activities.FileManagerActivity;
import com.sovworks.eds.android.settings.PathPropertyEditor;
import com.sovworks.eds.android.settings.PropertiesHostWithStateBundle;
import com.sovworks.eds.locations.LocationsManager;
import com.sovworks.eds.locations.Openable;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * The keyfile picker on the container CREATION path.
 *
 * The open path does not use this: it has PasswordDialogBase, which asks for keyfiles in the
 * same dialog as the passphrase. Creation is a wizard of properties, so keyfiles are one more
 * property, gated by ContainerFormatPropertyEditorBase on hasKeyfilesSupport() exactly the way
 * the PIM field is gated on hasCustomKDFIterationsSupport().
 *
 * A container created with keyfiles cannot be opened without them, and there is no recovery:
 * the pool is folded into the passphrase before the KDF runs, so a lost keyfile is a lost
 * container in the same way a lost passphrase is.
 */
public class KeyfilesPropertyEditor extends PathPropertyEditor
{
    public KeyfilesPropertyEditor(PropertiesHostWithStateBundle hostFragment)
    {
        this(hostFragment, R.string.keyfiles, R.string.keyfiles_descr, Openable.PARAM_KEYFILES);
    }

    /**
     * The same picker against a different key in the state bundle.
     *
     * A hidden volume needs keyfiles of its own, for the reason it needs a passphrase of its
     * own: anything it shares with the outer volume is something the outer credentials open.
     */
    protected KeyfilesPropertyEditor(PropertiesHostWithStateBundle hostFragment,
            int titleResId, int descResId, String stateKey)
    {
        super(hostFragment, titleResId, descResId, ((Fragment) hostFragment).getTag());
        _stateKey = stateKey;
    }

    private final String _stateKey;

    @Override
    public PropertiesHostWithStateBundle getHost()
    {
        return (PropertiesHostWithStateBundle) super.getHost();
    }

    @Override
    protected String loadText()
    {
        String[] kf = getHost().getState().getStringArray(_stateKey);
        return kf == null || kf.length == 0 ? "" : TextUtils.join("\n", kf);
    }

    @Override
    protected void saveText(String text)
    {
        getHost().getState().putStringArray(_stateKey, split(text));
    }

    /**
     * Device files only, and multi-select, which is the difference from the base editor.
     *
     * allowBrowseContainer is false for the same reason it is false in PasswordDialogBase: a
     * path inside another container is only resolvable together with that container's own
     * location and passphrase, so a selection made there could not be re-read at open time.
     */
    @Override
    protected Intent getSelectPathIntent() throws IOException
    {
        return FileManagerActivity.getSelectPathIntent(
                getHost().getContext(),
                null,
                true,   // allowMultiSelect
                true,   // allowFileSelect
                false,  // allowDirSelect
                false,  // allowCreateNew
                true,   // allowBrowseDevice
                false); // allowBrowseContainer
    }

    /**
     * The base editor takes result.getData(), which is one URI. Keyfiles come back as the
     * PARAM_PATHS list instead, because the picker was opened in multi-select mode and
     * getData() then carries the containing FOLDER, not the files.
     */
    @Override
    protected void onPathSelected(Intent result)
    {
        ArrayList<String> paths = result.getStringArrayListExtra(LocationsManager.PARAM_PATHS);
        if(paths == null)
            paths = new ArrayList<>();
        // Paths are joined with newlines to live in a text property, so a path that itself
        // contains one would come back as two paths that do not exist. Legal on ext4 and
        // vanishingly rare, but a silently mangled keyfile list produces a container that
        // cannot be reopened and says only "wrong password", so it is refused out loud.
        List<String> bad = new ArrayList<>();
        List<String> good = new ArrayList<>();
        for(String p: paths)
        {
            if(p == null || p.isEmpty())
                continue;
            if(p.indexOf('\n') >= 0 || p.indexOf('\r') >= 0)
                bad.add(p);
            else
                good.add(p);
        }
        if(!bad.isEmpty())
            Toast.makeText(getHost().getContext(),
                    getHost().getContext().getString(R.string.keyfiles_bad_path, bad.size()),
                    Toast.LENGTH_LONG).show();
        onTextChanged(TextUtils.join("\n", good));
    }

    private static String[] split(String text)
    {
        if(text == null)
            return new String[0];
        List<String> res = new ArrayList<>();
        for(String s: text.split("\n"))
        {
            s = s.trim();
            if(!s.isEmpty())
                res.add(s);
        }
        return res.toArray(new String[0]);
    }
}
