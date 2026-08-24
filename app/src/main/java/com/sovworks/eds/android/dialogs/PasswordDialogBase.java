package com.sovworks.eds.android.dialogs;

import android.app.Activity;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.Bundle;
import android.text.Editable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.filemanager.activities.FileManagerActivity;
import com.sovworks.eds.android.helpers.Util;
import com.sovworks.eds.android.settings.activities.OpeningOptionsActivity;
import com.sovworks.eds.android.views.EditSB;
import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.crypto.SecureBuffer;
import com.sovworks.eds.locations.ContainerLocation;
import com.sovworks.eds.locations.LocationsManager;
import com.sovworks.eds.locations.Openable;
import com.trello.rxlifecycle3.components.RxDialogFragment;

import java.util.ArrayList;

import static android.view.ViewGroup.LayoutParams.WRAP_CONTENT;

public abstract class PasswordDialogBase extends RxDialogFragment
{
    public static final String TAG = "com.sovworks.eds.android.dialogs.PasswordDialog";

    public static final String ARG_LABEL = "com.sovworks.eds.android.LABEL";
    public static final String ARG_VERIFY_PASSWORD = "com.sovworks.eds.android.VERIFY_PASSWORD";
    public static final String ARG_HAS_PASSWORD = "com.sovworks.eds.android.HAS_PASSWORD";
    public static final String ARG_RECEIVER_FRAGMENT_TAG = "com.sovworks.eds.android.RECEIVER_FRAGMENT_TAG";

    public interface PasswordReceiver
    {
        void onPasswordEntered(PasswordDialog dlg);
        void onPasswordNotEntered(PasswordDialog dlg);
    }

    @Override
    public void onCreate(Bundle savedInstanceState)
    {
        super.onCreate(savedInstanceState);

        Util.setDialogStyle(this);
        _location = (Openable) LocationsManager.
                getLocationsManager(getActivity()).
                getFromBundle(getArguments(), null);
        _options = savedInstanceState == null ? getArguments() : savedInstanceState;
    }

    @Override
    public View onCreateView (LayoutInflater inflater, ViewGroup container, Bundle savedInstanceState)
    {
        View v = inflater.inflate(R.layout.password_dialog, container);
        // Restored before the button is bound below. A rotation with the picker's result
        // already in hand would otherwise silently drop the selection, and the resulting
        // open fails as "wrong password" against a passphrase the user typed correctly.
        if(savedInstanceState != null && savedInstanceState.containsKey(STATE_KEYFILES))
            _keyfiles = savedInstanceState.getStringArrayList(STATE_KEYFILES);
        _labelTextView = v.findViewById(R.id.label);
        if (_labelTextView != null)
        {
            String label = loadLabel();
            if (label != null)
            {
                _labelTextView.setText(label);
                _labelTextView.setVisibility(View.VISIBLE);
            } else
                _labelTextView.setVisibility(View.GONE);
        }
        _passwordEditText = v.findViewById(R.id.password_et);
        _repeatPasswordEditText = v.findViewById(R.id.repeat_password_et);

        if(_passwordEditText != null)
        {
            if (hasPassword())
            {
                _passwordResult = SecureBuffer.reserveChars(50);
                _passwordEditText.setVisibility(View.VISIBLE);
                _passwordEditText.setSecureBuffer(_passwordResult);
            }
            else
            {
                _passwordResult = null;
                _passwordEditText.setVisibility(View.GONE);
            }
        }
        else
            _passwordResult = null;

        if (_repeatPasswordEditText != null)
        {
            if(hasPassword() && isPasswordVerificationRequired())
            {
                _repeatPasswordSB = SecureBuffer.reserveChars(50);
                _repeatPasswordEditText.setVisibility(View.VISIBLE);
                _repeatPasswordEditText.setSecureBuffer(_repeatPasswordSB);
            }
            else
            {
                _repeatPasswordSB = null;
                _repeatPasswordEditText.setVisibility(View.GONE);
            }
        }
        else
            _repeatPasswordSB = null;

        _protectionPasswordEditText = v.findViewById(R.id.protection_password_et);
        if(_protectionPasswordEditText != null && hasHiddenVolumeProtection())
        {
            _protectionPasswordSB = SecureBuffer.reserveChars(50);
            _protectionPasswordEditText.setVisibility(View.VISIBLE);
            _protectionPasswordEditText.setSecureBuffer(_protectionPasswordSB);
        }
        else
        {
            _protectionPasswordSB = null;
            if(_protectionPasswordEditText != null)
                _protectionPasswordEditText.setVisibility(View.GONE);
        }

        _keyfilesButton = v.findViewById(R.id.keyfiles_btn);
        if(_keyfilesButton != null && hasKeyfilesSupport())
        {
            _keyfilesButton.setVisibility(View.VISIBLE);
            _keyfilesButton.setOnClickListener(view -> selectKeyfiles());
            updateKeyfilesButton();
        }
        else if(_keyfilesButton != null)
            _keyfilesButton.setVisibility(View.GONE);

        View passwordLayout = v.findViewById(R.id.password_layout);
        if(passwordLayout!=null)
        {
            if(hasPassword())
            {
                passwordLayout.setVisibility(View.VISIBLE);
                _passwordEditText.requestFocus();
                /*lifecycle().
                        filter(event -> event == FragmentEvent.RESUME).
                        subscribe(event -> {
                            final InputMethodManager imm = (InputMethodManager) _passwordEditText.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
                            if(imm != null)
                                imm.showSoftInput(_passwordEditText, InputMethodManager.SHOW_FORCED);
                            //_passwordEditText.requestFocus();
                        });*/
            }
            else
                passwordLayout.setVisibility(hasPassword() ? View.VISIBLE : View.GONE);
        }

        Button b = v.findViewById(android.R.id.button1);
        if(b!=null)
            b.setOnClickListener(view -> confirm());

        ImageButton ib = v.findViewById(R.id.toggle_show_pass);
        if(ib!=null)
        {
            ib.setOnClickListener(v12 -> toggleShowPassword((ImageButton) v12));
        }

        ib = v.findViewById(R.id.settings);
        if(ib!=null)
        {
            if(_location == null)
                ib.setVisibility(View.GONE);
            ib.setOnClickListener(v1 -> openOptions());
        }
        return v;
    }



    @Override
    public void onDestroyView()
    {
        super.onDestroyView();
        if(_passwordResult != null)
        {
            _passwordResult.close();
            _passwordResult = null;
        }
        if(_repeatPasswordSB != null)
        {
            _repeatPasswordSB.close();
            _repeatPasswordSB = null;
        }
        if(_protectionPasswordSB != null)
        {
            _protectionPasswordSB.close();
            _protectionPasswordSB = null;
        }
    }

    @Override
    public void onResume()
    {
        super.onResume();
        setWidthHeight();
    }

    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data)
    {
        switch(requestCode)
        {
            case REQUEST_OPTIONS:
                if (resultCode == Activity.RESULT_OK)
                    _options = data.getExtras();
                break;
            case REQUEST_KEYFILES:
                if (resultCode == Activity.RESULT_OK && data != null)
                    onKeyfilesSelected(data);
                break;
            default:
                super.onActivityResult(requestCode, resultCode, data);
        }
    }

    public char[] getPassword()
    {
        if(hasPassword() && _passwordEditText!=null)
        {
            Editable pwd = _passwordEditText.getText();
            char[] res = new char[pwd.length()];
            pwd.getChars(0, res.length, res, 0);
            return res;
        }
        return null;
    }

    /**
     * The hidden volume's passphrase, or null if the field is not shown. An EMPTY array is
     * returned when the field is shown and left blank, and that is not the same thing: null
     * means "this dialog never offered protection", empty means "the user declined it this
     * time", and the second has to reach the location so a value from a previous attempt is
     * cleared rather than reused.
     */
    public char[] getProtectionPassword()
    {
        if(!hasHiddenVolumeProtection() || _protectionPasswordEditText == null)
            return null;
        Editable pwd = _protectionPasswordEditText.getText();
        char[] res = new char[pwd.length()];
        pwd.getChars(0, res.length, res, 0);
        return res;
    }

    /**
     * The keyfiles the user picked, or null if the field is not shown.
     *
     * Null and empty mean different things here for the same reason they do in
     * getProtectionPassword(): null is "this dialog never offered keyfiles", empty is "the
     * user cleared a selection they made on a previous attempt", and the second has to reach
     * the location or the old list keeps being folded into the passphrase.
     */
    public String[] getKeyfiles()
    {
        if(!hasKeyfilesSupport())
            return null;
        return _keyfiles == null ? new String[0] : _keyfiles.toArray(new String[0]);
    }

    /**
     * Whether this container's format mixes keyfiles into the passphrase.
     *
     * Same shape as hasHiddenVolumeProtection() and same reason: keyfiles are a property of
     * the FORMAT. TrueCrypt and VeraCrypt fold a keyfile pool into the passphrase before the
     * KDF; LUKS does not, it uses a key file as key material outright, which is a different
     * feature wearing the same word. Offering the field where it cannot mean anything would
     * invite the user to pick a file and then refuse the mount.
     */
    protected boolean hasKeyfilesSupport()
    {
        // isPasswordVerificationRequired() is the CREATE path, and it is excluded for a
        // reason that has nothing to do with whether keyfiles make sense there: they do.
        // Creation collects them through KeyfilesPropertyEditor in the wizard instead, and
        // CreateContainerFragmentBase.onPasswordEntered forwards only the passphrase. A
        // keyfile button shown here on that path would be read by nobody, which is the exact
        // failure this whole feature exists to avoid.
        if(!hasPassword() || isPasswordVerificationRequired()
                || !(_location instanceof ContainerLocation))
            return false;
        for(ContainerFormatInfo cfi: ((ContainerLocation) _location).getSupportedFormats())
            if(cfi != null && cfi.hasKeyfilesSupport())
                return true;
        return false;
    }

    /**
     * Device files only: allowBrowseContainer is false.
     *
     * A keyfile has to be readable by path at open time, and a path inside another container
     * is only meaningful together with that container's own location and passphrase. Letting
     * one be picked here would produce a selection that cannot be resolved later, which
     * arrives as "wrong password" against a passphrase that was right.
     */
    protected void selectKeyfiles()
    {
        try
        {
            startActivityForResult(
                    FileManagerActivity.getSelectPathIntent(
                            getActivity(),
                            null,
                            true,   // allowMultiSelect: VeraCrypt mixes any number of them
                            true,   // allowFileSelect
                            false,  // allowDirSelect
                            false,  // allowCreateNew
                            true,   // allowBrowseDevice
                            false), // allowBrowseContainer: see above
                    REQUEST_KEYFILES);
        }
        catch(Exception e)
        {
            com.sovworks.eds.android.Logger.showAndLog(getActivity(), e);
        }
    }

    protected void onKeyfilesSelected(Intent data)
    {
        ArrayList<String> paths = data.getStringArrayListExtra(LocationsManager.PARAM_PATHS);
        // An OK result with no paths is the user backing out of the picker with nothing
        // selected. Treated as a clear rather than ignored, so there is a way to undo a
        // selection without dismissing the whole dialog.
        _keyfiles = paths == null ? new ArrayList<>() : paths;
        updateKeyfilesButton();
    }

    protected void updateKeyfilesButton()
    {
        if(_keyfilesButton == null)
            return;
        int n = _keyfiles == null ? 0 : _keyfiles.size();
        // The button's own context, not Fragment.getString. getString() goes through
        // getResources(), which throws IllegalStateException the moment the fragment is not
        // attached to an activity, and this runs from onCreateView where the view exists
        // before attachment is guaranteed for every host. A View always has a Context, and
        // it is the inflater's, so the strings resolve identically.
        android.content.Context ctx = _keyfilesButton.getContext();
        _keyfilesButton.setText(n == 0
                ? ctx.getString(R.string.keyfiles_none)
                : ctx.getString(R.string.keyfiles_selected, n));
    }

    /**
     * Offered only when opening an existing container.
     *
     * Not while creating one: isPasswordVerificationRequired() is the create path, and there
     * is nothing hidden inside a container that does not exist yet. Not for anything that is
     * not a container either, because nothing else can hold a second volume.
     */
    protected boolean hasHiddenVolumeProtection()
    {
        if(!hasPassword() || isPasswordVerificationRequired()
                || !(_location instanceof ContainerLocation))
            return false;
        // Hidden volumes are a property of the container FORMAT, and LUKS has none. Asking
        // for a second passphrase that cannot mean anything invites the user to type one and
        // then refuses the mount, which reads as the app being broken. This is not a secret
        // being leaked by the UI: which formats support hidden volumes is public.
        for(ContainerFormatInfo cfi: ((ContainerLocation) _location).getSupportedFormats())
            if(cfi != null && cfi.hasHiddenContainerSupport())
                return true;
        return false;
    }

    @Override
    public void onSaveInstanceState(Bundle outState)
    {
        super.onSaveInstanceState(outState);
        if(_options!=null)
            outState.putAll(_options);
        if(_keyfiles != null)
            outState.putStringArrayList(STATE_KEYFILES, _keyfiles);
    }

    public boolean hasPassword()
    {
        Bundle args = getArguments();
        return args!=null && args.getBoolean(ARG_HAS_PASSWORD, _location!=null && _location.hasPassword());
    }

    public Bundle getOptions()
    {
        return _options;
    }

    protected static final int REQUEST_OPTIONS = 1;
    // Distinct from REQUEST_OPTIONS because onActivityResult switches on the code and
    // reusing 1 would feed a picker result into _options.
    protected static final int REQUEST_KEYFILES = 2;
    private static final String STATE_KEYFILES = "com.sovworks.eds.android.STATE_KEYFILES";
    protected TextView _labelTextView;
    protected EditSB _passwordEditText,_repeatPasswordEditText,_protectionPasswordEditText;
    protected Openable _location;
    protected Bundle _options;
    protected Button _keyfilesButton;
    protected ArrayList<String> _keyfiles;

    protected SecureBuffer _passwordResult, _repeatPasswordSB, _protectionPasswordSB;

    protected void setWidthHeight()
    {
        Window w = getDialog().getWindow();
        if(w!=null)
            w.setLayout(calcWidth(), calcHeight());
    }

    protected int calcWidth()
    {
        return getResources().getDimensionPixelSize(R.dimen.password_dialog_width);
    }

    protected int calcHeight()
    {
        return WRAP_CONTENT;
        /*int height = getResources().getDimensionPixelSize(R.dimen.password_dialog_height);
        if(isPasswordVerificationRequired())
            height += 80;
        return height;*/
    }

    protected String loadLabel()
    {
        Bundle args = getArguments();
        return args != null ? args.getString(ARG_LABEL) : null;
    }

    protected boolean isPasswordVerificationRequired()
    {
        Bundle args = getArguments();
        return args!=null && args.getBoolean(ARG_VERIFY_PASSWORD, false);
    }

    /**
     * The protection field is toggled with the other two.
     *
     * It was left out when the field was added, and the result was a button that reveals one
     * passphrase and not the other, on a dialog where the two are typed one under the other.
     * That is not a cosmetic inconsistency: the reason to reveal a passphrase at all is to
     * check a long one for a typo, and a typo in the protection passphrase does not report
     * itself as a typo. It refuses the mount with the same message a container holding no
     * hidden volume gives, which is deliberate and is exactly why the user cannot tell the
     * two apart by trying again.
     */
    protected void toggleShowPassword(ImageButton b)
    {
        int inputType = _passwordEditText.getInputType();
        if ((inputType & EditorInfo.TYPE_MASK_VARIATION) == EditorInfo.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        {
            setInputTypeOnAll(EditorInfo.TYPE_CLASS_TEXT | EditorInfo.TYPE_TEXT_VARIATION_PASSWORD);
            b.setImageResource(R.drawable.ic_show_pass);
        } else
        {
            setInputTypeOnAll(EditorInfo.TYPE_CLASS_TEXT | EditorInfo.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
            b.setImageResource(R.drawable.ic_hide_pass);
        }
    }

    private void setInputTypeOnAll(int inputType)
    {
        _passwordEditText.setInputType(inputType);
        if (_repeatPasswordEditText != null)
            _repeatPasswordEditText.setInputType(inputType);
        if (_protectionPasswordEditText != null)
            _protectionPasswordEditText.setInputType(inputType);
    }

    protected void openOptions()
    {
        Intent i = new Intent(getActivity(), OpeningOptionsActivity.class);
        if(_location!=null)
            LocationsManager.storePathsInIntent(i, _location, null);
        i.putExtras(_options);
        startActivityForResult(i, REQUEST_OPTIONS);
    }

    protected PasswordReceiver getResultReceiver()
    {
        Bundle args = getArguments();
        String recTag = args!=null ? args.getString(ARG_RECEIVER_FRAGMENT_TAG) : null;
        return recTag != null ? (PasswordReceiver) getFragmentManager().findFragmentByTag(recTag) : null;
    }

    protected boolean checkInput()
    {
        if(hasPassword() && isPasswordVerificationRequired())
        {
            if(!checkPasswordsMatch())
            {
                Toast.makeText(getActivity(), R.string.password_does_not_match, Toast.LENGTH_LONG).show();
                return false;
            }
        }
        return true;
    }

    protected void confirm()
    {
        if(!checkInput())
            return;

        onPasswordEntered();
        dismiss();
    }

    protected boolean checkPasswordsMatch()
    {
        return _passwordEditText.getText().equals(_repeatPasswordEditText.getText());
    }

    protected void onPasswordEntered()
    {
        PasswordReceiver r = getResultReceiver();
        if(r!=null)
            r.onPasswordEntered((PasswordDialog) this);
        else
        {
            Activity act = getActivity();
            if(act instanceof PasswordReceiver)
                ((PasswordReceiver)act).onPasswordEntered((PasswordDialog) this);
        }
    }

    @Override
    public void onCancel(DialogInterface dialog)
    {
        onPasswordNotEntered();
    }

    protected void onPasswordNotEntered()
    {
        PasswordReceiver r = getResultReceiver();
        if(r!=null)
            r.onPasswordNotEntered((PasswordDialog) this);
        else
        {
            Activity act = getActivity();
            if(act instanceof PasswordReceiver)
                ((PasswordReceiver)act).onPasswordNotEntered((PasswordDialog) this);
        }
    }
}
