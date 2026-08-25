package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.res.Resources;
import android.net.Uri;
import android.view.ContextThemeWrapper;
import android.view.LayoutInflater;
import android.view.View;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.android.R;
import com.sovworks.eds.android.locations.fragments.CreateContainerFragment;
import com.sovworks.eds.android.locations.fragments.CreateEDSLocationFragment;
import com.sovworks.eds.android.locations.tasks.CreateContainerTaskFragmentBase;
import com.sovworks.eds.android.settings.IntPropertyEditor;
import com.sovworks.eds.android.settings.PropertyEditor;
import com.sovworks.eds.android.settings.encfs.DataCodecPropertyEditor;
import com.sovworks.eds.android.settings.views.PropertiesView;
import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.EDSLocationFormatter;
import com.sovworks.eds.container.EdsContainer;

import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * The container creation wizard: which fields it offers, for which format.
 *
 * README lists "no test drives the wizard UI" as an open M3 gap, and this closes it. The
 * gap matters because the wizard is where the hidden volume is chosen, and the choice is
 * expressed entirely by whether three fields are on the screen. Everything downstream of
 * that choice is measured already: HiddenCreateTest builds the container, HiddenGeometryTest
 * checks the layout, HiddenVolumeProtectionTest and OuterVolumeProtectionTest cover
 * protection, PasswordDialogProtectionTest covers the unlock dialog. All of them start from
 * arguments already in the bundle. Nothing measured whether the screen that puts them there
 * ever offers them, or offers them for a format that cannot honour them.
 *
 * Both directions are a real defect and neither one crashes:
 *
 *   offered where unsupported - the user fills in a hidden volume size and passphrase for a
 *   LUKS container, the formatter drops both, and what gets created is a plain container
 *   the user believes has a hidden volume inside it. Under coercion that is the whole
 *   feature failing silently, in the one situation it exists for.
 *
 *   not offered where supported - the hidden volume is simply unreachable from the app, and
 *   every test above still passes because they never go through this screen.
 *
 * Like PasswordDialogProtectionTest this is deliberately NOT an interactive UI test, for
 * the reason documented there: driving the accessibility tree on a loaded emulator measures
 * the host. onCreateView is the production seam that builds the property list and runs the
 * format editor's load, so calling it directly runs the real decision in process.
 *
 * No container is created and no KDF runs. ARG_LOCATION is set to a path under the cache
 * directory that nothing here opens; it is set only because showCreateNewLocationProperties
 * reaches for the activity to invalidate its options menu when the path is still empty.
 */
@RunWith(AndroidJUnit4.class)
public class CreateContainerWizardTest
{
    /**
     * The real wizard fragment with the one thing a detached fragment cannot supply handed
     * to it directly.
     *
     * getContext() is the only context the property editors ever see: PropertyEditorBase
     * pulls the layout inflater out of getHost().getContext(). On a fragment that was never
     * attached that is null, which is an artefact of not launching an activity rather than
     * anything about the decision under test. It has to be the app's own theme, not a plain
     * application context, for the same reason PasswordDialogProtectionTest wraps one: the
     * property row layouts read attributes only Theme.EDS defines.
     *
     * Nothing else is overridden. createProperties, showCreateNewLocationProperties and the
     * format editor's loadValue all run unmodified.
     */
    public static class ProbeFragment extends CreateContainerFragment
    {
        @Override
        public Context getContext()
        {
            return sThemed;
        }
    }

    @BeforeClass
    public static void buildContext()
    {
        sCtx = InstrumentationRegistry.getInstrumentation().getTargetContext();
        sThemed = new ContextThemeWrapper(sCtx, R.style.Theme_EDS);
        // A path, not a file. Nothing in this class opens it or creates it.
        sPath = new File(sCtx.getCacheDir(), "wizard_probe.eds").getAbsolutePath();
    }

    /**
     * The emptiness control, and it is not optional here.
     *
     * Four of the arms below assert that a field is ABSENT. A fragment that threw early, or
     * built no properties at all, would satisfy every one of them: absence is what a broken
     * wizard and a correct LUKS wizard look like from the outside. This arm is what makes
     * the difference between those two visible, so it has to fail when the list is empty.
     *
     * Measured rather than assumed. Against a PropertiesView whose commitProperties was cut
     * so that nothing is ever added to the screen, 10 of the 11 arms in this class turn red,
     * every absence arm among them, because each of those also names something that must
     * still be there. The one that stays green is aHiddenVolumeIsNotOfferedByDefault, and
     * correctly so: it asks the editor what value it loaded, not whether the row reached the
     * screen, and aVeraCryptContainerOffersTheHiddenVolumeFields is what covers the row.
     */
    @Test
    public void theWizardActuallyBuildsItsProperties()
    {
        PropertiesView pv = build(veraCryptName(), false);
        Set<Integer> shown = displayed(pv);
        assertFalse("the wizard displayed no properties at all, which would make every "
                + "absence assertion in this class vacuously true", shown.isEmpty());
        assertTrue("the format chooser is missing, so nothing drove the format decision: "
                + names(shown), shown.contains(R.string.container_format));
        assertTrue("the path field is missing: " + names(shown),
                shown.contains(R.string.path_to_container));
        assertTrue("the passphrase field is missing: " + names(shown),
                shown.contains(R.string.container_password));
    }

    @Test
    public void aVeraCryptContainerOffersTheHiddenVolumeFields()
    {
        Set<Integer> shown = displayed(build(veraCryptName(), false));
        for (int id : HIDDEN_FIELDS)
            assertTrue("VeraCrypt supports hidden volumes but the wizard does not offer "
                    + name(id) + ". Shown: " + names(shown), shown.contains(id));
    }

    /**
     * The control that proves the arm above reads the FORMAT rather than always saying yes.
     * Same fragment, same code path, one string different in the state bundle. LUKS has no
     * hidden volume at all, so offering the fields would collect a size and a passphrase
     * that the LUKS formatter has nowhere to put.
     *
     * It also asserts what LUKS DOES keep, so a wizard that fell over and displayed nothing
     * cannot pass this by displaying nothing.
     */
    @Test
    public void aLuksContainerOffersNoHiddenVolumeFields()
    {
        Set<Integer> shown = displayed(build(luksName(), false));
        for (int id : HIDDEN_FIELDS)
            assertFalse("LUKS has no hidden volume, but the wizard offers " + name(id)
                    + ", whose value the formatter would drop. Shown: " + names(shown),
                    shown.contains(id));
        assertTrue("LUKS lost the size field too, so this is a broken wizard rather than a "
                + "format decision: " + names(shown), shown.contains(R.string.container_size));
        assertTrue("LUKS lost the passphrase field too: " + names(shown),
                shown.contains(R.string.container_password));
    }

    /**
     * Every supported format, checked against a different authority than the one the wizard
     * reads.
     *
     * ContainerFormatPropertyEditorBase gates the fields on hasHiddenContainerSupport(), so
     * a test asserting that would just restate the line it is testing and would agree with
     * a format that answered wrongly. getHiddenVolumeLayout() is the object the container
     * code actually uses to write a hidden header (EdsContainerBase.formatContainer picks it
     * by the same isHidden flag), and it is a separate override on each format. A format
     * where these two disagree either offers a field it cannot honour or hides one it can.
     */
    @Test
    public void theHiddenFieldsFollowTheFormatsOwnHiddenLayout()
    {
        List<ContainerFormatInfo> formats = EdsContainer.getSupportedFormats();
        assertFalse("no supported formats, so this arm measured nothing", formats.isEmpty());
        for (ContainerFormatInfo cfi : formats)
        {
            boolean canWriteOne = cfi.getHiddenVolumeLayout() != null;
            Set<Integer> shown = displayed(build(cfi.getFormatName(), false));
            for (int id : HIDDEN_FIELDS)
            {
                // hidden_volume_keyfiles carries a second gate of its own: keyfiles are a
                // format feature too, and a format with hidden volumes but no keyfiles must
                // not offer it. Asserted separately below rather than folded in here.
                if (id == R.string.hidden_volume_keyfiles)
                    continue;
                assertEquals(cfi.getFormatName() + ": getHiddenVolumeLayout() "
                                + (canWriteOne ? "returns a layout" : "returns null")
                                + " but the wizard " + (shown.contains(id) ? "offers " : "hides ")
                                + name(id),
                        canWriteOne, shown.contains(id));
            }
        }
    }

    /**
     * Keyfiles are the second format-dependent gate on this screen, and the distinction is
     * real rather than a copy of the hidden one: LUKS does have a thing it calls a key file,
     * but a LUKS key file is key material in its own right and is not mixed into a
     * passphrase. Running one through the TrueCrypt pool would derive something that unlocks
     * nothing. Both the outer and the hidden keyfiles field have to follow it.
     */
    @Test
    public void keyfilesFollowTheFormat()
    {
        for (ContainerFormatInfo cfi : EdsContainer.getSupportedFormats())
        {
            Set<Integer> shown = displayed(build(cfi.getFormatName(), false));
            assertEquals(cfi.getFormatName() + ": hasKeyfilesSupport()="
                            + cfi.hasKeyfilesSupport() + " but keyfiles "
                            + (shown.contains(R.string.keyfiles) ? "offered" : "hidden"),
                    cfi.hasKeyfilesSupport(), shown.contains(R.string.keyfiles));
            boolean hiddenKeyfiles =
                    cfi.hasKeyfilesSupport() && cfi.getHiddenVolumeLayout() != null;
            assertEquals(cfi.getFormatName() + ": hidden volume keyfiles should be "
                            + (hiddenKeyfiles ? "offered" : "hidden"),
                    hiddenKeyfiles, shown.contains(R.string.hidden_volume_keyfiles));
        }
    }

    /**
     * The PIM field. TrueCrypt and VeraCrypt share a class hierarchy and differ here by a
     * single override, so this is the arm that catches the wizard treating the two as one
     * format. Offering it on TrueCrypt would collect an iteration multiplier that the
     * TrueCrypt KDF ignores, producing a container that opens with the multiplier the user
     * never sees and believes is protecting them.
     */
    @Test
    public void thePimFieldFollowsTheFormat()
    {
        for (ContainerFormatInfo cfi : EdsContainer.getSupportedFormats())
        {
            Set<Integer> shown = displayed(build(cfi.getFormatName(), false));
            assertEquals(cfi.getFormatName() + ": hasCustomKDFIterationsSupport()="
                            + cfi.hasCustomKDFIterationsSupport() + " but the PIM field is "
                            + (shown.contains(R.string.kdf_iterations_multiplier)
                                    ? "offered" : "hidden"),
                    cfi.hasCustomKDFIterationsSupport(),
                    shown.contains(R.string.kdf_iterations_multiplier));
        }
    }

    /**
     * EncFs is not a container: it is a directory of encrypted files, with no fixed size, no
     * volume layout and no hidden twin. The wizard reaches it through the same format chooser
     * and has to swap the entire property set, not merely hide the hidden fields.
     */
    @Test
    public void anEncFsVolumeOffersNoContainerFields()
    {
        Set<Integer> shown = displayed(build(EDSLocationFormatter.FORMAT_ENCFS, false));
        for (int id : CONTAINER_ONLY_FIELDS)
            assertFalse("EncFs is not a container but the wizard offers " + name(id)
                    + ": " + names(shown), shown.contains(id));
        assertTrue("the EncFs property set never appeared, so this arm is measuring a "
                        + "broken wizard rather than the EncFs branch: " + names(shown),
                shown.contains(R.string.block_size));
        assertTrue("EncFs lost the passphrase field: " + names(shown),
                shown.contains(R.string.container_password));
    }

    /**
     * Adding a container that already exists. Every creation parameter is a property of the
     * file on disk at that point, so offering any of them invites the user to set a size or
     * an algorithm for a container whose size and algorithm are already fixed. The passphrase
     * goes too: it is asked for at unlock time, by the dialog, not here.
     */
    @Test
    public void addingAnExistingContainerOffersNoCreationFields()
    {
        Set<Integer> shown = displayed(build(veraCryptName(), true));
        for (int id : CONTAINER_ONLY_FIELDS)
            assertFalse("adding an existing container must not offer " + name(id)
                    + ": " + names(shown), shown.contains(id));
        assertFalse("adding an existing container must not ask for a passphrase here: "
                + names(shown), shown.contains(R.string.container_password));
        assertTrue("the path field is the one thing this branch needs and it is missing: "
                + names(shown), shown.contains(R.string.path_to_container));
        assertTrue("the format chooser is missing: " + names(shown),
                shown.contains(R.string.container_format));
    }

    /**
     * A hidden volume is opt-in, and this is where that is decided.
     *
     * It is not a preference for a smaller default. The outer volume's filesystem does not
     * know the hidden volume is there, so writing enough to the outer volume destroys it. A
     * user who did not choose that bargain must not be handed it, and a non-zero default
     * would hand it to every container anyone creates. Read after load rather than from the
     * editor's source, so a default introduced anywhere else in the load path is caught.
     */
    @Test
    public void aHiddenVolumeIsNotOfferedByDefault()
    {
        PropertiesView pv = build(veraCryptName(), false);
        IntPropertyEditor hidden =
                (IntPropertyEditor) pv.getPropertyById(R.string.hidden_volume_size);
        assertNotNull("the hidden volume size field is not on the screen at all, so this "
                + "arm measured nothing", hidden);
        // The positive control on the instrument. getCurrentValue reads the field's text and
        // answers 0 for an empty one, so it answers 0 for a field that was never loaded just
        // as readily as for one deliberately left at zero. The container size field is loaded
        // by the same code on the same pass and defaults to 10, so a zero here means the load
        // happened and a zero there would mean it did not.
        IntPropertyEditor size =
                (IntPropertyEditor) pv.getPropertyById(R.string.container_size);
        assertNotNull("the container size field is missing", size);
        assertTrue("the container size field reads 0, so nothing was loaded and the hidden "
                + "size below would read 0 whatever the app did", size.getCurrentValue() > 0);
        assertEquals("a hidden volume must not be the default",
                0, hidden.getCurrentValue());
    }

    /**
     * The screen before any of the above: the wizard is reached both from "create a
     * container" and from "add one I already have", and until it has been told which, it must
     * not be collecting anything. Asserted as an exact set rather than a list of absences,
     * so a field that leaks onto this screen fails here whatever it is.
     */
    @Test
    public void theFirstScreenOnlyAsksWhichWayToGo()
    {
        Set<Integer> shown = displayed(buildFirstScreen());
        assertEquals("before the user has said whether they are creating a container or "
                        + "adding one that already exists, the wizard must ask only that: "
                        + names(shown),
                Collections.singleton(R.string.create_new_container_or_add_existing_container),
                shown);
    }

    /**
     * Nothing appears on this screen that this class has not been told about.
     *
     * The arms above name the fields they care about, which means a field added later is
     * invisible to all of them: a new option that leaks something, or that is offered for a
     * format that cannot honour it, would ship green. This is the same shape as
     * ManifestExportTest's escape arm, and the same reason for it. Failing here is not a bug
     * report, it is a request to decide which formats the new field belongs to and to say so
     * in one of the arms above.
     */
    @Test
    public void noPropertyEscapesThisList()
    {
        Set<Integer> everSeen = new TreeSet<>();
        for (ContainerFormatInfo cfi : EdsContainer.getSupportedFormats())
        {
            everSeen.addAll(displayed(build(cfi.getFormatName(), false)));
            everSeen.addAll(displayed(build(cfi.getFormatName(), true)));
        }
        everSeen.addAll(displayed(build(EDSLocationFormatter.FORMAT_ENCFS, false)));
        everSeen.addAll(displayed(build(EDSLocationFormatter.FORMAT_ENCFS, true)));
        everSeen.addAll(displayed(buildFirstScreen()));

        Set<Integer> known = new HashSet<>();
        for (int id : COMMON_FIELDS) known.add(id);
        for (int id : CONTAINER_ONLY_FIELDS) known.add(id);
        for (int id : HIDDEN_FIELDS) known.add(id);
        for (int id : ENCFS_FIELDS) known.add(id);

        Set<Integer> unknown = new TreeSet<>(everSeen);
        unknown.removeAll(known);
        assertTrue("the wizard displays properties this test does not account for: "
                + names(unknown), unknown.isEmpty());

        // The other direction. A field this class asserts the ABSENCE of, that no longer
        // exists anywhere in the wizard, makes its arm pass for the wrong reason.
        Set<Integer> never = new TreeSet<>(known);
        never.removeAll(everSeen);
        never.remove(R.string.enable_filename_to_file_iv_chain);
        assertTrue("this test names properties the wizard never displays in any format, so "
                        + "the arms asserting they are absent are passing vacuously: "
                        + names(never), never.isEmpty());
    }

    /**
     * The three fields that together are the hidden volume. hidden_volume_size alone is not
     * enough: a size with no separate passphrase would build a hidden volume that opens
     * whenever the outer one does, which is the single thing the construction exists to
     * prevent.
     */
    private static final int[] HIDDEN_FIELDS = {
            R.string.hidden_volume_size,
            R.string.hidden_volume_password,
            R.string.hidden_volume_keyfiles,
    };

    /** Meaningful only when this app is the one creating the container. */
    private static final int[] CONTAINER_ONLY_FIELDS = {
            R.string.container_size,
            R.string.kdf_iterations_multiplier,
            R.string.keyfiles,
            R.string.encryption_algorithm,
            R.string.hash_algorithm,
            R.string.fill_free_space_with_random_data,
            R.string.file_system_type,
            R.string.hidden_volume_size,
            R.string.hidden_volume_password,
            R.string.hidden_volume_keyfiles,
    };

    private static final int[] COMMON_FIELDS = {
            R.string.container_format,
            R.string.path_to_container,
            R.string.container_password,
            R.string.create_new_container_or_add_existing_container,
    };

    private static final int[] ENCFS_FIELDS = {
            DataCodecPropertyEditor.ID,
            R.string.filename_encryption_algorithm,
            R.string.block_size,
            R.string.allow_empty_blocks,
            R.string.enable_per_file_iv,
            R.string.enable_filename_iv_chain,
            R.string.key_size,
            R.string.mac_bytes_per_block,
            R.string.number_of_kdf_iterations,
            R.string.add_rand_bytes,
            // Never displayed on load: changeUniqueIVDependentOptions turns it on only after
            // the two options it depends on have both been set. Named here so the escape arm
            // above can say so explicitly rather than silently missing it.
            R.string.enable_filename_to_file_iv_chain,
    };

    private static String veraCryptName()
    {
        return com.sovworks.eds.veracrypt.FormatInfo.FORMAT_NAME;
    }

    private static String luksName()
    {
        for (ContainerFormatInfo cfi : EdsContainer.getSupportedFormats())
            if (cfi.getHiddenVolumeLayout() == null)
                return cfi.getFormatName();
        throw new AssertionError("no format without hidden volume support, so the control "
                + "arms in this class have nothing to contrast against");
    }

    private ProbeFragment fragment(String format, boolean addExisting)
    {
        ProbeFragment f = new ProbeFragment();
        // Written straight into the state bundle rather than through setArguments, because
        // onCreate is what copies arguments across and onCreate is the half of the lifecycle
        // this class deliberately does not run. getState() is the same bundle either way.
        f.getState().putString(CreateContainerTaskFragmentBase.ARG_CONTAINER_FORMAT, format);
        f.getState().putParcelable(
                CreateContainerTaskFragmentBase.ARG_LOCATION, Uri.parse(sPath));
        f.getState().putBoolean(
                CreateEDSLocationFragment.ARG_ADD_EXISTING_LOCATION, addExisting);
        return f;
    }

    /**
     * The wizard before it has been told which way it is going. ARG_ADD_EXISTING_LOCATION is
     * left out of the bundle entirely rather than set to false: createProperties branches on
     * containsKey, not on the value, and false is already the create-a-container screen.
     */
    private PropertiesView buildFirstScreen()
    {
        ProbeFragment f = new ProbeFragment();
        f.getState().putString(
                CreateContainerTaskFragmentBase.ARG_CONTAINER_FORMAT, veraCryptName());
        f.getState().putParcelable(
                CreateContainerTaskFragmentBase.ARG_LOCATION, Uri.parse(sPath));
        inflate(f);
        PropertiesView pv = f.getPropertiesView();
        assertNotNull("the fragment produced no properties view", pv);
        return pv;
    }

    private PropertiesView build(String format, boolean addExisting)
    {
        ProbeFragment f = fragment(format, addExisting);
        inflate(f);
        PropertiesView pv = f.getPropertiesView();
        assertNotNull("the fragment produced no properties view for format " + format, pv);
        return pv;
    }

    private void inflate(ProbeFragment f)
    {
        View[] holder = new View[1];
        // Views are not thread safe and the instrumentation thread is not the main thread.
        onUi(() -> holder[0] = f.onCreateView(LayoutInflater.from(sThemed), null, null));
        assertNotNull("onCreateView returned no view", holder[0]);
    }

    /**
     * What the user can actually see.
     *
     * Read from the child views rather than from isPropertyEnabled, because the enabled flag
     * is only an intention: commitProperties is what adds and removes the rows, and a
     * property left enabled but never committed is one the user cannot reach. The row's tag
     * is the editor, set by displayProperty.
     */
    private static Set<Integer> displayed(PropertiesView pv)
    {
        Set<Integer> ids = new LinkedHashSet<>();
        for (int i = 0; i < pv.getChildCount(); i++)
        {
            View row = pv.getChildAt(i);
            Object tag = row.getTag();
            assertTrue("a row of the properties view is not tagged with its editor, so this "
                    + "test cannot tell what is on the screen", tag instanceof PropertyEditor);
            int id = ((PropertyEditor) tag).getId();
            // Membership is how commitProperties adds and removes rows, so it is the right
            // question, but it is not the whole question: a row that is a child and GONE is
            // one the user cannot see, and counting it would let this class report a field as
            // offered when it is not. Nothing in the wizard hides a row this way today, which
            // is exactly why it is worth asserting: it would be a silent change.
            assertEquals(name(id) + " is a row of the properties view but is not visible, so "
                            + "the wizard is offering it in the registry and not on the screen",
                    View.VISIBLE, row.getVisibility());
            ids.add(id);
        }
        return ids;
    }

    private static String name(int id)
    {
        if (id == DataCodecPropertyEditor.ID)
            return "data_codec";
        try
        {
            return sCtx.getResources().getResourceEntryName(id);
        }
        catch (Resources.NotFoundException e)
        {
            return "property id " + id + " (" + e.getMessage() + ")";
        }
    }

    private static String names(Iterable<Integer> ids)
    {
        Set<String> out = new TreeSet<>();
        for (int id : ids)
            out.add(name(id));
        return out.isEmpty() ? "(nothing)" : Arrays.toString(out.toArray());
    }

    private void onUi(Runnable r)
    {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(r);
    }

    private static Context sCtx;
    private static ContextThemeWrapper sThemed;
    private static String sPath;
}
