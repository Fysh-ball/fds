package com.sovworks.eds.fdstest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.ContentResolver;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbManager;
import android.net.Uri;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.sovworks.eds.locations.LocationsManagerBase;

import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Whether the receiver filters this app registers can match the broadcasts they are for.
 *
 * These are protected broadcasts: only the system may send ACTION_MEDIA_MOUNTED, so a test
 * cannot produce one and watch. It can ask the matcher, which is the same code the system
 * runs when it decides who to deliver to, and get an answer that does not depend on a card
 * being present.
 *
 * The failure this catches has no symptom. A filter that never matches looks exactly like a
 * filter that matches and has nothing to report: the app is simply never told the card was
 * pulled, and goes on holding containers open on storage that is gone.
 */
@RunWith(AndroidJUnit4.class)
public class IntentFilterMatchTest
{
    private static final String VOLUME = "file:///storage/1A2B-3C4D";

    private static int match(IntentFilter f, String action, String uri)
    {
        Uri data = uri == null ? null : Uri.parse(uri);
        return f.match(action, null, data == null ? null : data.getScheme(), data, null, "test");
    }

    @Test
    public void theMediaFilterMatchesTheBroadcastsItIsFor()
    {
        IntentFilter f = LocationsManagerBase.makeMediaFilter();
        for (String action : new String[]{Intent.ACTION_MEDIA_MOUNTED,
                Intent.ACTION_MEDIA_UNMOUNTED, Intent.ACTION_MEDIA_REMOVED})
            assertTrue(action + " would never be delivered: the broadcast carries a file:// "
                            + "URI naming the volume, and this filter does not match it",
                    match(f, action, VOLUME) >= 0);
    }

    @Test
    public void aMediaFilterWithNoDataSchemeMatchesNothing()
    {
        // The state this code was in. Kept as an executable statement of why the scheme is
        // there, so removing it fails here rather than in silence.
        IntentFilter bare = new IntentFilter(Intent.ACTION_MEDIA_MOUNTED);
        assertEquals("a filter with no data spec matched an intent that carries data, so the "
                        + "scheme in the real filter would be unnecessary and this test would "
                        + "be proving nothing",
                IntentFilter.NO_MATCH_DATA, match(bare, Intent.ACTION_MEDIA_MOUNTED, VOLUME));
    }

    @Test
    public void theMediaFilterIgnoresBroadcastsItIsNotFor()
    {
        assertTrue("the media filter answered for a USB action",
                match(LocationsManagerBase.makeMediaFilter(),
                        UsbManager.ACTION_USB_DEVICE_ATTACHED, null) < 0);
    }

    @Test
    public void theUsbFilterMatchesTheBroadcastsItIsFor()
    {
        IntentFilter f = LocationsManagerBase.makeUsbFilter();
        for (String action : new String[]{UsbManager.ACTION_USB_DEVICE_ATTACHED,
                UsbManager.ACTION_USB_DEVICE_DETACHED})
            assertTrue(action + " would never be delivered", match(f, action, null) >= 0);
    }

    @Test
    public void aSchemeOnTheUsbFilterWouldBreakIt()
    {
        // The mirror image of the media bug, and the reason the two filters are separate
        // rather than one filter with every action on it: the USB broadcasts carry no data,
        // so a scheme that fixes the media half breaks the USB half.
        IntentFilter wrong = new IntentFilter();
        wrong.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        wrong.addDataScheme(ContentResolver.SCHEME_FILE);
        assertTrue("a data scheme on the USB filter still matched a dataless broadcast, so "
                        + "merging the two filters would be safe and this separation is "
                        + "cargo cult",
                match(wrong, UsbManager.ACTION_USB_DEVICE_ATTACHED, null) < 0);
    }
}
