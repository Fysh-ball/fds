package com.sovworks.eds.fdstest;

import android.content.Context;
import android.content.Intent;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.sovworks.eds.locations.LocationsManager;

import org.junit.Test;
import org.junit.runner.RunWith;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * The app's own broadcasts carry PARAM_LOCATION_URI, which names the encrypted container
 * file, and their timing says when a container was opened or closed. Upstream sent them
 * implicitly, so any installed app could register a receiver for the action string and
 * read both without holding a permission. These arms pin the confinement.
 *
 * This runs in the app's own process, so it cannot observe delivery being refused to a
 * different package: what it checks is the one property that decides that, the package on
 * the intent. The last arm is the control that says a missing package is distinguishable.
 */
@RunWith(AndroidJUnit4.class)
public class InternalBroadcastTest
{
    private static Context ctx()
    {
        return InstrumentationRegistry.getInstrumentation().getTargetContext();
    }

    @Test
    public void anInternalBroadcastNamesThisPackage()
    {
        Context c = ctx();
        Intent i = LocationsManager.makeInternalBroadcast(c, LocationsManager.BROADCAST_LOCATION_CHANGED);
        assertEquals("a broadcast carrying a container URI must be confined to this app",
                c.getPackageName(), i.getPackage());
        assertEquals(LocationsManager.BROADCAST_LOCATION_CHANGED, i.getAction());
    }

    @Test
    public void everyLocationBroadcastActionIsConfined()
    {
        Context c = ctx();
        String[] actions = {
                LocationsManager.BROADCAST_LOCATION_CHANGED,
                LocationsManager.BROADCAST_LOCATION_CREATED,
                LocationsManager.BROADCAST_LOCATION_REMOVED,
                LocationsManager.BROADCAST_ALL_CONTAINERS_CLOSED,
        };
        for(String a: actions)
            assertEquals(a + " is broadcast to every app on the device",
                    c.getPackageName(),
                    LocationsManager.makeInternalBroadcast(c, a).getPackage());
    }

    /**
     * The control. Without it every arm above would still pass if getPackage() happened to
     * return the package for any intent at all.
     */
    @Test
    public void aPlainIntentNamesNoPackage()
    {
        assertNull("an unconfined intent must be distinguishable from a confined one",
                new Intent(LocationsManager.BROADCAST_LOCATION_CHANGED).getPackage());
    }
}
