package com.sovworks.eds.locations;

import com.sovworks.eds.container.ContainerFormatInfo;
import com.sovworks.eds.container.EdsContainer;
import com.sovworks.eds.crypto.SecureBuffer;

import java.io.IOException;
import java.util.List;

public interface ContainerLocation extends EDSLocation
{
    interface ExternalSettings extends EDSLocation.ExternalSettings
    {
        void setContainerFormatName(String containerFormatName);
        void setEncEngineName(String encEngineName);
        void setHashFuncName(String hashFuncName);
        String getContainerFormatName();
        String getEncEngineName();
        String getHashFuncName();

        /**
         * The remembered keyfile paths, or an empty array. Stored through
         * storeProtectedField, so they are encrypted with the settings protection key and a
         * lock that drops that key drops these with it.
         */
        void setKeyfiles(String[] paths);
        String[] getKeyfiles();
    }
    @Override
    ExternalSettings getExternalSettings();

    /**
     * Switch on outer-volume protection for the next open, using the hidden volume's
     * passphrase. Null or empty means no protection.
     *
     * Only containers have this, so it is here and not on Openable: the second passphrase is
     * meaningless for a location that cannot contain a second volume.
     */
    void setHiddenVolumeProtectionPassword(SecureBuffer pass);

    /**
     * The keyfiles to fold into the passphrase for the next open. Null or empty means the
     * passphrase alone.
     *
     * On ContainerLocation rather than Openable for the same reason as the protection
     * passphrase: only the TrueCrypt family has keyfiles, and a format that does not is
     * asked about it by ContainerFormatInfo.hasKeyfilesSupport() rather than being handed a
     * list it would ignore.
     */
    void setKeyfiles(String[] paths);
    String[] getKeyfiles();
    EdsContainer getEdsContainer() throws IOException;
    List<ContainerFormatInfo> getSupportedFormats();
}
