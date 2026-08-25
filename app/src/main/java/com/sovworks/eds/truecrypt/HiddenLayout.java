package com.sovworks.eds.truecrypt;

/**
 * The hidden volume of a TrueCrypt container.
 *
 * A TrueCrypt or VeraCrypt file reserves four 64 KiB header slots
 * ({@link #RESERVED_HEADER_SIZE}): the outer header at 0, the hidden header at 64 KiB, and
 * the two backups at the end of the file in the same order. Nothing else differs. The header
 * carries the data area's own start offset at byte 108 and its length at byte 116, and
 * {@link StdLayout#decodeHeader} already reads both, so pointing the layout at the second
 * header slot is the entire difference between opening the outer volume and opening the
 * hidden one. The crypto path, the KDF, the CRC checks and the payload filesystem are shared.
 *
 * A wrong passphrase and an absent hidden volume are indistinguishable from here, by design:
 * the hidden header slot of a container with no hidden volume holds random bytes, which fail
 * the header CRC exactly as a wrong passphrase does. That is the property the whole feature
 * rests on, so it must not be "improved" into a distinguishable error.
 *
 * Creating a hidden volume additionally requires knowing the outer volume's free space so
 * the hidden data area cannot overwrite outer files. This class provides the geometry for it
 * ({@link #initNewHiddenVolume}); choosing a size that actually fits is the caller's job and
 * is not something this class can check, because it cannot see the outer filesystem.
 */
public class HiddenLayout extends StdLayout
{
    @Override
    protected long getHeaderOffset()
    {
        return HEADER_SIZE;
    }

    @Override
    protected long getBackupHeaderOffset()
    {
        return _inputSize - HEADER_SIZE;
    }

    /**
     * Places a NEW hidden volume of {@code hiddenVolumeSize} bytes inside a container of
     * {@code containerSize} bytes, then leaves the layout ready for {@code initNew()}.
     *
     * The data area is anchored to the END of the file:
     * <pre>
     *     start = containerSize - RESERVED_HEADER_SIZE - hiddenVolumeSize
     *     end   = containerSize - RESERVED_HEADER_SIZE
     * </pre>
     * That upper bound is measured from a container a desktop VeraCrypt built, not read off
     * the format description, because the obvious reading is wrong. The reserved region is
     * four 64 KiB slots, two at the front and two at the back, and the OUTER data area does
     * run all the way up to the first backup header at {@code containerSize - 2*HEADER_SIZE}.
     * The hidden one stops a further 128 KiB short. HiddenGeometryTest pins both numbers.
     *
     * Getting this wrong is silent. A hidden data area placed 128 KiB too late sits on top of
     * the outer volume's backup header; the container still formats, still opens, and only
     * loses the thing that was supposed to recover it.
     *
     * What this CANNOT check is whether the hidden volume fits in the outer volume's free
     * space. That needs the outer filesystem, which this class cannot see. A hidden volume
     * that overlaps outer file data is well formed and opens correctly right up until either
     * volume is written to.
     */
    public void initNewHiddenVolume(long containerSize, long hiddenVolumeSize)
    {
        checkGeometry(containerSize, hiddenVolumeSize);
        _inputSize = containerSize;
        _volumeSize = hiddenVolumeSize;
        _encryptedAreaStart = containerSize - RESERVED_HEADER_SIZE - hiddenVolumeSize;
    }

    /**
     * Throws if a hidden volume of this size cannot be placed in a container of this size.
     *
     * Static and separate from initNewHiddenVolume so the container formatter can ask the
     * question BEFORE it writes anything. Asking afterwards leaves a formatted outer volume
     * on disk that the user did not get to keep, and the answer does not depend on any of
     * the writing.
     */
    public static void checkGeometry(long containerSize, long hiddenVolumeSize)
    {
        if(containerSize % SECTOR_SIZE != 0)
            throw new IllegalArgumentException("container size " + containerSize
                    + " is not a multiple of the " + SECTOR_SIZE + " byte sector size, so no "
                    + "sector aligned hidden data area exists inside it");
        if(hiddenVolumeSize <= 0)
            throw new IllegalArgumentException("hidden volume size must be positive, got "
                    + hiddenVolumeSize);
        if(hiddenVolumeSize % SECTOR_SIZE != 0)
            throw new IllegalArgumentException("hidden volume size " + hiddenVolumeSize
                    + " is not a multiple of the " + SECTOR_SIZE + " byte sector size");

        long end = containerSize - RESERVED_HEADER_SIZE;
        long start = end - hiddenVolumeSize;
        // The lower bound is the outer volume's own data area start. A hidden volume that
        // began before it would sit in the header region, where the outer volume's header
        // and its own live.
        if(start < 2L * HEADER_SIZE)
            throw new IllegalArgumentException("a hidden volume of " + hiddenVolumeSize
                    + " bytes does not fit in a container of " + containerSize
                    + " bytes: it would start at " + start + ", inside the header region "
                    + "that ends at " + (2L * HEADER_SIZE));
    }

    /**
     * The size written to header offset 92.
     *
     * Zero in a normal volume and the hidden volume's own size here. It is the hidden
     * header that names a size; the outer header of a container that HAS a hidden volume
     * still carries zero, which is what keeps the two indistinguishable from the outside.
     * HiddenGeometryTest asserts both halves of that against real VeraCrypt output.
     */
    @Override
    protected long calcHiddenVolumeSize(long volumeSize)
    {
        return volumeSize;
    }
}
