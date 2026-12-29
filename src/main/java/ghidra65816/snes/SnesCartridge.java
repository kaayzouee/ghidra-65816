package ghidra65816.snes;

import java.io.IOException;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;

/** Geometry accepted by the SNES loader. All offsets here exclude the copier prefix. */
record SnesCartridge(boolean hiRom, int prefix, int size, int reset, int sramSize) {
    static SnesCartridge detect(ByteProvider file) throws IOException {
        return detect(file, null);
    }

    static SnesCartridge detect(ByteProvider file, MessageLog log) throws IOException {
        long length = file.length();
        int prefix = (int) (length % 0x8000);
        if ((prefix != 0 && prefix != 512) || length - prefix < 0x8000 || length - prefix > 0x400000) {
            return null;
        }
        int size = (int) (length - prefix);
        boolean irregular = Integer.bitCount(size) != 1;
        if (irregular && size != 0x180000 && size != 0x280000 && size != 0x300000) {
            return null;
        }
        int headerOffset = 0;
        int checksum = -1;
        SnesCartridge result = null;
        for (int header : new int[] { 0x7fc0, 0xffc0 }) {
            if (header + 64 > size) {
                continue;
            }
            byte[] bytes = file.readBytes(prefix + header, 64);
            int reset = word(bytes, 60);
            if (reset < 0x8000 || bytes[23] != Integer.numberOfTrailingZeros(capacity(size)) - 10) {
                continue;
            }
            boolean checksumPair = (word(bytes, 28) ^ word(bytes, 30)) == 0xffff;
            boolean title = true;
            boolean nonblank = false;
            for (int i = 0; i < 21; i++) {
                title &= bytes[i] >= 32 && bytes[i] <= 126;
                nonblank |= bytes[i] > 32;
            }
            if (!checksumPair && !(title && nonblank)) {
                continue;
            }
            boolean hiRom = header == 0xffc0;
            int mode = Byte.toUnsignedInt(bytes[21]) & ~0x10;
            int type = Byte.toUnsignedInt(bytes[22]);
            int ramCode = Byte.toUnsignedInt(bytes[24]);
            if (type > 2 || (type == 0) != (ramCode == 0) || ramCode > (hiRom ? 3 : 5)) {
                return null;
            }
            // A second credible header, including one for an unsupported board, is ambiguous.
            if (result != null || mode != (hiRom ? 0x21 : 0x20) ||
                    reset == 0xfffc || reset == 0xfffd) {
                return null;
            }
            if (irregular && (!checksumPair || (!hiRom && size == 0x180000 && ramCode != 0))) {
                return null;
            }
            headerOffset = prefix + header;
            checksum = checksumPair ? word(bytes, 30) : -1;
            result = new SnesCartridge(hiRom, prefix, size, reset, ramCode == 0 ? 0 : 1024 << ramCode);
        }
        if (irregular && result != null && result.expandedChecksum(file) != checksum) {
            return null;
        }
        if (!irregular && result != null && log != null) {
            result.checkRegularChecksum(file, log, headerOffset, checksum);
        }
        return result;
    }

    private void checkRegularChecksum(ByteProvider file, MessageLog log, int headerOffset, int checksum)
            throws IOException {
        String header = "%s header at file offset $%06X".formatted(hiRom ? "HiROM" : "LoROM", headerOffset);
        if (checksum < 0) {
            log.appendMsg("SNES ROM", header + " accepted using the title because the checksum " +
                "and complement disagree. Verify the mapping and RESET vector.");
            return;
        }
        int actual = expandedChecksum(file);
        if (actual != checksum) {
            log.appendMsg("SNES ROM", header +
                " declares checksum $%04X but the payload sums to $%04X. Check the dump or patch."
                    .formatted(checksum, actual));
        }
    }

    private static int capacity(int size) {
        return Integer.highestOneBit(size - 1) << 1;
    }

    int romOffset(int logical) {
        int offset = logical & (capacity(size) - 1);
        if (offset < size) {
            return offset;
        }
        int first = Integer.highestOneBit(size);
        return first + (offset - first) % (size - first);
    }

    private int expandedChecksum(ByteProvider file) throws IOException {
        int sum = 0;
        for (int offset = 0; offset < capacity(size); offset += bankSize()) {
            for (byte value : file.readBytes(prefix + romOffset(offset), bankSize())) {
                sum += Byte.toUnsignedInt(value);
            }
        }
        return sum & 0xffff;
    }

    private static int word(byte[] bytes, int offset) {
        return Byte.toUnsignedInt(bytes[offset]) | Byte.toUnsignedInt(bytes[offset + 1]) << 8;
    }

    int bankSize() {
        return hiRom ? 0x10000 : 0x8000;
    }

    int romAddress(int offset) {
        return hiRom ? 0xc00000 + offset :
            0x808000 + (offset / 0x8000) * 0x10000 + offset % 0x8000;
    }
}
