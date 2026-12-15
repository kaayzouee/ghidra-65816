package ghidra65816.snes;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

final class SnesMemoryMap {
    enum Kind { ROM, WRAM, SRAM, MMIO }
    record Window(Kind kind, int start, int size, int source, boolean alias) {}

    static List<Window> plan(SnesCartridge cart) throws IOException {
        var windows = new ArrayList<Window>();
        int stride = cart.bankSize();
        for (int offset = 0; offset < cart.size(); offset += stride) {
            windows.add(new Window(Kind.ROM, cart.romAddress(offset), stride, offset, false));
        }
        windows.add(new Window(Kind.WRAM, 0x7e0000, 0x20000, 0, false));
        int sramStart = cart.hiRom() ? 0x206000 : 0x700000;
        int sramSize = cart.sramSize();
        if (sramSize > 0) {
            windows.add(new Window(Kind.SRAM, sramStart, sramSize, 0, false));
        }
        for (int bank = 0; bank < 256; bank++) {
            if (bank == 0x7e || bank == 0x7f) {
                continue;
            }
            int base = bank << 16;
            boolean system = (bank & 0x40) == 0;
            if (system) {
                SnesMmio.plan(windows, base);
                windows.add(new Window(Kind.WRAM, base, 0x2000, 0x7e0000, true));
            }
            int bank7 = bank & 0x7f;
            if (sramSize > 0 && (cart.hiRom() ? bank7 >= 0x20 && bank7 < 0x40 : bank7 >= 0x70)) {
                int start = base + (cart.hiRom() ? 0x6000 : 0);
                int length = cart.hiRom() ? 0x2000 : (cart.size() < 0x200000 ? 0x10000 : 0x8000);
                for (int addr = start; addr < start + length; addr += sramSize) {
                    if (addr != sramStart) {
                        windows.add(new Window(Kind.SRAM, addr, sramSize, sramStart, true));
                    }
                }
                if (length == 0x10000) {
                    continue;
                }
            }
            int low = cart.hiRom() && !system ? 0 : 0x8000;
            int offset = (bank * stride + (cart.hiRom() ? low : 0)) & (cart.size() - 1);
            int source = cart.romAddress(offset);
            if (base + low != source) {
                windows.add(new Window(Kind.ROM, base + low, 0x10000 - low, source, true));
            }
        }

        var ranges = new TreeMap<Integer, Window>();
        for (Window window : windows) {
            int end = window.start + window.size;
            var previous = ranges.lowerEntry(end);
            if (window.start < 0 || end > 0x1000000 || window.size <= 0 ||
                    (previous != null && previous.getKey() + previous.getValue().size > window.start)) {
                throw new IOException("Overlapping or out-of-bus SNES window at " + window.start);
            }
            if (!window.alias && window.kind == Kind.ROM && (long) window.source + window.size > cart.size()) {
                throw new IOException("ROM window exceeds payload");
            }
            if (window.alias) {
                var entry = ranges.floorEntry(window.source);
                if (entry == null || entry.getValue().alias ||
                        window.source + window.size > entry.getKey() + entry.getValue().size ||
                        window.kind != entry.getValue().kind) {
                    throw new IOException("Invalid SNES alias backing at " + window.source);
                }
            }
            ranges.put(window.start, window);
        }
        return windows;
    }
}
