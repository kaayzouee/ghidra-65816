package ghidra65816.snes;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.InvalidInputException;

final class SnesMmio {
    private record Range(boolean read, boolean write, String[] names) {}
    private static final Map<Integer, Range> ranges = new LinkedHashMap<>();

    static {
        add(0x2100, false, true,
            "INIDISP OBSEL OAMADDL OAMADDH OAMDATA BGMODE MOSAIC BG1SC BG2SC BG3SC BG4SC BG12NBA BG34NBA " +
            "BG1HOFS BG1VOFS BG2HOFS BG2VOFS BG3HOFS BG3VOFS BG4HOFS BG4VOFS " +
            "VMAIN VMADDL VMADDH VMDATAL VMDATAH M7SEL M7A M7B M7C M7D M7X M7Y " +
            "CGADD CGDATA W12SEL W34SEL WOBJSEL WH0 WH1 WH2 WH3 WBGLOG WOBJLOG TM TS TMW TSW " +
            "CGWSEL CGADSUB COLDATA SETINI");
        add(0x2134, true, false,
            "MPYL MPYM MPYH SLHV RDOAM RDVRAML RDVRAMH RDCGRAM OPHCT OPVCT STAT77 STAT78");
        String[] ports = new String[64];
        for (int i = 0; i < ports.length; i++) {
            ports[i] = "APUIO" + (i % 4) + (i < 4 ? "" : "_%04X".formatted(0x2140 + i));
        }
        ranges.put(0x2140, new Range(true, true, ports));
        add(0x2180, true, true, "WMDATA");
        add(0x2181, false, true, "WMADDL WMADDM WMADDH");
        add(0x4016, true, true, "JOYSER0");
        add(0x4017, true, false, "JOYSER1");
        add(0x4200, false, true,
            "NMITIMEN WRIO WRMPYA WRMPYB WRDIVL WRDIVH WRDIVB HTIMEL HTIMEH VTIMEL VTIMEH MDMAEN HDMAEN MEMSEL");
        add(0x4210, true, false,
            "RDNMI TIMEUP HVBJOY RDIO RDDIVL RDDIVH RDMPYL RDMPYH JOY1L JOY1H JOY2L JOY2H JOY3L JOY3H JOY4L JOY4H");
        for (int channel = 0; channel < 8; channel++) {
            add(0x4300 + 16 * channel, true, true,
                "DMAPn BBADn A1TnL A1TnH A1Bn DASnL DASnH DASBn A2AnL A2AnH NTRLn"
                    .replace("n", Integer.toString(channel)));
        }
    }

    private static void add(int start, boolean read, boolean write, String names) {
        ranges.put(start, new Range(read, write, names.split(" ")));
    }

    static void plan(List<SnesMemoryMap.Window> windows, int base) {
        ranges.forEach((start, range) -> windows.add(new SnesMemoryMap.Window(
            SnesMemoryMap.Kind.MMIO, base + start, range.names.length, start, base != 0)));
    }

    static void annotate(Program program, MemoryBlock block) throws InvalidInputException {
        var start = block.getStart();
        int offset = (int) start.getOffset() & 0xffff;
        int bank = (int) start.getOffset() >>> 16;
        var range = ranges.get(offset);
        block.setPermissions(range.read, range.write, false);
        block.setVolatile(true);
        String suffix = bank == 0 ? "" : "_%02X".formatted(bank);
        var symbols = program.getSymbolTable();
        for (int i = 0; i < range.names.length; i++) {
            symbols.createLabel(start.add(i), range.names[i] + suffix, SourceType.IMPORTED);
        }
        if (offset == 0x2100) {
            symbols.createLabel(start.add(0x0d), "M7HOFS" + suffix, SourceType.IMPORTED);
            symbols.createLabel(start.add(0x0e), "M7VOFS" + suffix, SourceType.IMPORTED);
        }
        if (offset == 0x4016) {
            symbols.createLabel(start, "JOYOUT" + suffix, SourceType.IMPORTED);
            program.getListing().setComment(start, CommentType.EOL, "Read JOYSER0, write JOYOUT to latch controllers.");
        }
        if (offset == 0x2140) {
            block.setComment("Four ports repeat every four bytes. Reads receive from the APU, writes send to it.");
        }
    }
}
