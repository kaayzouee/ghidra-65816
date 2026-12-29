import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.RefType;

public class G65816SnesCheck extends GhidraScript {
    private void check(boolean condition, String detail) {
        if (!condition) {
            throw new AssertionError(detail);
        }
    }

    private void vector(int offset, String name, int expected) {
        var at = toAddr(offset);
        var word = currentProgram.getListing().getDefinedDataAt(at);
        check(word != null && word.getLength() == 2, "vector word at " + at);
        check(getSymbolAt(at).getName().equals("VEC_" + name), "vector name at " + at);
        var refs = getReferencesFrom(at);
        var link = word.getComment(CommentType.EOL);
        if (expected == 0x8000) {
            check(refs.length == 1 && refs[0].getReferenceType().isData() &&
                refs[0].getToAddress().equals(toAddr(expected)), "reset reference from " + at);
        }
        else {
            check(refs.length == 0, "analysis-triggering reference from " + at);
            check(expected == 0 ? link == null : link != null && link.contains("{@address " + toAddr(expected) + "}"),
                "candidate link at " + at);
        }
    }

    private void vectors(boolean valid, boolean smallest) {
        vector(0xffe4, "COP_NATIVE", valid ? 0x8123 : 0);
        vector(0xffe6, "BRK_NATIVE", valid ? 0x8123 : 0);
        vector(0xffea, "NMI_NATIVE", valid ? 0x8234 : 0);
        vector(0xffee, "IRQ_NATIVE", valid ? 0x8000 : 0);
        vector(0xfff4, "COP_EMULATION", valid ? 0x8345 : 0);
        vector(0xfffa, "NMI_EMULATION", valid ? 0x8234 : 0);
        vector(0xfffc, "RESET_EMULATION", 0x8000);
        vector(0xfffe, "IRQ_BRK_EMULATION", valid && !smallest ? 0x8345 : 0);
        for (int unused : new int[] { 0xffe8, 0xffec, 0xfff6, 0xfff8 }) {
            check(currentProgram.getListing().getDefinedDataAt(toAddr(unused)) == null &&
                getReferencesFrom(toAddr(unused)).length == 0, "unused vector " + unused);
        }
        var ctx = currentProgram.getProgramContext();
        for (int address : new int[] { 0x8123, 0x8234, 0x8345, 0x8500 }) {
            var at = toAddr(address);
            var symbols = currentProgram.getSymbolTable();
            check(symbols.getSymbols(at).length == 0 && !symbols.isExternalEntryPoint(at),
                "unexpected symbol or entry at " + at);
            check(getFunctionAt(at) == null && getFunctionContaining(at) == null &&
                getInstructionAt(at) == null && getInstructionContaining(at) == null,
                "speculative handler at " + at);
            check(!currentProgram.getReferenceManager().getReferencesTo(at).hasNext(),
                "unexpected incoming reference at " + at);
            for (String field : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "DBR", "DP", "PBR" }) {
                check(ctx.getNonDefaultValue(ctx.getRegister(field), at) == null, "forced " + field + " at " + at);
            }
        }
    }

    private void nativeWidths() throws Exception {
        var ctx = currentProgram.getProgramContext();
        for (int flag : new int[] { 0, 1 }) {
            var start = toAddr(flag == 0 ? 0x8123 : 0x808123);
            var index = start.add(3);
            ctx.setValue(ctx.getRegister("ctx_EF"), start, index, BigInteger.ZERO);
            ctx.setValue(ctx.getRegister("ctx_MF"), start, index, BigInteger.valueOf(flag));
            ctx.setValue(ctx.getRegister("ctx_XF"), start, index, BigInteger.valueOf(1 - flag));
            for (var pc : List.of(start, index)) {
                new DisassembleCommand(pc, new AddressSet(pc), false).applyTo(currentProgram, monitor);
                var instruction = getInstructionAt(pc);
                String mnemonic = pc.equals(start) ? "LDA" : "LDX";
                int value = pc.equals(start) ? 0x1234 : 0x5678;
                int widthFlag = pc.equals(start) ? flag : 1 - flag;
                check(instruction != null && mnemonic.equalsIgnoreCase(instruction.getMnemonicString()) &&
                    instruction.getLength() == 3 - widthFlag, "native " + mnemonic + " at " + pc);
                var operand = instruction.getScalar(0);
                check(operand != null && operand.getUnsignedValue() == (widthFlag == 0 ? value : value & 0xff),
                    "native operand at " + pc);
            }
        }
    }

    private void resetFlow(String name, boolean analyzed) {
        var at = toAddr(switch (name) {
            case "second.bin" -> 0xffe5;
            case "operand.bin", "budget.bin" -> 0xffe3;
            case "long.bin" -> 0xffe1;
            case "bank-end.bin" -> 0xffffff;
            case "wide-a.bin", "wide-x.bin" -> 0xffe2;
            default -> 0xffe4;
        });
        var listing = currentProgram.getListing();
        if (name.equals("bank-end.bin")) {
            vector(0xffe4, "COP_NATIVE", 0);
        }
        else {
            check(listing.getDefinedDataContaining(toAddr(0xffe4)) == null &&
                listing.getDefinedDataContaining(toAddr(0xffe5)) == null, "vector blocks RESET in " + name);
        }
        vector(0xffea, "NMI_NATIVE", 0x8234);
        if (!analyzed) {
            check(listing.getNumInstructions() == 1, "preview committed code in " + name);
        }
        // The branch enters the long LDA's operand. Analysis may choose either instruction stream.
        if (name.equals("paths.bin")) {
            return;
        }
        var instruction = getInstructionAt(at);
        if (analyzed || name.equals("overlap.bin")) {
            String expected = switch (name) {
                case "operand.bin", "budget.bin", "long.bin", "wide-a.bin" -> "LDA";
                case "wide-x.bin" -> "LDX";
                default -> "RTS";
            };
            check(instruction != null && expected.equalsIgnoreCase(instruction.getMnemonicString()),
                "RESET flow lost in " + name);
            if (name.equals("budget.bin") || name.equals("long.bin")) {
                check(instruction.getLength() == (name.equals("budget.bin") ? 3 : 4), "pending extent in " + name);
            }
            if (name.startsWith("wide-")) {
                var pc = toAddr(0xffda);
                for (String op : List.of("CLC", "XCE", "REP", "SEP")) {
                    var step = getInstructionAt(pc);
                    check(step != null && op.equalsIgnoreCase(step.getMnemonicString()), "missing " + op);
                    pc = step.getFallThrough();
                }
                var narrow = getInstructionAt(pc);
                String other = name.equals("wide-a.bin") ? "LDX" : "LDA";
                check(narrow != null && other.equalsIgnoreCase(narrow.getMnemonicString()) &&
                    narrow.getLength() == 2 && narrow.getScalar(0).getUnsignedValue() == 0x42 &&
                    instruction.getLength() == 3 && instruction.getScalar(0).getUnsignedValue() == 0x6060,
                    "RESET widths in " + name);
            }
        }
        else {
            check(instruction == null, "premature successor decode in " + name);
        }
    }

    private void rom(int address, int offset, int value) throws Exception {
        var at = toAddr(address);
        var memory = currentProgram.getMemory();
        var block = memory.getBlock(at);
        check(block.isRead() && !block.isWrite() && block.isExecute(), "ROM permissions at " + at);
        check(memory.getAddressSourceInfo(at).getFileOffset() == offset, "File offset at " + at);
        check((memory.getByte(at) & 255) == value, "ROM byte at " + at);
    }

    private void register(int address, String name, boolean read, boolean write) {
        var at = toAddr(address);
        var block = currentProgram.getMemory().getBlock(at);
        check(block != null && block.isVolatile() && !block.isExecute() && !block.isInitialized() &&
            block.isRead() == read && block.isWrite() == write, "MMIO permissions at " + at);
        check(block.isMapped() == (address > 0xffff), "MMIO bank alias at " + at);
        check(getSymbolAt(at).getName().equals(name), "MMIO symbol at " + at);
    }

    private void mmio() {
        register(0x2100, "INIDISP", false, true);
        register(0x802100, "INIDISP_80", false, true);
        register(0x2133, "SETINI", false, true);
        register(0x2134, "MPYL", true, false);
        register(0x3f213f, "STAT78_3F", true, false);
        register(0x2140, "APUIO0", true, true);
        register(0x2144, "APUIO0_2144", true, true);
        register(0xbf217f, "APUIO3_217F_BF", true, true);
        register(0x2180, "WMDATA", true, true);
        register(0x2183, "WMADDH", false, true);
        register(0x4016, "JOYSER0", true, true);
        var symbols = currentProgram.getSymbolTable();
        check(Arrays.stream(symbols.getSymbols(toAddr(0x4016))).anyMatch(s -> s.getName().equals("JOYOUT")), "JOYOUT");
        check(Arrays.stream(symbols.getSymbols(toAddr(0x210d))).anyMatch(s -> s.getName().equals("M7HOFS")), "M7HOFS");
        register(0x4017, "JOYSER1", true, false);
        register(0x4200, "NMITIMEN", false, true);
        register(0x420b, "MDMAEN", false, true);
        register(0x420c, "HDMAEN", false, true);
        register(0x420d, "MEMSEL", false, true);
        register(0x804210, "RDNMI_80", true, false);
        register(0x421f, "JOY4H", true, false);
        var mem = currentProgram.getMemory();
        for (int n = 0; n < 8; n++) {
            int start = 0x4300 + n * 16;
            register(start, "DMAP" + n, true, true);
            register(start + 5, "DAS" + n + "L", true, true);
            register(start + 10, "NTRL" + n, true, true);
            for (int i = 11; i < 16; i++) {
                check(mem.getBlock(toAddr(start + i)) == null, "unused DMA slot " + (start + i));
            }
        }
        for (int at : new int[] { 0x2184, 0x4015, 0x4018, 0x420e, 0x420f, 0x4220, 0x42ff, 0xbf437f, 0x4380 }) {
            check(mem.getBlock(toAddr(at)) == null, "MMIO hole " + at);
        }
        for (int bank = 0; bank < 256; bank++) {
            var block = mem.getBlock(toAddr((bank << 16) + 0x2100));
            check((block != null && block.isVolatile()) == ((bank & 0x40) == 0), "MMIO bank " + bank);
        }
    }

    private void hardwareReference(int pc, String name, RefType type) {
        var from = toAddr(pc);
        check(Arrays.stream(getReferencesFrom(from)).anyMatch(r -> {
            var symbol = getSymbolAt(r.getToAddress());
            return symbol != null && symbol.getName().equals(name) && r.getReferenceType() == type;
        }), "Missing " + name + " reference from " + getInstructionAt(from));
    }

    @Override
    protected void run() throws Exception {
        String name = currentProgram.getName();
        String mode = getScriptArgs()[0];
        var mem = currentProgram.getMemory();
        if (mode.equals("before") || mode.equals("flow")) {
            resetFlow(name, mode.equals("flow"));
        }
        else if (mode.equals("raw")) {
            check(currentProgram.getListing().getDefinedDataAt(toAddr(0xffe4)) == null &&
                getReferencesFrom(toAddr(0xffe4)).length == 0, "raw vector");
            for (String script : new String[] { "Flag65816XceCarryJoins.java", "Repair65816BankFallthrough.java",
                    "Repair65816CalleeWidths.java", "Repair65816Status.java",
                    "Recover65816DataReferences.java" }) {
                check(GhidraScriptUtil.findScriptByName(script) != null, "Missing installed script " + script);
            }
            check(currentProgram.getExecutableFormat().equals("Raw Binary"), "binary loader");
            check(mem.getBlocks().length == 1 && mem.getBlock(toAddr(0x7e0000)) == null, "raw map");
            check(!mem.getBlock(toAddr(0x2100)).isVolatile() && getSymbolAt(toAddr(0x2100)) == null, "raw MMIO");
        }
        else {
            check(currentProgram.getExecutableFormat().equals("SNES ROM"), "auto-selected loader");
            String[] fields = name.replace(".bin", "").split("-");
            boolean hi = fields[0].equals("hi");
            int prefix = Integer.parseInt(fields[1]);
            int size = Integer.parseInt(fields[2]);
            int code = prefix + (hi ? 0x8000 : 0);
            for (int addr : new int[] { 0x008000, 0x808000, hi ? 0xc08000 : 0x808000 }) {
                rom(addr, code, 0xa9);
            }
            int ramSize = fields.length == 4 ? 1024 << Integer.parseInt(fields[3].substring(3)) : 0;
            boolean fullBankRam = !hi && ramSize != 0 && size < 0x200000;
            if (!fullBankRam) {
                rom(0xffffff, prefix + size - 1, 0x72);
            }
            if (size > 0x10000) {
                rom(hi ? 0x410000 : 0x028000, prefix + 0x10000, 0x5a);
            }
            if (size == 0x180000) {
                rom(0x2fffff, 0x17ffff, 0x72);
                rom(0x308000, 0x100000, 0x83);
                rom(0x408000, 0, 0xa9);
            }
            if (size == 0x280000) {
                rom(0xe7ffff, prefix + 0x27ffff, 0x72);
                for (int bank : new int[] { 0xe8, 0xf0, 0xf8 }) {
                    rom(bank << 16, prefix + 0x200000, 0x83);
                }
            }
            for (int addr : new int[] { 0x002000, 0x006000, 0x8020ff, 0x9f7fff }) {
                check(mem.getBlock(toAddr(addr)) == null, "system hole " + addr);
            }
            mmio();
            if (!hi || ramSize == 0) {
                check(mem.getBlock(toAddr(0xbf7fff)) == null, "HiROM SRAM absent");
            }
            if (!hi && ramSize == 0) {
                check(mem.getBlock(toAddr(0x400000)) == null && mem.getBlock(toAddr(0xf00000)) == null,
                    "unverified LoROM lower windows");
            }
            if (ramSize > 0) {
                int backing = hi ? 0x206000 : 0x700000;
                var sram = mem.getBlock(toAddr(backing));
                check(sram.getStart().equals(toAddr(backing)) && sram.getSize() == ramSize &&
                    !sram.isInitialized() && !sram.isMapped() && sram.isRead() && sram.isWrite() &&
                    !sram.isExecute(), "physical SRAM");
                check(mem.getBlock(toAddr(hi ? 0x205fff : 0x6f7fff)) == null, "before SRAM window");
                int[] ends = hi ? new int[] { 0x207fff, 0x3f7fff, 0xa07fff, 0xbf7fff } :
                    new int[] { 0x707fff, 0x7d7fff, 0xf07fff, 0xff7fff };
                mem.convertToInitialized(sram, (byte) 0);
                mem.setByte(toAddr(ends[3]), (byte) 0x64);
                for (int end : ends) {
                    var block = mem.getBlock(toAddr(end));
                    check(block.isRead() && block.isWrite() && !block.isExecute() &&
                        mem.getByte(toAddr(end)) == 0x64, "SRAM alias at " + toAddr(end));
                }
                check(mem.getByte(toAddr(backing + ramSize - 1)) == 0x64 &&
                    mem.getByte(toAddr(backing)) == 0, "last SRAM byte");
                if (fullBankRam) {
                    check(mem.getByte(toAddr(0xffffff)) == 0x64 &&
                        !mem.getBlock(toAddr(0x708000)).isExecute(), "full-bank LoROM SRAM");
                }
                else if (!hi) {
                    rom(0x708000, prefix + 0x180000, 0);
                }
            }
            var vector = toAddr(0xfffc);
            var target = toAddr(0x8000);
            check(getDataAt(vector).getLength() == 2, "reset vector word");
            check(Arrays.stream(getReferencesFrom(vector)).anyMatch(r -> r.getToAddress().equals(target)),
                "reset reference");
            check(currentProgram.getSymbolTable().isExternalEntryPoint(target), "reset entry");
            check(getInstructionAt(target).getLength() == 2 &&
                getInstructionAt(target).getMnemonicString().equalsIgnoreCase("lda"), "reset decode");
            for (String field : new String[] { "ctx_EF", "ctx_MF", "ctx_XF" }) {
                var ctx = currentProgram.getProgramContext();
                check(BigInteger.ONE.equals(ctx.getValue(ctx.getRegister(field), target, false)), field);
            }
            if (mode.equals("analysis")) {
                var load = getInstructionAt(toAddr(0x8002));
                check(load != null && "LDX".equals(load.getMnemonicString()) &&
                    load.getLength() == 2 && load.getScalar(0).getUnsignedValue() == 0x17 &&
                    toAddr(0x8004).equals(load.getFallThrough()), "RESET successor: " + load);
                check(getInstructionAt(toAddr(0x8005)) == null, "spurious BRK inside STA");
                hardwareReference(0x8004, "INIDISP", RefType.WRITE);
                hardwareReference(0x8008, "RDNMI_80", RefType.READ);
                check(getInstructionAt(toAddr(0x800c)) != null, "auto-analysis missed JMP at 00:800C");
            }
            vectors(ramSize == 0, size == (hi ? 0x10000 : 0x8000));
            for (int bank : new int[] { 0, 0x80 }) {
                var branch = toAddr((bank << 16) + 0x800c);
                new DisassembleCommand(branch, new AddressSet(branch), false).applyTo(currentProgram, monitor);
                check(getInstructionAt(branch).getFlows()[0].equals(toAddr((bank << 16) + 0x8000)),
                    "bank-local JMP at " + branch);
            }
            if (mode.equals("analysis") && ramSize == 0) {
                nativeWidths();
            }
            var wram = mem.getBlock(toAddr(0x7fffff));
            check(wram.getStart().equals(toAddr(0x7e0000)) && wram.getSize() == 0x20000 &&
                !wram.isInitialized() && wram.isWrite() && !wram.isExecute(), "physical WRAM");
            var mirror = mem.getBlock(toAddr(0xbf0012));
            check(mirror.isMapped() && mirror.isWrite() && !mirror.isExecute(), "WRAM alias");
            mem.convertToInitialized(wram, (byte) 0);
            mem.setByte(toAddr(0xbf0012), (byte) 0x53);
            check(mem.getByte(toAddr(0x7e0012)) == 0x53 && mem.getByte(toAddr(0x12)) == 0x53,
                "WRAM alias write-through");
        }
        Files.createFile(Path.of(getScriptArgs()[1], name + "." + mode));
    }
}
