import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.program.model.address.AddressSet;

public class G65816SnesCheck extends GhidraScript {
    private void check(boolean condition, String detail) {
        if (!condition) {
            throw new AssertionError(detail);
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

    private void hardwareReference(int pc, String name) {
        var from = toAddr(pc);
        check(Arrays.stream(getReferencesFrom(from)).anyMatch(r -> {
            var symbol = getSymbolAt(r.getToAddress());
            return symbol != null && symbol.getName().equals(name);
        }), "Missing " + name + " reference from " + getInstructionAt(from));
    }

    @Override
    protected void run() throws Exception {
        String name = currentProgram.getName();
        String mode = getScriptArgs()[0];
        var mem = currentProgram.getMemory();
        if (mode.equals("raw")) {
            for (String script : new String[] { "Flag65816XceCarryJoins.java", "Repair65816BankFallthrough.java",
                    "Repair65816CalleeWidths.java" }) {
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
                check(getInstructionAt(toAddr(0x8002)) != null, "auto-analysis missed JMP at 00:8002");
                check(disassemble(toAddr(0x8010)), "MMIO instructions");
                analyzeChanges(currentProgram);
                hardwareReference(0x8010, "INIDISP");
                hardwareReference(0x8014, "RDNMI_80");
            }
            for (int bank : new int[] { 0, 0x80 }) {
                var branch = toAddr((bank << 16) + 0x8002);
                new DisassembleCommand(branch, new AddressSet(branch), false).applyTo(currentProgram, monitor);
                check(getInstructionAt(branch).getFlows()[0].equals(toAddr((bank << 16) + 0x8000)),
                    "bank-local JMP at " + branch);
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
