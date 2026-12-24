// @category 65816
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;

public class Repair65816Status extends GhidraScript {
    private static final int CARRY = -1;
    private static final int INPUT = -2;
    private static final int UNKNOWN = -3;
    private Listing listing;
    private int budget;

    private int bit(Instruction instruction, String name) {
        BigInteger value = instruction.getValue(currentProgram.getRegister(name), false);
        return value == null ? UNKNOWN : value.intValue();
    }

    private boolean ordinary(Instruction instruction) {
        return instruction != null && !instruction.isLengthOverridden()
            && !instruction.isFallThroughOverridden()
            && instruction.getFlowOverride() == FlowOverride.NONE
            && instruction.getAddress().getAddressSpace().equals(
                currentProgram.getAddressFactory().getDefaultAddressSpace())
            && (instruction.getAddress().getOffset() & 0xffff) + instruction.getLength() <= 0xffff
            && (instruction.getLength() == 1 || !currentProgram.getReferenceManager()
                .getReferenceDestinationIterator(new AddressSet(instruction.getMinAddress().next(),
                    instruction.getMaxAddress()), true).hasNext());
    }

    private int before(Instruction at, int slot, int mask) throws Exception {
        if (--budget < 0 || slot > 15 || !ordinary(at)) {
            return UNKNOWN;
        }
        monitor.checkCancelled();
        Address address = at.getAddress();
        if (currentProgram.getFunctionManager().getFunctionAt(address) != null
                || currentProgram.getSymbolTable().isExternalEntryPoint(address)) {
            return UNKNOWN;
        }
        Address previous = at.getFallFrom();
        Integer result = null;
        if (previous != null) {
            result = through(listing.getInstructionAt(previous), slot, mask, false);
            if (result == UNKNOWN) {
                return UNKNOWN;
            }
        }
        for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(address)) {
            if ((slot == INPUT && mask != 0) || !ref.getReferenceType().isJump()
                    || ref.getReferenceType().isComputed()) {
                return UNKNOWN;
            }
            Instruction source = listing.getInstructionAt(ref.getFromAddress());
            if (!ordinary(source) || !Arrays.asList(source.getDefaultFlows()).contains(address)) {
                return UNKNOWN;
            }
            int incoming = through(source, slot, mask, true);
            if (incoming == UNKNOWN || (result != null && result != incoming)) {
                return UNKNOWN;
            }
            result = incoming;
        }
        return result != null ? result : (slot == INPUT ? 0 : UNKNOWN);
    }

    private int through(Instruction i, int slot, int mask, boolean taken) throws Exception {
        if (!ordinary(i) || i.getFlowType().isCall() || i.getFlowType().isComputed()) {
            return UNKNOWN;
        }
        String op = i.getMnemonicString();
        if (slot == INPUT) {
            if (op.equals("XCE")) {
                return mask == 0 && before(i, CARRY, 1) == 0 ? 0 : UNKNOWN;
            }
            if (bit(i, "ctx_EF") != 0 || (op.equals("PLP") && mask != 0)) {
                return UNKNOWN;
            }
            if (op.equals("REP") || op.equals("SEP")) {
                mask &= ~i.getBytes()[1];
            }
            else if (immediate(i.getBytes()[0] & 255, 0) != 0) {
                mask = 0x30;
            }
            return before(i, INPUT, mask);
        }
        if (immediate(i.getBytes()[0] & 255, 0) != 0 && before(i, INPUT, 0x30) == UNKNOWN) {
            return UNKNOWN;
        }
        if (slot == CARRY) {
            switch (op) {
                case "BCC": return taken ? 0 : 1;
                case "BCS": return taken ? 1 : 0;
                case "SEC": return 1;
                case "CLC": return 0;
                case "REP", "SEP":
                    if ((i.getBytes()[1] & 1) != 0) {
                        return op.equals("SEP") ? 1 : 0;
                    }
                    break;
                case "PLP": return bit(i, "ctx_EF") == 0 ? before(i, 0, 1) : UNKNOWN;
                case "ADC", "SBC", "CMP", "CPX", "CPY", "ASL", "LSR", "ROL", "ROR",
                     "XCE", "BRK", "COP", "WAI", "STP", "RTI":
                    return UNKNOWN;
            }
            return before(i, CARRY, 1);
        }
        if (bit(i, "ctx_EF") != 0) {
            return UNKNOWN;
        }
        switch (op) {
            case "PHP":
                if (slot == 0) {
                    if (before(i, INPUT, mask & 0x30) == UNKNOWN) {
                        return UNKNOWN;
                    }
                    if (mask == 1) {
                        return before(i, CARRY, 1);
                    }
                    int m = bit(i, "ctx_MF");
                    int x = bit(i, "ctx_XF");
                    return m < 0 || x < 0 ? UNKNOWN : (m << 5) | (x << 4);
                }
                slot--;
                break;
            case "PEA":
                if (slot < 2) {
                    return before(i, INPUT, 0) == UNKNOWN ? UNKNOWN : i.getBytes()[slot + 1] & mask;
                }
                slot -= 2;
                break;
            case "PLP", "PLB": slot++; break;
            case "PLD": slot += 2; break;
            case "PHB", "PHK": slot--; break;
            case "PHD", "PER", "PEI": slot -= 2; break;
            case "PHA", "PLA", "PHX", "PLX", "PHY", "PLY":
                int width = bit(i, op.endsWith("A") ? "ctx_MF" : "ctx_XF");
                if (width < 0 || before(i, INPUT, 0x30) == UNKNOWN) {
                    return UNKNOWN;
                }
                slot += op.startsWith("PH") ? width - 2 : 2 - width;
                break;
            case "NOP", "REP", "SEP", "CLC", "SEC", "CLV", "CLD", "SED", "CLI", "SEI",
                 "LDA", "LDX", "LDY", "AND", "ORA", "EOR", "BIT", "ADC", "SBC",
                 "CMP", "CPX", "CPY", "TAX", "TAY", "TXA", "TYA", "TXY", "TYX",
                 "INX", "INY", "DEX", "DEY", "XBA", "BRA", "BRL", "BCC", "BCS",
                 "BEQ", "BNE", "BMI", "BPL", "BVS", "BVC":
                break;
            default: return UNKNOWN;
        }
        return slot < 0 ? UNKNOWN : before(i, slot, mask);
    }

    private boolean isolated(Address start, Address end, Instruction source) {
        var refs = currentProgram.getReferenceManager();
        for (Address a = start; a.compareTo(end) <= 0; a = a.next()) {
            Instruction old = listing.getInstructionContaining(a);
            if (!ordinary(old) || old.getMinAddress().compareTo(start) < 0
                    || old.getMaxAddress().compareTo(end) > 0
                    || currentProgram.getSymbolTable().hasSymbol(a)
                    || !currentProgram.getEquateTable().getEquates(a).isEmpty()
                    || currentProgram.getFunctionManager().getFunctionContaining(a) != null
                    || currentProgram.getBookmarkManager().getBookmarks(a).length != 0
                    || refs.hasReferencesTo(a) || refs.getReferencesFrom(a).length != 0) {
                return false;
            }
            for (CommentType type : CommentType.values()) {
                if (listing.getComment(type, a) != null) {
                    return false;
                }
            }
            for (String name : List.of("ctx_EF", "ctx_MF", "ctx_XF", "ctx_carry")) {
                var reg = currentProgram.getRegister(name);
                var value = currentProgram.getProgramContext().getValue(reg, a, false);
                BigInteger expected = switch (name) {
                    case "ctx_EF", "ctx_carry" -> BigInteger.ZERO;
                    default -> source.getValue(reg, false);
                };
                if (value != null && !value.equals(expected)) {
                    return false;
                }
            }
        }
        return true;
    }

    private int immediate(int op, int widths) {
        return switch (op) {
            case 0x09, 0x29, 0x49, 0x69, 0x89, 0xa9, 0xc9, 0xe9 -> (widths & 32) == 0 ? 3 : 2;
            case 0xa0, 0xa2, 0xc0, 0xe0 -> (widths & 16) == 0 ? 3 : 2;
            default -> 0;
        };
    }

    private boolean repair(Instruction source, int widths, int e) throws Exception {
        Address start = source.getFallThrough();
        Instruction next = start == null ? null : listing.getInstructionAt(start);
        if (next == null || (bit(next, "ctx_EF") == e && bit(next, "ctx_MF") == (widths >> 5)
                && bit(next, "ctx_XF") == ((widths >> 4) & 1))) {
            return false;
        }
        List<Address> starts = new ArrayList<>();
        Address end = start;
        while (true) {
            if (starts.size() == 16 || listing.getInstructionContaining(end) == null) {
                return false;
            }
            int op = currentProgram.getMemory().getByte(end) & 255;
            if (op == 0x60 || op == 0x6b || op == 0xdb) {
                break;
            }
            int length = switch (op) {
                case 0xea -> 1;
                case 0xc2, 0xe2 -> e == 1 ? 2 : 0;
                default -> immediate(op, widths);
            };
            if (length == 0 || (end.getOffset() & 0xffff) + length > 0xffff) {
                return false;
            }
            starts.add(end);
            end = end.add(length);
        }
        if (starts.isEmpty() || end.next() == null || !isolated(start, end, source)) {
            return false;
        }
        starts.add(end);
        RegisterValue context = new RegisterValue(currentProgram.getLanguage().getContextBaseRegister())
            .assign(currentProgram.getRegister("ctx_EF"), BigInteger.valueOf(e))
            .assign(currentProgram.getRegister("ctx_MF"), BigInteger.valueOf(widths >> 5))
            .assign(currentProgram.getRegister("ctx_XF"), BigInteger.valueOf((widths >> 4) & 1));
        int tx = currentProgram.startTransaction("Restore 65816 status");
        boolean commit = false;
        try {
            listing.clearCodeUnits(start, end, true);
            currentProgram.getProgramContext().setRegisterValue(start, start, context);
            DisassembleCommand command = new DisassembleCommand(start, new AddressSet(start, end), true);
            command.setInitialContext(context);
            if (!command.applyTo(currentProgram, monitor)) {
                return false;
            }
            for (int n = 0; n < starts.size(); n++) {
                monitor.checkCancelled();
                Address address = starts.get(n);
                Instruction actual = listing.getInstructionAt(address);
                long length = address.equals(end) ? 1 : starts.get(n + 1).subtract(address);
                if (actual == null || actual.getLength() != length || bit(actual, "ctx_EF") != e
                        || bit(actual, "ctx_MF") != (widths >> 5)
                        || bit(actual, "ctx_XF") != ((widths >> 4) & 1)) {
                    return false;
                }
            }
            commit = true;
            return true;
        }
        finally {
            currentProgram.endTransaction(tx, commit);
        }
    }

    @Override
    protected void run() throws Exception {
        if (!currentProgram.getLanguageID().toString().startsWith("65816:")) {
            throw new IllegalArgumentException("Expected a 65816 program");
        }
        listing = currentProgram.getListing();
        List<Address> candidates = new ArrayList<>();
        for (Instruction i : listing.getInstructions(true)) {
            monitor.checkCancelled();
            if ("PLP".equals(i.getMnemonicString()) || "XCE".equals(i.getMnemonicString())) {
                candidates.add(i.getAddress());
            }
        }
        int repairs = 0;
        for (Address address : candidates) {
            monitor.checkCancelled();
            Instruction i = listing.getInstructionAt(address);
            if (!ordinary(i) || bit(i, "ctx_EF") < 0 || bit(i, "ctx_MF") < 0 || bit(i, "ctx_XF") < 0) {
                continue;
            }
            budget = 48;
            boolean xce = "XCE".equals(i.getMnemonicString());
            if (!xce && (!"PLP".equals(i.getMnemonicString()) || bit(i, "ctx_EF") == 1)) {
                continue;
            }
            int result = xce ? before(i, CARRY, 1) : before(i, 0, 0x30);
            if (result == UNKNOWN) {
                println(address + " " + i + " unresolved. Check incoming paths and stack.");
            }
            else if ((!xce || result == 1) && repair(i, xce ? 0x30 : result, xce ? 1 : 0)) {
                repairs++;
            }
        }
        println("65816 status continuations repaired: " + repairs);
    }
}
