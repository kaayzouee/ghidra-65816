// @category 65816
import java.io.PrintStream;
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
import ghidra.program.model.symbol.SourceType;

public class Repair65816CalleeWidths extends GhidraScript {
    private int budget;

    private boolean trustedInput(Instruction i) {
        for (int n = 0; n < 48; n++) {
            if (currentProgram.getReferenceManager().getReferenceDestinationIterator(
                    new AddressSet(i.getMinAddress(), i.getMaxAddress()), true).hasNext()) {
                return false;
            }
            Address previous = i.getFallFrom();
            if (previous == null) {
                return true;
            }
            i = currentProgram.getListing().getInstructionAt(previous);
            if (!ordinary(i) || i.getFlowType().isCall()
                    || "PLP".equals(i.getMnemonicString()) || "XCE".equals(i.getMnemonicString())) {
                return false;
            }
        }
        return false;
    }

    private List<Address> isolatedBlock(Instruction call, int m, int x) throws Exception {
        List<Address> starts = new ArrayList<>();
        Address start = call.getFallThrough();
        Address at = start;
        Address end = null;
        for (int i = 0; i < 16; i++) {
            if (!currentProgram.getMemory().getAllInitializedAddressSet().contains(at)) {
                return null;
            }
            int opcode = currentProgram.getMemory().getByte(at) & 0xff;
            starts.add(at);
            if (opcode == 0xdb || opcode == 0x60 || opcode == 0x6b) {
                end = at;
                break;
            }
            int length = switch (opcode) {
                case 0x09, 0x29, 0x49, 0x69, 0x89, 0xa9, 0xc9, 0xe9 -> 3 - m;
                case 0xa0, 0xa2, 0xc0, 0xe0 -> 3 - x;
                case 0xea -> 1;
                default -> 0;
            };
            if (length == 0 || (at.getOffset() & 0xffff) + length > 0xffff) {
                return null;
            }
            at = at.add(length);
        }
        if (end == null || end.next() == null || starts.size() < 2) {
            return null;
        }
        Listing listing = currentProgram.getListing();
        for (Address address = start; address.compareTo(end) <= 0; address = address.next()) {
            if (currentProgram.getReferenceManager().hasReferencesTo(address)
                    || currentProgram.getSymbolTable().hasSymbol(address)
                    || !currentProgram.getEquateTable().getEquates(address).isEmpty()
                    || currentProgram.getBookmarkManager().getBookmarks(address).length != 0
                    || listing.getDefinedDataContaining(address) != null) {
                return null;
            }
            for (String name : List.of("ctx_MF", "ctx_XF", "ctx_EF", "ctx_carry")) {
                var flag = currentProgram.getRegister(name);
                BigInteger value = currentProgram.getProgramContext().getValue(flag, address, false);
                BigInteger expected = name.equals("ctx_carry") ? BigInteger.ZERO : call.getValue(flag, false);
                if (value != null && !value.equals(expected)) {
                    return null;
                }
            }
            CodeUnit unit = listing.getCodeUnitContaining(address);
            if (unit != null && (unit.getMinAddress().compareTo(start) < 0
                    || unit.getMaxAddress().compareTo(end) > 0)) {
                return null;
            }
            for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(address)) {
                if (ref.getSource().isHigherPriorityThan(SourceType.ANALYSIS)) {
                    return null;
                }
            }
            for (CommentType type : CommentType.values()) {
                if (listing.getComment(type, address) != null) {
                    return null;
                }
            }
            if (unit instanceof Instruction instruction && !ordinary(instruction)) {
                return null;
            }
        }
        return starts;
    }

    private boolean ordinary(Instruction instruction) {
        return instruction != null && !instruction.isLengthOverridden()
            && !instruction.isFallThroughOverridden()
            && (instruction.getAddress().getOffset() & 0xffff) + instruction.getLength() <= 0xffff
            && Arrays.equals(instruction.getFlows(), instruction.getDefaultFlows())
            && instruction.getFlowOverride() == FlowOverride.NONE
            && BigInteger.ZERO.equals(instruction.getValue(currentProgram.getRegister("ctx_EF"), false));
    }

    private int summarize(Instruction call, int widths, int depth) throws Exception {
        Address[] targets = call.getFlows();
        if (depth > 3 || !ordinary(call) || !call.getFlowType().isCall()
                || targets.length != 1 || !targets[0].isMemoryAddress()
                || !call.getAddress().getAddressSpace().equals(
                    currentProgram.getAddressFactory().getDefaultAddressSpace())) {
            return -1;
        }
        boolean near = "JSR".equals(call.getMnemonicString());
        if ((!near && !"JSL".equals(call.getMnemonicString()))
                || (call.getBytes()[0] & 0xff) != (near ? 0x20 : 0x22)) {
            return -1;
        }
        return follow(targets[0], near ? "RTS" : "RTL", widths, 0, 0, depth);
    }

    private int follow(Address at, String exit, int widths, int saved, int count, int depth) throws Exception {
        Listing listing = currentProgram.getListing();
        while (at != null && --budget >= 0) {
            monitor.checkCancelled();
            Instruction instruction = listing.getInstructionAt(at);
            if (!ordinary(instruction)) {
                return -1;
            }
            String mnemonic = instruction.getMnemonicString();
            if (exit.equals(mnemonic)) {
                return count == 0 ? widths : -1;
            }
            switch (mnemonic) {
                case "SEP", "REP" -> {
                    if (instruction.getLength() != 2) {
                        return -1;
                    }
                    int mask = instruction.getBytes()[1] & 0xff;
                    if (mask != 0x10 && mask != 0x20 && mask != 0x30) {
                        return -1;
                    }
                    widths = "SEP".equals(mnemonic) ? widths | mask : widths & ~mask;
                }
                case "PHP" -> {
                    if (++count > 4) {
                        return -1;
                    }
                    saved = (saved << 8) | widths;
                }
                case "PLP" -> {
                    if (count == 0) {
                        return -1;
                    }
                    widths = saved & 0x30;
                    saved >>>= 8;
                    count--;
                }
                case "JSR", "JSL" -> {
                    widths = summarize(instruction, widths, depth + 1);
                    if (widths < 0) {
                        return -1;
                    }
                }
                case "BRA", "BRL", "BCC", "BCS", "BNE", "BEQ", "BMI", "BPL", "BVC", "BVS" -> {
                    Address[] targets = instruction.getFlows();
                    if (targets.length != 1) {
                        return -1;
                    }
                    int taken = follow(targets[0], exit, widths, saved, count, depth);
                    if (taken < 0 || !instruction.getFlowType().isConditional()) {
                        return taken;
                    }
                    int other = follow(instruction.getFallThrough(), exit, widths, saved,
                        count, depth);
                    if (other >= 0 && taken != other) {
                        println("Conflicting returns from branch " + at + " (taken M/X bits "
                            + Integer.toHexString(taken) + ", fall-through "
                            + Integer.toHexString(other) + "). Check caller immediate widths.");
                    }
                    return taken == other ? taken : -1;
                }
                default -> {
                    return -1;
                }
            }
            at = instruction.getFallThrough();
        }
        return -1;
    }

    private boolean repair(Instruction call) throws Exception {
        Listing listing = currentProgram.getListing();
        var ef = currentProgram.getRegister("ctx_EF");
        Address continuation = call.getFallThrough();
        Instruction first = continuation == null ? null : listing.getInstructionAt(continuation);
        var mf = currentProgram.getRegister("ctx_MF");
        var xf = currentProgram.getRegister("ctx_XF");
        if (first == null || !trustedInput(call)) {
            return false;
        }
        BigInteger oldM = first.getValue(mf, false);
        BigInteger oldX = first.getValue(xf, false);
        if (oldM == null || oldX == null || !oldM.equals(call.getValue(mf, false))
                || !oldX.equals(call.getValue(xf, false))) {
            return false;
        }
        budget = 48;
        int input = oldM.intValue() * 32 + oldX.intValue() * 16;
        int widths = summarize(call, input, 0);
        if (widths < 0 || widths == input || !BigInteger.ZERO.equals(first.getValue(ef, false))) {
            return false;
        }
        int m = widths >> 5;
        int x = (widths >> 4) & 1;
        List<Address> starts = isolatedBlock(call, m, x);
        if (starts == null) {
            return false;
        }
        RegisterValue context = new RegisterValue(currentProgram.getLanguage().getContextBaseRegister())
            .assign(ef, BigInteger.ZERO)
            .assign(mf, BigInteger.valueOf(m))
            .assign(xf, BigInteger.valueOf(x));
        Address end = starts.getLast();
        int tx = currentProgram.startTransaction("Repair 65816 call widths");
        boolean commit = false;
        try {
            listing.clearCodeUnits(continuation, end, true);
            currentProgram.getProgramContext().setRegisterValue(continuation, continuation, context);
            DisassembleCommand disassemble = new DisassembleCommand(continuation,
                new AddressSet(continuation, end), true);
            disassemble.setInitialContext(context);
            if (!disassemble.applyTo(currentProgram, monitor)) {
                return false;
            }
            for (int i = 0; i < starts.size(); i++) {
                Instruction instruction = listing.getInstructionAt(starts.get(i));
                int size = i + 1 == starts.size()
                    ? 1 : (int) starts.get(i + 1).subtract(starts.get(i));
                if (instruction == null || instruction.getLength() != size
                        || !BigInteger.valueOf(m).equals(instruction.getValue(mf, false))
                        || !BigInteger.valueOf(x).equals(instruction.getValue(xf, false))
                        || !BigInteger.ZERO.equals(instruction.getValue(ef, false))) {
                    return false;
                }
            }
            monitor.checkCancelled();
            commit = true;
            return true;
        }
        finally {
            currentProgram.endTransaction(tx, commit);
        }
    }

    @Override
    protected void run() throws Exception {
        if (!currentProgram.getLanguage().getLanguageID().toString().startsWith("65816:")) {
            throw new IllegalArgumentException("Expected a 65816 program");
        }
        List<Address> calls = new ArrayList<>();
        for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
            monitor.checkCancelled();
            if (instruction.getFlowType().isCall()) {
                calls.add(instruction.getAddress());
            }
        }
        int repairs = 0;
        for (Address address : calls) {
            monitor.checkCancelled();
            Instruction instruction = currentProgram.getListing().getInstructionAt(address);
            if (instruction != null && repair(instruction)) {
                repairs++;
            }
        }
        if (getScriptArgs().length > 0) {
            try (PrintStream out = new PrintStream(getScriptArgs()[0])) {
                out.println("REPAIRED|" + repairs);
            }
        }
        println("65816 call continuations repaired: " + repairs);
    }
}
