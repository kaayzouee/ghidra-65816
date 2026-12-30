import java.io.PrintStream;
import java.math.BigInteger;
import java.util.HexFormat;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class G65816IssueCheck extends GhidraScript {
    private String listingSnapshot(Register context) {
        StringBuilder result = new StringBuilder();
        for (Instruction i : currentProgram.getListing().getInstructions(true)) {
            result.append(i.getAddress()).append('|').append(i.getLength()).append('|')
                .append(i).append('|').append(i.getRegisterValue(context)).append('\n');
        }
        return result.toString();
    }

    private void checkWidth(long offset, int length, int m, int x, int e) {
        Instruction i = currentProgram.getListing().getInstructionAt(toAddr(offset));
        if (i == null || !"LDA".equals(i.getMnemonicString()) || i.getLength() != length
                || !BigInteger.valueOf(m).equals(i.getValue(currentProgram.getRegister("ctx_MF"), false))
                || !BigInteger.valueOf(x).equals(i.getValue(currentProgram.getRegister("ctx_XF"), false))
                || !BigInteger.valueOf(e).equals(i.getValue(currentProgram.getRegister("ctx_EF"), false))) {
            throw new AssertionError("Unexpected status or LDA length at " + toAddr(offset));
        }
    }

    private void checkStatusRecovery(RegisterValue native16) throws Exception {
        for (long entry : new long[] {0x8280, 0x8290, 0x82a3, 0x82b0, 0x82c0, 0x82d0,
                0x82e0}) {
            DisassembleCommand command = new DisassembleCommand(toAddr(entry), null, true);
            command.setInitialContext(native16);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new AssertionError("Status disassembly failed at " + toAddr(entry));
            }
        }
        Address start = toAddr(0x82a0);
        DisassembleCommand branch = new DisassembleCommand(start,
            new AddressSet(start, start.add(2)), true);
        branch.setInitialContext(native16);
        if (!branch.applyTo(currentProgram, monitor)
                || !currentProgram.getReferenceManager().hasReferencesTo(toAddr(0x82a4))) {
            throw new AssertionError("Missing overlapping branch before XCE");
        }
        checkWidth(0x82a3, 3, 0, 0, 0);
        checkWidth(0x8284, 2, 1, 1, 0);
        checkWidth(0x8295, 3, 0, 0, 0);
        checkWidth(0x82a9, 3, 0, 0, 0);
        checkWidth(0x82b4, 3, 0, 0, 0);
        checkWidth(0x82c5, 3, 0, 0, 0);
        checkWidth(0x82d6, 2, 1, 1, 0);
        checkWidth(0x82e5, 2, 1, 1, 0);

        runScript("Repair65816Status.java");
        checkWidth(0x8284, 3, 0, 0, 0);
        checkWidth(0x8295, 2, 1, 1, 1);
        checkWidth(0x82a9, 3, 0, 0, 0);
        checkWidth(0x82b4, 2, 1, 0, 0);
        checkWidth(0x82c5, 2, 1, 0, 0);
        checkWidth(0x82d6, 3, 0, 0, 0);
        checkWidth(0x82e5, 2, 1, 1, 0);
    }

    private void checkDataReference(long from, long target, SourceType source) {
        Instruction i = getInstructionAt(toAddr(from));
        if (i == null || !"LDA".equals(i.getMnemonicString())) {
            throw new AssertionError("Missing LDA at " + toAddr(from));
        }
        Reference[] refs = i.getReferencesFrom();
        if (target < 0 ? refs.length != 0
                : refs.length != 1 || !refs[0].getToAddress().equals(toAddr(target))
                    || refs[0].getOperandIndex() != 0 || refs[0].getReferenceType() != RefType.READ
                    || refs[0].getSource() != source) {
            throw new AssertionError("Unexpected data reference at " + toAddr(from));
        }
    }

    private void checkDataRecovery(RegisterValue native16) throws Exception {
        var memory = currentProgram.getMemory();
        memory.createInitializedBlock("data-test-80", toAddr(0x808000), 0x140, (byte) 0, monitor, false);
        memory.createInitializedBlock("data-test-81", toAddr(0x818000), 0x140, (byte) 0, monitor, false);
        memory.createInitializedBlock("data-test-dp", toAddr(0x1200), 0x100, (byte) 0, monitor, false);
        long[] entries = {0x808040, 0x818000, 0x818010, 0x808050,
            0x808000, 0x808010, 0x808020, 0x808030};
        String[] code = {
            "4b ab 60",                    // Same-bank RTS
            "4b ab 60",                    // Other-bank RTS
            "4b ab 6b",                    // Other-bank RTL
            "5c 00 80 81",                 // JML to other-bank RTS
            "20 40 80 ad 20 81 60",        // JSR, LDA
            "20 50 80 ad 20 81 60",        // JSR to bank-changing tail jump
            "22 10 80 81 ad 20 81 60",     // JSL, LDA
            "f4 00 12 2b a5 34 60",        // PEA, PLD, LDA
        };
        for (int n = 0; n < entries.length; n++) {
            memory.setBytes(toAddr(entries[n]), HexFormat.ofDelimiter(" ").parseHex(code[n]));
        }
        for (long entry : entries) {
            if (getInstructionAt(toAddr(entry)) != null) {
                continue;
            }
            DisassembleCommand command = new DisassembleCommand(toAddr(entry), null, true);
            command.setInitialContext(native16);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new AssertionError("Reference recovery disassembly failed at " + toAddr(entry));
            }
        }
        for (long from : new long[] {0x808003, 0x808013, 0x808024, 0x808034}) {
            checkDataReference(from, -1, null);
        }

        runScript("Recover65816DataReferences.java");
        checkDataReference(0x808003, 0x808120, SourceType.ANALYSIS);
        checkDataReference(0x808013, -1, null);
        checkDataReference(0x808024, 0x818120, SourceType.ANALYSIS);
        checkDataReference(0x808034, 0x1234, SourceType.ANALYSIS);

        currentProgram.getReferenceManager().addMemoryReference(toAddr(0x808003),
            toAddr(0x808122), RefType.READ, SourceType.USER_DEFINED, 0);
        runScript("Recover65816DataReferences.java");
        checkDataReference(0x808003, 0x808122, SourceType.USER_DEFINED);
        checkDataReference(0x808013, -1, null);
        checkDataReference(0x808024, 0x818120, SourceType.ANALYSIS);
        checkDataReference(0x808034, 0x1234, SourceType.ANALYSIS);
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        try (PrintStream out = new PrintStream(args[0])) {
            var lang = currentProgram.getLanguage();
            Register context = lang.getContextBaseRegister();
            RegisterValue value = new RegisterValue(context);
            for (String name : new String[] { "ctx_MF", "ctx_XF", "ctx_EF" }) {
                value = value.assign(lang.getRegister(name), BigInteger.ONE);
            }

            Address entry = toAddr(Long.parseLong(args[1], 16));
            DisassembleCommand command = new DisassembleCommand(entry, null, true);
            command.setInitialContext(value);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new IllegalStateException("Disassembly failed: " + command.getStatusMsg());
            }
            RegisterValue subroutineContext = value;
            for (String name : new String[] { "ctx_MF", "ctx_XF", "ctx_EF" }) {
                subroutineContext = subroutineContext.assign(lang.getRegister(name), BigInteger.ZERO);
            }
            Address decompileAddress = toAddr(Long.parseLong(args[2], 16));
            if (currentProgram.getListing().getInstructionAt(decompileAddress) == null) {
                DisassembleCommand subroutineCommand =
                        new DisassembleCommand(decompileAddress, null, true);
                subroutineCommand.setInitialContext(subroutineContext);
                if (!subroutineCommand.applyTo(currentProgram, monitor)) {
                    throw new IllegalStateException(
                            "Subroutine disassembly failed: " + subroutineCommand.getStatusMsg());
                }
            }
            long[] xceStarts = {0x8100, 0x8110, 0x8120, 0x8130, 0x8140, 0x8150};
            int[] xceModes = {0, 1, 0, 1, 0, 1};
            int[] ldaOffsets = {4, 4, 4, 4, 5, 5};
            int[] ldaLengths = {2, 2, 3, 3, 2, 3};
            for (int i = 0; i < xceStarts.length; i++) {
                RegisterValue initial = new RegisterValue(context);
                for (String name : new String[] { "ctx_MF", "ctx_XF", "ctx_EF" }) {
                    initial = initial.assign(lang.getRegister(name),
                        BigInteger.valueOf(xceModes[i]));
                }
                Address start = toAddr(xceStarts[i]);
                DisassembleCommand xceCommand = new DisassembleCommand(start, null, true);
                xceCommand.setInitialContext(initial);
                if (!xceCommand.applyTo(currentProgram, monitor)) {
                    throw new AssertionError("XCE sequence did not disassemble at " + start);
                }
                Address ldaAddress = toAddr(xceStarts[i] + ldaOffsets[i]);
                Instruction lda = currentProgram.getListing().getInstructionAt(ldaAddress);
                if (lda == null || !"LDA".equals(lda.getMnemonicString())
                        || lda.getLength() != ldaLengths[i]) {
                    throw new AssertionError("Wrong decode after XCE at " + ldaAddress
                        + ": expected LDA/" + ldaLengths[i] + ", got " + lda);
                }
            }

            for (int i = 0; i < 2; i++) {
                long startOffset = 0x8160 + i * 0x10;
                RegisterValue initial = new RegisterValue(context);
                for (String name : new String[] { "ctx_MF", "ctx_XF", "ctx_EF" }) {
                    initial = initial.assign(lang.getRegister(name), BigInteger.ZERO);
                }
                DisassembleCommand branchCommand = new DisassembleCommand(
                    toAddr(startOffset), null, true);
                branchCommand.setInitialContext(initial);
                if (!branchCommand.applyTo(currentProgram, monitor)) {
                    throw new AssertionError("XCE branch disassembly failed at " + startOffset);
                }
                Instruction branch = currentProgram.getListing().getInstructionAt(
                    toAddr(startOffset + 1));
                String expectedBranch = i == 0 ? "BRA" : "BNE";
                if (branch == null || !expectedBranch.equals(branch.getMnemonicString())) {
                    throw new AssertionError("Expected " + expectedBranch + " at "
                        + toAddr(startOffset + 1));
                }
                Instruction sec = currentProgram.getListing().getInstructionAt(
                    toAddr(startOffset + 3));
                if (i == 0 && sec != null) {
                    throw new AssertionError("Unreachable SEC was disassembled");
                }
                if (i == 1 && (sec == null || !"SEC".equals(sec.getMnemonicString()))) {
                    throw new AssertionError("Conditional fallthrough did not reach SEC");
                }
                Instruction xce = currentProgram.getListing().getInstructionAt(
                    toAddr(startOffset + 4));
                Instruction lda = currentProgram.getListing().getInstructionAt(
                    toAddr(startOffset + 7));
                if (xce == null || !"XCE".equals(xce.getMnemonicString())
                        || lda == null || !"LDA".equals(lda.getMnemonicString())) {
                    throw new AssertionError("XCE or following LDA missing after branch");
                }
                if (i == 0 && lda.getLength() != 3) {
                    throw new AssertionError("BRA bypass should decode native LDA/3, got "
                        + lda.getLength());
                }
                if (i == 1) {
                    out.printf("XCE_BRANCH|%d%n", lda.getLength());
                }
            }

            createFunction(entry, "reset");
            Function function = getFunctionAt(decompileAddress);
            if (function == null) {
                function = createFunction(decompileAddress, null);
            }
            analyzeAll(currentProgram);

            for (long offset : new long[] {0x8240, 0x8250}) {
                DisassembleCommand joinCommand = new DisassembleCommand(toAddr(offset), null, true);
                joinCommand.setInitialContext(subroutineContext);
                if (!joinCommand.applyTo(currentProgram, monitor)) {
                    throw new AssertionError("Join disassembly failed: " + joinCommand.getStatusMsg());
                }
            }

            String before = listingSnapshot(context);
            runScript("Explore65816Variants.java", new String[] { "008240", "000", args[3] });
            if (!before.equals(listingSnapshot(context))) {
                throw new AssertionError("Variant exploration changed the listing or decode context");
            }

            for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
                int selfReferences = 0;
                for (Reference reference : instruction.getReferencesFrom()) {
                    Address target = reference.getToAddress();
                    if (target.isMemoryAddress()
                            && target.compareTo(instruction.getMinAddress()) >= 0
                            && target.compareTo(instruction.getMaxAddress()) <= 0) {
                        selfReferences++;
                    }
                }
                out.printf("%06x|%d|%d|%s%n", instruction.getAddress().getOffset(),
                        selfReferences, instruction.getLength(), instruction.getMnemonicString());
            }

            checkStatusRecovery(subroutineContext);
            out.println("STATUS_RECOVERY|PASS");

            DecompInterface decompiler = new DecompInterface();
            try {
                decompiler.openProgram(currentProgram);
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                out.println("=== decompile");
                out.println(result.decompileCompleted()
                        ? result.getDecompiledFunction().getC()
                        : "FAILED " + result.getErrorMessage());
            } finally {
                decompiler.dispose();
            }
            checkDataRecovery(subroutineContext);
            out.println("DATA_RECOVERY|PASS");
        }
    }
}