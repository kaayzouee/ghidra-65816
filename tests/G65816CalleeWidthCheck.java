import java.io.PrintStream;
import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.RefType;

public class G65816CalleeWidthCheck extends GhidraScript {
    private Instruction require(long offset, String mnemonic) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(toAddr(offset));
        if (instruction == null || !mnemonic.equals(instruction.getMnemonicString())) {
            throw new AssertionError(String.format(
                "%06x: expected %s, got %s", offset, mnemonic, instruction));
        }
        return instruction;
    }

    @Override
    protected void run() throws Exception {
        var lang = currentProgram.getLanguage();
        RegisterValue native16 = new RegisterValue(lang.getContextBaseRegister());
        for (String register : new String[] { "ctx_MF", "ctx_XF", "ctx_EF" }) {
            native16 = native16.assign(lang.getRegister(register), BigInteger.ZERO);
        }

        for (long entry : new long[] { 0x8200, 0x8240, 0x8280, 0x82c0, 0x8300, 0x8340, 0x8380, 0x83c0, 0x8400, 0x8440, 0x8480, 0x84c0, 0x8500, 0x8540, 0x8580, 0x85c0, 0x8600, 0x8640 }) {
            Address start = toAddr(entry);
            DisassembleCommand command = new DisassembleCommand(start, null, true);
            command.setInitialContext(native16);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new AssertionError("Disassembly failed at " + start + ": "
                    + command.getStatusMsg());
            }
            createFunction(start, null);
        }

        analyzeAll(currentProgram);
        for (long entry : new long[] {0x8682, 0x86c0, 0x8700}) {
            DisassembleCommand command = new DisassembleCommand(toAddr(entry), null, true);
            command.setInitialContext(native16);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new AssertionError("Disassembly failed at " + toAddr(entry));
            }
        }
        Address branchStart = toAddr(0x8680);
        DisassembleCommand branch = new DisassembleCommand(branchStart,
            new AddressSet(branchStart, branchStart.add(1)), true);
        branch.setInitialContext(native16);
        if (!branch.applyTo(currentProgram, monitor)
                || !currentProgram.getReferenceManager().hasReferencesTo(toAddr(0x8683))
                || require(0x8682, "LDA").getLength() != 3) {
            throw new AssertionError("Missing overlapping caller branch");
        }
        currentProgram.getSymbolTable().createLabel(
            toAddr(0x8305), "PRESERVED_USER_CODE", SourceType.USER_DEFINED);
        currentProgram.getReferenceManager().addMemoryReference(
            toAddr(0x8605), toAddr(0x8600), RefType.DATA, SourceType.USER_DEFINED, 0);
        runScript("Repair65816CalleeWidths.java", new String[] { getScriptArgs()[1] });
        boolean preservedReference = false;
        for (var reference : currentProgram.getReferenceManager().getReferencesFrom(toAddr(0x8605))) {
            if (reference.getSource() == SourceType.USER_DEFINED
                    && reference.getToAddress().equals(toAddr(0x8600))) {
                preservedReference = true;
            }
        }
        if (!preservedReference) {
            throw new AssertionError("User-defined outgoing reference was deleted");
        }
        require(0x8202, "JSR");
        require(0x8210, "SEP");
        require(0x8212, "RTS");
        require(0x8242, "JSR");
        require(0x8250, "NOP");
        require(0x8251, "RTS");
        require(0x8282, "JSR");
        require(0x8290, "BNE");
        require(0x8292, "SEP");
        require(0x8294, "RTS");
        require(0x82c2, "JSR");
        require(0x82d0, "REP");
        require(0x82d2, "RTS");
        require(0x8302, "JSR");
        require(0x8310, "SEP");
        require(0x8342, "JSL");
        require(0x8350, "SEP");
        require(0x8352, "RTL");
        require(0x8390, "SEP");
        require(0x8392, "RTS");
        require(0x83d0, "REP");
        require(0x83d2, "RTS");
        require(0x8410, "SEP");
        require(0x8412, "RTS");
        require(0x8450, "SEP");
        require(0x8452, "RTS");
        require(0x8490, "REP");
        require(0x8492, "RTS");
        require(0x84d0, "SEP");
        require(0x84d2, "SEP");
        require(0x84d4, "RTS");
        require(0x8510, "REP");
        require(0x8512, "REP");
        require(0x8514, "RTS");
        require(0x8550, "SEP");
        require(0x8552, "REP");
        require(0x8554, "RTS");
        require(0x8590, "SEP");
        require(0x8592, "BNE");
        require(0x8594, "SEP");
        require(0x8596, "RTS");
        require(0x85d0, "SEP");
        require(0x85d2, "NOP");
        require(0x85d3, "SEP");
        require(0x85d5, "RTS");
        require(0x8602, "JSR");
        require(0x8610, "SEP");
        require(0x8612, "RTS");
        require(0x8642, "JSR");
        require(0x8650, "SEP");
        require(0x8652, "RTS");
        require(0x8648, "JSR");
        if (require(0x8688, "LDA").getLength() != 3
                || require(0x868b, "LDX").getLength() != 3) {
            throw new AssertionError("Overlapping caller continuation was repaired");
        }

        try (PrintStream out = new PrintStream(getScriptArgs()[0])) {
            for (long entry : new long[] { 0x8200, 0x8240, 0x8280, 0x82c0, 0x8300, 0x8340, 0x8380, 0x83c0, 0x8400, 0x8440, 0x8480, 0x84c0, 0x8500, 0x8540, 0x8580, 0x85c0, 0x8600, 0x8640, 0x86c0, 0x8700 }) {
                long postCall = entry + (entry == 0x8340 ? 6 : 5);
                Instruction lda = require(postCall, "LDA");
                Instruction ldx = currentProgram.getListing().getInstructionAt(toAddr(postCall + 2));
                if (ldx == null || !"LDX".equals(ldx.getMnemonicString())) {
                    ldx = currentProgram.getListing().getInstructionAt(toAddr(postCall + 3));
                }
                int indexLength = ldx != null && "LDX".equals(ldx.getMnemonicString())
                    ? ldx.getLength() : 0;
                out.printf("%06x|%d|%d%n", entry, lda.getLength(), indexLength);
            }
        }
    }
}
