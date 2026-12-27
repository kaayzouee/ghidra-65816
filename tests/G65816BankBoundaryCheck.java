import java.io.PrintStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.processors.sleigh.SleighParserContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.block.SimpleBlockModel;
import ghidra.program.model.block.FollowFlow;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.lang.ProcessorContext;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.InstructionContext;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

/**
 * Characterize 65816 instruction-byte fetch and fall-through at program-bank boundaries.
 *
 * Boundary instructions contrast bytes in the next linear bank with distinct bytes at the
 * architecturally wrapped start of their current bank:
 * - LDA absolute at $0A:FFFF and $00:FFFE (three bytes)
 * - LDA immediate at $02:FFFF (two bytes)
 * - NOP at $04:FFFF (one byte)
 */
public class G65816BankBoundaryCheck extends GhidraScript {
    private MemoryBlock createExecutableBlock(
            Memory memory, String name, long start, int length, byte initialValue)
            throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name, toAddr(start), length, initialValue, monitor, false);
        block.setRead(true);
        block.setExecute(true);
        return block;
    }

    private void setBytes(Memory memory, long start, byte[] bytes) throws Exception {
        for (int i = 0; i < bytes.length; i++) {
            memory.setByte(toAddr(start + i), bytes[i]);
        }
    }

    private void disassembleAndPrint(
            PrintStream out, Memory memory, long entryOffset, long wrappedAddress, String label,
            RegisterValue context) throws Exception {
        Address entry = toAddr(entryOffset);
        DisassembleCommand command = new DisassembleCommand(entry, null, false);
        command.setInitialContext(context);
        if (!command.applyTo(currentProgram, monitor)) {
            throw new IllegalStateException(
                "Disassembly failed at " + entry + ": " + command.getStatusMsg());
        }

        Instruction instruction = currentProgram.getListing().getInstructionAt(entry);
        if (instruction == null) {
            throw new AssertionError("No instruction decoded at " + entry);
        }
        byte[] bytes = instruction.getBytes();
        Address fallThrough = instruction.getFallThrough();
        out.printf("case=%s|entry=%06x|mnemonic=%s|length=%d|bytes=",
            label, entry.getOffset(), instruction.getMnemonicString(),
            instruction.getLength());
        for (byte value : bytes) {
            out.printf("%02x", value & 0xff);
        }
        out.printf("|wrapped=%02x|fallthrough=%06x%n",
            memory.getByte(toAddr(wrappedAddress)) & 0xff, fallThrough.getOffset());
    }

    private void checkBankStartCoexistence(
            PrintStream out, RegisterValue context) throws Exception {
        Address bank0Instruction = toAddr(0x00fffe);
        Address bank1Instruction = toAddr(0x010000);
        DisassembleCommand command = new DisassembleCommand(bank1Instruction, null, false);
        command.setInitialContext(context);

        boolean applied = false;
        String status = "not-run";
        try {
            applied = command.applyTo(currentProgram, monitor);
            status = String.valueOf(command.getStatusMsg());
        }
        catch (Exception exception) {
            status = exception.getClass().getSimpleName();
        }

        Instruction bank0 = currentProgram.getListing().getInstructionAt(bank0Instruction);
        Instruction bank1 = currentProgram.getListing().getInstructionAt(bank1Instruction);
        boolean bank1IsNop = bank1 != null && "NOP".equals(bank1.getMnemonicString());
        boolean coexist = bank0 != null && bank1IsNop;
        out.printf(
            "case=coexist|coexists=%d|bank0_inst=%d|bank1_inst=%d|bank1_mnemonic=%s|command_applied=%d|command_status=%s%n",
            coexist ? 1 : 0, bank0 != null ? 1 : 0, bank1 != null ? 1 : 0,
            bank1 != null ? bank1.getMnemonicString() : "none",
            applied ? 1 : 0, status.replace('|', '/').replace(' ', '_'));
    }

    /**
     * Experimental parser-only adapter: fetch instruction bytes from the same PBR while
     * wrapping the low 16-bit PC. This proves byte selection is possible at the Language.parse
     * boundary; it does not fix the normal disassembler or Ghidra's contiguous code-unit model.
     */
    private static class BankWrappedMemBuffer implements MemBuffer {
        private final Memory memory;
        private final Address start;

        BankWrappedMemBuffer(Memory memory, Address start) {
            this.memory = memory;
            this.start = start;
        }

        private Address addressAt(int offset) {
            long bankBase = start.getOffset() & ~0xffffL;
            long pc = (start.getOffset() + offset) & 0xffffL;
            return start.getAddressSpace().getAddress(bankBase | pc);
        }

        @Override
        public byte getByte(int offset) throws ghidra.program.model.mem.MemoryAccessException {
            return memory.getByte(addressAt(offset));
        }

        @Override
        public int getBytes(byte[] bytes, int offset) {
            int count = 0;
            for (int i = 0; i < bytes.length; i++) {
                try {
                    bytes[i] = getByte(offset + i);
                    count++;
                }
                catch (ghidra.program.model.mem.MemoryAccessException e) {
                    break;
                }
            }
            return count;
        }

        @Override public Address getAddress() { return start; }
        @Override public Memory getMemory() { return memory; }
        @Override public boolean isBigEndian() { return false; }

        @Override
        public short getShort(int offset) throws ghidra.program.model.mem.MemoryAccessException {
            return (short) readUnsigned(offset, 2);
        }

        @Override
        public int getInt(int offset) throws ghidra.program.model.mem.MemoryAccessException {
            return (int) readUnsigned(offset, 4);
        }

        @Override
        public long getLong(int offset) throws ghidra.program.model.mem.MemoryAccessException {
            return readUnsigned(offset, 8);
        }

        @Override
        public BigInteger getBigInteger(int offset, int size, boolean signed)
                throws ghidra.program.model.mem.MemoryAccessException {
            if (size < 1 || size > 8) {
                throw new IllegalArgumentException("Unsupported test read size: " + size);
            }
            BigInteger value = BigInteger.ZERO;
            for (int i = size - 1; i >= 0; i--) {
                value = value.shiftLeft(8).or(BigInteger.valueOf(getByte(offset + i) & 0xff));
            }
            if (signed && value.testBit(size * 8 - 1)) {
                value = value.subtract(BigInteger.ONE.shiftLeft(size * 8));
            }
            return value;
        }

        private long readUnsigned(int offset, int size)
                throws ghidra.program.model.mem.MemoryAccessException {
            long value = 0;
            for (int i = size - 1; i >= 0; i--) {
                value = (value << 8) | (getByte(offset + i) & 0xffL);
            }
            return value;
        }
    }

    /** Adapts one parsed prototype to the context interface used by operand evaluation. */
    private static class FixedInstructionContext implements InstructionContext {
        private final Address address;
        private final ProcessorContext processorContext;
        private final MemBuffer buffer;
        private final ghidra.program.model.lang.ParserContext parserContext;

        FixedInstructionContext(
                Address address, ProcessorContext processorContext, MemBuffer buffer,
                ghidra.program.model.lang.ParserContext parserContext) {
            this.address = address;
            this.processorContext = processorContext;
            this.buffer = buffer;
            this.parserContext = parserContext;
        }

        @Override public Address getAddress() { return address; }
        @Override public ghidra.program.model.lang.ProcessorContextView getProcessorContext() {
            return processorContext;
        }
        @Override public MemBuffer getMemBuffer() { return buffer; }
        @Override public ghidra.program.model.lang.ParserContext getParserContext() {
            return parserContext;
        }
        @Override public ghidra.program.model.lang.ParserContext getParserContext(Address ignored) {
            return parserContext;
        }
    }

    /** Minimal fixed context used only to invoke Language.parse with the test's M/X/E state. */
    private static class FixedProcessorContext implements ProcessorContext {
        private final Language language;
        private final RegisterValue baseValue;

        FixedProcessorContext(Language language, RegisterValue baseValue) {
            this.language = language;
            this.baseValue = baseValue;
        }

        @Override public Register getBaseContextRegister() {
            return language.getContextBaseRegister();
        }
        @Override public java.util.List<Register> getRegisters() {
            return language.getRegisters();
        }
        @Override public Register getRegister(String name) {
            return language.getRegister(name);
        }
        @Override public RegisterValue getRegisterValue(Register register) {
            if (register == null || baseValue == null) return null;
            if (register.equals(baseValue.getRegister())) return baseValue;
            return baseValue.getRegisterValue(register);
        }
        @Override public BigInteger getValue(Register register, boolean signed) {
            RegisterValue value = getRegisterValue(register);
            if (value == null || !value.hasAnyValue()) return null;
            BigInteger result = value.getUnsignedValueIgnoreMask();
            if (signed && result.testBit(register.getBitLength() - 1)) {
                result = result.subtract(BigInteger.ONE.shiftLeft(register.getBitLength()));
            }
            return result;
        }
        @Override public boolean hasValue(Register register) {
            RegisterValue value = getRegisterValue(register);
            return value != null && value.hasAnyValue();
        }
        @Override public void setValue(Register register, BigInteger value) {
            throw new UnsupportedOperationException("Fixed test context");
        }
        @Override public void setRegisterValue(RegisterValue value) {
            throw new UnsupportedOperationException("Fixed test context");
        }
        @Override public void clearRegister(Register register) {
            throw new UnsupportedOperationException("Fixed test context");
        }
    }

    private void probeWrappedParser(
            PrintStream out, Memory memory, RegisterValue context, String label,
            long entryOffset, int expectedLength, long expectedOperand,
            int wrappedOffset, int expectedWrappedByte, int wordOffset, int expectedWord,
            long expectedParserNext) throws Exception {
        Address entry = toAddr(entryOffset);
        BankWrappedMemBuffer buffer = new BankWrappedMemBuffer(memory, entry);
        FixedProcessorContext processorContext =
            new FixedProcessorContext(currentProgram.getLanguage(), context);
        InstructionPrototype prototype =
            currentProgram.getLanguage().parse(buffer, processorContext, false);
        ghidra.program.model.lang.ParserContext parserContext =
            prototype.getParserContext(buffer, processorContext);
        Address parserNext = ((SleighParserContext) parserContext).getNaddr();
        InstructionContext instructionContext = new FixedInstructionContext(
            entry, processorContext, buffer, parserContext);
        Object[] inputObjects = prototype.getInputObjects(instructionContext);
        long operand = -1;
        StringBuilder scalarInputs = new StringBuilder();
        for (Object input : inputObjects) {
            if (input instanceof Scalar) {
                long value = ((Scalar) input).getUnsignedValue();
                if (scalarInputs.length() > 0) scalarInputs.append(",");
                scalarInputs.append(Long.toHexString(value));
                if (expectedOperand >= 0 && value == expectedOperand) operand = value;
            }
        }

        StringBuilder parsedBytes = new StringBuilder();
        for (int i = 0; i < prototype.getLength(); i++) {
            parsedBytes.append(String.format("%02x", buffer.getByte(i) & 0xff));
        }
        int wrappedByte = buffer.getByte(wrappedOffset) & 0xff;
        int wrappedWord = buffer.getShort(wordOffset) & 0xffff;
        String operandText = expectedOperand >= 0 ? Long.toHexString(operand) : "none";
        out.printf(
            "case=parserprobe|label=%s|entry=%06x|length=%d|operand=%s|wrapped_offset=%d|wrapped_byte=%02x|word_offset=%d|word=%04x|parser_next=%06x|bytes=%s|scalars=%s%n",
            label, entry.getOffset(), prototype.getLength(), operandText,
            wrappedOffset, wrappedByte, wordOffset, wrappedWord,
            parserNext == null ? -1L : parserNext.getOffset(), parsedBytes, scalarInputs);

        if (prototype.getLength() != expectedLength || wrappedByte != expectedWrappedByte ||
                wrappedWord != expectedWord || parserNext == null ||
                parserNext.getOffset() != expectedParserNext ||
                (expectedOperand >= 0 && operand != expectedOperand)) {
            throw new AssertionError(
                "Bank-wrapped Language.parse probe failed for " + label +
                ": expected length " + expectedLength + ", wrapped byte 0x" +
                Integer.toHexString(expectedWrappedByte) +
                (expectedOperand >= 0 ? ", operand 0x" + Long.toHexString(expectedOperand) : "") +
                ", wrapped word 0x" + Integer.toHexString(expectedWord) +
                ", parser next 0x" + Long.toHexString(expectedParserNext) +
                "; got length " + prototype.getLength() + ", wrapped byte 0x" +
                Integer.toHexString(wrappedByte) + ", word 0x" +
                Integer.toHexString(wrappedWord) + ", parser next " +
                (parserNext == null ? "null" : "0x" + Long.toHexString(parserNext.getOffset())) +
                ", operand " + operandText + ", bytes " + parsedBytes +
                ", scalar inputs [" + scalarInputs + "]");
        }
    }

    /**
     * A separate safe subset: every instruction byte is still in its starting bank,
     * but the following PC must wrap to the start of that bank. The repair script
     * may update these edges without pretending to fix straddling instructions.
     */
    private void prepareSafeFallthroughCases(Memory memory, RegisterValue context)
            throws Exception {
        createExecutableBlock(memory, "bank06-safe-end", 0x06fffe, 2, (byte) 0);
        setBytes(memory, 0x06fffe, new byte[] {(byte) 0xa9, 0x42});
        createExecutableBlock(memory, "bank06-safe-low", 0x060000, 1, (byte) 0xea);

        createExecutableBlock(memory, "bank08-safe-end", 0x08fffd, 3, (byte) 0);
        setBytes(memory, 0x08fffd, new byte[] {(byte) 0xad, 0x34, 0x12});
        createExecutableBlock(memory, "bank08-safe-low", 0x080000, 1, (byte) 0xea);

        createExecutableBlock(memory, "bank0c-overridden-end", 0x0cffff, 1, (byte) 0xea);
        createExecutableBlock(memory, "bank0c-overridden-low", 0x0c0000, 1, (byte) 0xea);

        for (long entry : new long[] {0x06fffe, 0x08fffd, 0x0cffff}) {
            DisassembleCommand command = new DisassembleCommand(toAddr(entry), null, false);
            command.setInitialContext(context);
            if (!command.applyTo(currentProgram, monitor) ||
                    currentProgram.getListing().getInstructionAt(toAddr(entry)) == null) {
                throw new AssertionError("Failed to prepare fall-through fixture at " +
                    Long.toHexString(entry));
            }
        }

        // A user-supplied override must survive automatic bank-local repair.
        currentProgram.getListing().getInstructionAt(toAddr(0x0cffff))
            .setFallThrough(toAddr(0x0c0033));
    }

    private void checkWrappedFlow(PrintStream out, RegisterValue context) throws Exception {
        Address entry = toAddr(0x0affff);
        Address exit = toAddr(0x0a0002);
        DisassembleCommand command = new DisassembleCommand(exit, null, false);
        command.setInitialContext(context);
        if (!command.applyTo(currentProgram, monitor) ||
                currentProgram.getListing().getInstructionAt(exit) == null) {
            throw new AssertionError("Failed to disassemble wrapped function's RTS");
        }

        AddressSet expected = new AddressSet(entry, entry);
        expected.addRange(toAddr(0x0a0000), exit);
        AddressSetView body = CreateFunctionCmd.getFunctionBody(currentProgram, entry, monitor);
        AddressSetView backward =
            new FollowFlow(currentProgram, exit, null, true, false, true)
                .getFlowToAddressSet(monitor);
        if (!expected.hasSameAddresses(body) || !expected.hasSameAddresses(backward)) {
            throw new AssertionError("Wrapped flow expected " + expected +
                "; forward=" + body + "; backward=" + backward);
        }
        out.println("case=functionbody|passed=1");

        // The gap between the wrapped bytes and opcode can contain independent code.
        Address unrelated = toAddr(0x0a8000);
        createExecutableBlock(currentProgram.getMemory(), "bank0a-gap", 0x0a8000, 1,
            (byte) 0x60);
        DisassembleCommand unrelatedCommand = new DisassembleCommand(unrelated, null, false);
        unrelatedCommand.setInitialContext(context);
        if (!unrelatedCommand.applyTo(currentProgram, monitor) ||
                currentProgram.getListing().getInstructionAt(unrelated) == null) {
            throw new AssertionError("Failed to disassemble unrelated RTS");
        }

        AddressSet expectedEntryBlock = new AddressSet(entry, entry);
        expectedEntryBlock.addRange(toAddr(0x0a0000), toAddr(0x0a0001));
        for (SimpleBlockModel model : new SimpleBlockModel[] {
                new BasicBlockModel(currentProgram), new SimpleBlockModel(currentProgram)}) {
            // Look up both the bank-start offcut and successor before the opcode.
            CodeBlock entryBlock = model.getFirstCodeBlockContaining(toAddr(0x0a0000), monitor);
            CodeBlock exitBlock = model.getCodeBlockAt(exit, monitor);
            if (entryBlock == null || exitBlock == null ||
                    !entry.equals(entryBlock.getFirstStartAddress()) ||
                    !expectedEntryBlock.hasSameAddresses(entryBlock) ||
                    !new AddressSet(exit, exit).hasSameAddresses(exitBlock) ||
                    model.getCodeBlockAt(entry, monitor) != entryBlock ||
                    model.getFirstCodeBlockContaining(toAddr(0x0a0001), monitor) != entryBlock) {
                throw new AssertionError("Incorrect wrapped block extent or entry point");
            }
            AddressSet blockBytes = new AddressSet(entryBlock);
            blockBytes.add(exitBlock);
            if (!expected.hasSameAddresses(blockBytes)) {
                throw new AssertionError("Wrapped basic blocks expected " + expected +
                    "; actual=" + blockBytes);
            }

            checkBlockEdge(entryBlock.getDestinations(monitor), entry, exit);
            checkBlockEdge(exitBlock.getSources(monitor), entry, exit);

            AddressSet selection = new AddressSet(expected);
            selection.addRange(unrelated, unrelated);
            checkBlockStarts(model, selection, Set.of(entry, exit, unrelated));

            // A later selected offcut still identifies its owner when the opcode is excluded.
            Address earlier = toAddr(0x04ffff);
            AddressSet offcutSelection = new AddressSet(earlier, earlier);
            offcutSelection.addRange(toAddr(0x0a0000), toAddr(0x0a0000));
            offcutSelection.addRange(unrelated, unrelated);
            checkBlockStarts(model, offcutSelection, Set.of(earlier, entry, unrelated));

            // A contiguous selection that starts before the bank must not skip its offcut.
            AddressSet bankStartSelection = new AddressSet(toAddr(0x09fffe), toAddr(0x0a0001));
            checkBlockStarts(model, bankStartSelection, Set.of(entry));
        }

        checkBankFallthroughOverrides(context);
        out.println("case=basicblock|passed=1");
    }

    private void checkBankFallthroughOverrides(RegisterValue context) throws Exception {
        // A two-byte instruction ends exactly at the bank edge; neither byte wraps.
        Memory memory = currentProgram.getMemory();
        createExecutableBlock(memory, "bank06-end", 0x06fffe, 2, (byte) 0);
        setBytes(memory, 0x06fffe, new byte[] {(byte) 0xa9, 0x42});
        createExecutableBlock(memory, "bank06-low", 0x060000, 2, (byte) 0x60);
        Address entry = toAddr(0x06fffe);
        Address exit = toAddr(0x060000);
        Address override = toAddr(0x060001);
        for (Address address : new Address[] {entry, exit, override}) {
            DisassembleCommand command = new DisassembleCommand(address, null, false);
            command.setInitialContext(context);
            if (!command.applyTo(currentProgram, monitor) ||
                    currentProgram.getListing().getInstructionAt(address) == null) {
                throw new AssertionError("Failed to disassemble bank-end fixture at " + address);
            }
        }

        // The ordinary bank-local fall-through is implicit.
        checkBankBlockEdge(entry, exit);

        Instruction instr = currentProgram.getListing().getInstructionAt(entry);
        instr.setLengthOverride(1);
        if (!instr.isLengthOverridden() || instr.isFallThroughOverridden() ||
                !exit.equals(instr.getFallThrough()) ||
                !Arrays.stream(instr.getReferencesFrom()).anyMatch(ref ->
                    ref.getReferenceType().isFallthrough() && exit.equals(ref.getToAddress()))) {
            throw new AssertionError("Expected stored fall-through from length override");
        }
        checkBankBlockEdge(entry, exit);

        // A user-defined fall-through also has a stored reference.
        instr.setFallThrough(override);
        if (!instr.isFallThroughOverridden() || !override.equals(instr.getFallThrough())) {
            throw new AssertionError("Expected explicit bank-local fall-through override");
        }
        checkBankBlockEdge(entry, override);
    }

    private void checkBankBlockEdge(Address from, Address to) throws Exception {
        for (SimpleBlockModel model : new SimpleBlockModel[] {
                new BasicBlockModel(currentProgram), new SimpleBlockModel(currentProgram)}) {
            CodeBlock source = model.getCodeBlockAt(from, monitor);
            CodeBlock destination = model.getCodeBlockAt(to, monitor);
            if (source == null || destination == null) {
                throw new AssertionError("Missing bank-local blocks for " + from + " -> " + to);
            }
            checkBlockEdge(source.getDestinations(monitor), from, to);
            checkBlockEdge(destination.getSources(monitor), from, to);
        }
    }

    private void checkBlockStarts(SimpleBlockModel model, AddressSet selection,
            Set<Address> expected) throws Exception {
        CodeBlockIterator blocks = model.getCodeBlocksContaining(selection, monitor);
        Set<Address> starts = new HashSet<>();
        while (blocks.hasNext()) {
            if (!starts.add(blocks.next().getFirstStartAddress())) {
                throw new AssertionError("Wrapped block was returned twice");
            }
        }
        if (!starts.equals(expected)) {
            throw new AssertionError("Expected blocks " + expected + "; actual=" + starts);
        }
    }

    private void checkBlockEdge(CodeBlockReferenceIterator edges, Address from, Address to)
            throws Exception {
        int matches = 0;
        while (edges.hasNext()) {
            CodeBlockReference edge = edges.next();
            if (edge.getFlowType().isFallthrough() && from.equals(edge.getReferent()) &&
                    to.equals(edge.getReference()) && from.equals(edge.getSourceAddress()) &&
                    to.equals(edge.getDestinationAddress())) {
                matches++;
            }
        }
        if (matches != 1) {
            throw new AssertionError("Expected one wrapped fall-through edge; got " + matches);
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected output path and test mode");
        }

        Memory memory = currentProgram.getMemory();

        // The imported ROM starts at $00:FFFE. Its third byte lands at linear $01:0000.
        // Hardware instruction fetch should wrap that third byte to $00:0000 instead.
        createExecutableBlock(memory, "bank00-low", 0x000000, 2, (byte) 0);
        setBytes(memory, 0x000000, new byte[] {0x56, (byte) 0xea});

        // Two-byte instruction at $02:FFFF: linear operand is $99, wrapped operand is $42.
        createExecutableBlock(memory, "bank02-linear", 0x02ffff, 2, (byte) 0);
        setBytes(memory, 0x02ffff, new byte[] {(byte) 0xa9, (byte) 0x99});
        createExecutableBlock(memory, "bank02-low", 0x020000, 2, (byte) 0);
        setBytes(memory, 0x020000, new byte[] {0x42, (byte) 0xea});

        // One-byte instruction at $04:FFFF: linear fall-through is $05:0000,
        // but program-bank-local PC wrap should land at $04:0000.
        createExecutableBlock(memory, "bank04-end", 0x04ffff, 1, (byte) 0xea);
        createExecutableBlock(memory, "bank04-low", 0x040000, 2, (byte) 0);
        setBytes(memory, 0x040000, new byte[] {0x18, (byte) 0xea});

        createExecutableBlock(memory, "bank0a-linear", 0x0affff, 3, (byte) 0xea);
        memory.setByte(toAddr(0x0affff), (byte) 0xad);
        createExecutableBlock(memory, "bank0a-low", 0x0a0000, 3, (byte) 0xea);
        setBytes(memory, 0x0a0000, new byte[] {0x34, 0x56, 0x60});

        Register contextRegister = currentProgram.getLanguage().getContextBaseRegister();
        RegisterValue context = new RegisterValue(contextRegister);
        context = context.assign(
            currentProgram.getLanguage().getRegister("ctx_MF"), BigInteger.ONE);
        context = context.assign(
            currentProgram.getLanguage().getRegister("ctx_XF"), BigInteger.ONE);
        context = context.assign(
            currentProgram.getLanguage().getRegister("ctx_EF"), BigInteger.ONE);

        try (PrintStream out = new PrintStream(args[0])) {
            disassembleAndPrint(out, memory, 0x00fffe, 0x000000, "absolute3", context);
            disassembleAndPrint(out, memory, 0x02ffff, 0x020000, "immediate2", context);
            disassembleAndPrint(out, memory, 0x04ffff, 0x040000, "single1", context);
            disassembleAndPrint(out, memory, 0x0affff, 0x0a0000, "lastByte3", context);
            checkBankStartCoexistence(out, context);
            if ("strict".equals(args[1])) {
                checkWrappedFlow(out, context);
                return;
            }
            prepareSafeFallthroughCases(memory, context);
            probeWrappedParser(
                out, memory, context, "absolute3", 0x00fffe, 3, -1, 2, 0x56,
                1, 0x5634, 0x010001);
            probeWrappedParser(
                out, memory, context, "immediate2", 0x02ffff, 2, 0x42, 1, 0x42,
                0, 0x42a9, 0x030001);
            probeWrappedParser(
                out, memory, context, "single1", 0x04ffff, 1, -1, 1, 0x18,
                0, 0x18ea, 0x050000);
        }
    }
}
