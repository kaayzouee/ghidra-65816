package ghidra65816.snes;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Collection;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.UsrException;
import ghidra.util.task.TaskMonitor;

public class SnesRomLoader extends AbstractProgramWrapperLoader {
    private static final int RESET_PREVIEW_LIMIT = 256;
    private static final int MAX_INSTRUCTION_LENGTH = 4;

    @Override
    public String getName() {
        return "SNES ROM";
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider file) throws IOException {
        if (SnesCartridge.detect(file) == null) {
            return List.of();
        }
        return List.of(new LoadSpec(this, 0,
            new LanguageCompilerSpecPair("65816:LE:16:default", "default"), true));
    }

    @Override
    protected void loadProgramInto(Program program, ImporterSettings settings) throws IOException {
        throw new IOException("SNES ROM import requires a new program");
    }

    private static void addSuccessors(AddressSet pending, Instruction instruction) {
        if (instruction.getFallThrough() != null) {
            pending.add(instruction.getFallThrough());
        }
        for (var destination : instruction.getFlows()) {
            pending.add(destination);
        }
    }

    private static void seedResetContinuation(Program program, Instruction reset, AddressSet successors)
            throws ContextChangeException {
        var flow = reset.getFlowType();
        if (successors.getNumAddresses() != 1 || flow.isCall() || flow.isComputed() ||
                flow.isConditional() || "XCE".equals(reset.getMnemonicString())) {
            return;
        }
        var next = successors.getMinAddress();
        var context = program.getProgramContext();
        var base = context.getBaseContextRegister();
        var existing = context.getFlowValue(context.getNonDefaultValue(base, next));
        if (program.getListing().isUndefined(next, next) && (existing == null || !existing.hasAnyValue())) {
            context.setRegisterValue(next, next, context.getFlowValue(reset.getRegisterValue(base)));
        }
    }

    private static AddressSet resetFlow(Program program, AddressSet successors, TaskMonitor monitor)
            throws CancelledException {
        var disassembler = Disassembler.getDisassembler(program, monitor, null);
        var executable = program.getMemory().getExecuteSet();
        var pending = new AddressSet(successors);
        var visited = new AddressSet();
        var covered = new AddressSet();
        // Each worklist iteration counts, even when the address is skipped or decoding fails.
        for (int i = 0; i < RESET_PREVIEW_LIMIT && !pending.isEmpty(); i++) {
            monitor.checkCancelled();
            var start = pending.getMinAddress();
            pending.delete(start, start);
            if (visited.contains(start) || !executable.contains(start)) {
                continue;
            }
            visited.add(start);
            covered.add(start);
            for (var instruction : disassembler.pseudoDisassembleBlock(start, null, 1)) {
                covered.add(start, instruction.getMaxAddress());
                addSuccessors(pending, instruction);
            }
        }
        // Protect pending operands without crossing the program bank.
        for (var start : pending.subtract(visited).intersect(executable).getAddresses(true)) {
            monitor.checkCancelled();
            long remaining = 0xffff - (start.getOffset() & 0xffff);
            covered.add(start, start.add(Math.min(MAX_INSTRUCTION_LENGTH - 1, remaining)));
        }
        return covered;
    }

    private static void interruptVector(Program program, AddressSet resetFlow, int offset, String name)
            throws UsrException {
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var vector = space.getAddress(offset);
        var listing = program.getListing();
        if (resetFlow.intersects(vector, vector.next()) || !listing.isUndefined(vector, vector.next())) {
            return;
        }
        listing.createData(vector, WordDataType.dataType);
        program.getSymbolTable().createLabel(vector, name, SourceType.IMPORTED);

        var memory = program.getMemory();
        int address = Short.toUnsignedInt(memory.getShort(vector));
        var target = space.getAddress(address);
        if (address >= 0xffc0 || !memory.getExecuteSet().contains(target) ||
                !memory.getLoadedAndInitializedAddressSet().contains(target)) {
            return;
        }
        if (listing.getInstructionAt(target) != null) {
            program.getReferenceManager().addMemoryReference(vector, target, RefType.DATA, SourceType.IMPORTED, 0);
        }
        else if (listing.isUndefined(target, target)) {
            // Even a DATA xref can trigger speculative disassembly. Keep the link on the vector.
            listing.setComment(vector, CommentType.EOL, "Candidate {@address " + target + "}");
        }
    }

    @Override
    protected void load(Program program, ImporterSettings settings) throws IOException, CancelledException {
        var file = settings.provider();
        var monitor = settings.monitor();
        monitor.checkCancelled();
        var cart = SnesCartridge.detect(file, settings.log());
        if (cart == null) {
            throw new IOException("Unsupported or ambiguous SNES cartridge header or geometry");
        }
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var mem = program.getMemory();
        var windows = SnesMemoryMap.plan(cart);
        try (InputStream in = file.getInputStream(0)) {
            FileBytes bytes = mem.createFileBytes(file.getName(), 0, file.length(), in, monitor);
            for (var window : windows) {
                monitor.checkCancelled();
                var start = space.getAddress(window.start());
                String name = "%s_%06X".formatted(window.kind(), window.start());
                MemoryBlock block;
                if (window.alias()) {
                    block = mem.createByteMappedBlock(name, start,
                        space.getAddress(window.source()), window.size(), false);
                }
                else if (window.kind() == SnesMemoryMap.Kind.ROM) {
                    block = mem.createInitializedBlock(name, start, bytes,
                        cart.prefix() + window.source(), window.size(), false);
                }
                else {
                    block = mem.createUninitializedBlock(name, start, window.size(), false);
                }
                if (window.kind() == SnesMemoryMap.Kind.MMIO) {
                    SnesMmio.annotate(program, block);
                    continue;
                }
                boolean rom = window.kind() == SnesMemoryMap.Kind.ROM;
                block.setPermissions(true, !rom, rom);
            }
            var vector = space.getAddress(0xfffc);
            var target = space.getAddress(Short.toUnsignedInt(mem.getShort(vector)));
            if (target.getOffset() != cart.reset()) {
                throw new IOException("Mapped reset vector differs from cartridge header");
            }
            program.getListing().createData(vector, WordDataType.dataType);
            program.getReferenceManager().addMemoryReference(vector, target, RefType.DATA, SourceType.IMPORTED, 0);
            program.getSymbolTable().createLabel(target, "RESET", SourceType.IMPORTED);
            program.getSymbolTable().addExternalEntryPoint(target);
            var context = program.getProgramContext();
            for (String name : List.of("ctx_EF", "ctx_MF", "ctx_XF")) {
                context.setValue(context.getRegister(name), target, target, BigInteger.ONE);
            }
            var decode = new DisassembleCommand(target, new AddressSet(target), false);
            if (!decode.applyTo(program, monitor) || program.getListing().getInstructionAt(target) == null) {
                monitor.checkCancelled();
                throw new IOException("Cannot decode instruction at SNES reset vector " + target);
            }
            // Entry-point analysis stops at already decoded instructions. Seed their known successors.
            var reset = program.getListing().getInstructionAt(target);
            var successors = new AddressSet();
            addSuccessors(successors, reset);
            successors = successors.intersect(mem.getExecuteSet());
            if (!successors.isEmpty()) {
                seedResetContinuation(program, reset, successors);
                program.createAddressSetPropertyMap("CodeMap").add(successors);
            }
            program.getSymbolTable().createLabel(vector, "VEC_RESET_EMULATION", SourceType.IMPORTED);
            var protectedBytes = resetFlow(program, successors, monitor);
            interruptVector(program, protectedBytes, 0xffe4, "VEC_COP_NATIVE");
            interruptVector(program, protectedBytes, 0xffe6, "VEC_BRK_NATIVE");
            interruptVector(program, protectedBytes, 0xffea, "VEC_NMI_NATIVE");
            interruptVector(program, protectedBytes, 0xffee, "VEC_IRQ_NATIVE");
            interruptVector(program, protectedBytes, 0xfff4, "VEC_COP_EMULATION");
            interruptVector(program, protectedBytes, 0xfffa, "VEC_NMI_EMULATION");
            interruptVector(program, protectedBytes, 0xfffe, "VEC_IRQ_BRK_EMULATION");
            monitor.checkCancelled();
        }
        catch (CancelledException e) {
            throw e;
        }
        catch (UsrException e) {
            throw new IOException("Cannot create SNES cartridge map: " + e.getMessage(), e);
        }
    }
}
