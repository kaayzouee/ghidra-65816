// @category 65816
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.LongPropertyMap;

public class Recover65816DataReferences extends GhidraScript {
    private static final int UNKNOWN = -1;
    private final AddressSet mappedSources = new AddressSet();
    private int budget;
    private int added;
    private int removed;

    private static int agree(int a, int b) {
        return a == b ? a : UNKNOWN;
    }

    private static int word(int low, int high) {
        return low < 0 || high < 0 ? UNKNOWN : low | high << 8;
    }

    private static int low(int value) {
        return value < 0 ? UNKNOWN : value & 255;
    }

    private static int high(int value) {
        return value < 0 ? UNKNOWN : value >> 8;
    }

    private static class State {
        int bank = UNKNOWN, page = UNKNOWN;
        int a = UNKNOWN, b = UNKNOWN, x = UNKNOWN, y = UNKNOWN;
        List<Integer> stack = new ArrayList<>();
        boolean underflow;

        void push(int value, boolean narrow) {
            if (!narrow) {
                stack.add(high(value));
            }
            stack.add(low(value));
        }

        int pop() {
            if (stack.isEmpty()) {
                underflow = true;
                return UNKNOWN;
            }
            return stack.remove(stack.size() - 1);
        }

        int pull(boolean narrow) {
            return narrow ? pop() : word(pop(), pop());
        }

        State copy() {
            State result = new State();
            result.bank = bank;
            result.page = page;
            result.a = a;
            result.b = b;
            result.x = x;
            result.y = y;
            result.stack.addAll(stack);
            result.underflow = underflow;
            return result;
        }

        void meet(State other) {
            bank = agree(bank, other.bank);
            page = agree(page, other.page);
            a = agree(a, other.a);
            b = agree(b, other.b);
            x = agree(x, other.x);
            y = agree(y, other.y);
            underflow |= other.underflow;
            if (stack.size() != other.stack.size()) {
                stack.clear();
                underflow = true;
            }
            else {
                for (int n = 0; n < stack.size(); n++) {
                    stack.set(n, agree(stack.get(n), other.stack.get(n)));
                }
            }
        }
    }

    private int context(Instruction i, String name, int fallback) {
        var value = currentProgram.getProgramContext().getRegisterValue(
            currentProgram.getRegister(name), i.getAddress());
        if (value == null || !value.hasAnyValue()) {
            return fallback;
        }
        return value.hasValue() ? value.getUnsignedValue().intValue() : UNKNOWN;
    }

    private int mode(Instruction i) {
        if (i == null || i.isLengthOverridden() || i.isFallThroughOverridden()
                || i.getFlowOverride() != FlowOverride.NONE
                || (i.getAddress().getOffset() & 0xffff) + i.getLength() > 0xffff
                || !Arrays.equals(i.getFlows(), i.getDefaultFlows())) {
            return UNKNOWN;
        }
        for (int n = 1; n < i.getLength(); n++) {
            for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(
                    i.getAddress().add(n))) {
                if (ref.getReferenceType().isFlow()) {
                    return UNKNOWN;
                }
            }
        }
        int e = context(i, "ctx_EF", UNKNOWN);
        int m = context(i, "ctx_MF", UNKNOWN);
        int x = context(i, "ctx_XF", UNKNOWN);
        if (e < 0 || m < 0 || x < 0 || (e == 1 && (m != 1 || x != 1))) {
            return UNKNOWN;
        }
        return e << 2 | m << 1 | x;
    }

    private void applyContext(State s, Instruction i) {
        if (!s.stack.isEmpty() && currentProgram.getProgramContext().getNonDefaultValue(
                currentProgram.getRegister("SP"), i.getAddress()) != null) {
            s.stack.clear();
            s.underflow = true;
        }
        s.bank = context(i, "DBR", s.bank);
        s.page = context(i, "DP", s.page);
        s.a = context(i, "A", s.a);
        s.b = context(i, "B", s.b);
        s.x = context(i, "X", s.x);
        s.y = context(i, "Y", s.y);
        if (context(i, "ctx_XF", UNKNOWN) == 1) {
            s.x = low(s.x);
            s.y = low(s.y);
        }
    }

    private int operand(Instruction i) throws Exception {
        return i.getLength() == 2 ? i.getByte(1) & 255 : i.getShort(1) & 0xffff;
    }

    private boolean step(State s, Instruction i, int flags, int next) throws Exception {
        boolean m = (flags & 2) != 0;
        boolean x = (flags & 1) != 0;
        int op = i.getByte(0) & 255;
        switch (i.getMnemonicString()) {
            case "REP", "SEP" -> {
                int mask = (operand(i) >> 4) & 3;
                if (flags < 4) {
                    flags = op == 0xe2 ? flags | mask : flags & ~mask;
                }
            }
            case "LDA", "TXA", "TYA", "PLA" -> {
                int v = switch (op) {
                    case 0xa9 -> operand(i);
                    case 0x8a -> s.x;
                    case 0x98 -> s.y;
                    case 0x68 -> s.pull(m);
                    default -> UNKNOWN;
                };
                s.a = low(v);
                if (!m) {
                    s.b = high(v);
                }
            }
            case "LDX" -> s.x = op == 0xa2 ? operand(i) : UNKNOWN;
            case "LDY" -> s.y = op == 0xa0 ? operand(i) : UNKNOWN;
            case "TAX" -> s.x = x ? s.a : word(s.a, s.b);
            case "TAY" -> s.y = x ? s.a : word(s.a, s.b);
            case "TCD" -> s.page = word(s.a, s.b);
            case "TDC" -> {
                s.a = low(s.page);
                s.b = high(s.page);
            }
            case "PHA" -> {
                if (!m) {
                    s.stack.add(s.b);
                }
                s.stack.add(s.a);
            }
            case "PHK" -> {
                int bank = (int) (i.getAddress().getOffset() >> 16);
                s.stack.add(agree(bank, context(i, "PBR", bank)));
            }
            case "PHB" -> s.stack.add(s.bank);
            case "PHP" -> s.stack.add(UNKNOWN);
            case "PHX" -> s.push(s.x, x);
            case "PHY" -> s.push(s.y, x);
            case "PLB" -> s.bank = s.pop();
            case "PLX" -> s.x = s.pull(x);
            case "PLY" -> s.y = s.pull(x);
            case "PEA", "PHD", "PLD" -> {
                if (flags >= 4) {
                    return false;
                }
                if (op == 0x2b) {
                    s.page = s.pull(false);
                }
                else {
                    s.push(op == 0xf4 ? operand(i) : s.page, false);
                }
            }
            case "STA", "STX", "STY", "STZ" -> {
                if (!s.stack.isEmpty()) {
                    return false;
                }
            }
            case "NOP", "CLC", "SEC", "CMP", "CPX", "CPY", "BIT" -> {}
            default -> {
                if (!i.getFlowType().isJump() || i.getFlowType().isComputed()) {
                    return false;
                }
            }
        }
        return flags == next;
    }

    private State call(State caller, Instruction i, int flags, int depth) throws Exception {
        int op = i.getByte(0) & 255;
        if (depth >= 3 || flags >= 4 || (op != 0x20 && op != 0x22) || i.getFlows().length != 1) {
            return null;
        }
        State local = caller.copy();
        local.stack.clear();
        local.underflow = false;
        int returnBank = op == 0x20 ? (int) (i.getAddress().getOffset() >> 16) : UNKNOWN;
        State result = follow(local, i.getFlows()[0], flags, op == 0x20 ? "RTS" : "RTL",
            returnBank, depth + 1);
        if (result != null) {
            result.stack.addAll(caller.stack);
            result.underflow = caller.underflow;
        }
        return result;
    }

    private State follow(State s, Address at, int flags, String exit, int returnBank, int depth) throws Exception {
        while (at != null && --budget >= 0) {
            monitor.checkCancelled();
            Instruction i = getInstructionAt(at);
            if (mode(i) != flags) {
                return null;
            }
            applyContext(s, i);
            String name = i.getMnemonicString();
            if (exit.equals(name)) {
                // RTS restores PC, but not PBR.
                return !s.underflow && s.stack.isEmpty()
                    && (returnBank == UNKNOWN || (at.getOffset() >> 16) == returnBank) ? s : null;
            }
            if (i.getFlowType().isCall()) {
                s = call(s, i, flags, depth);
                if (s == null) {
                    return null;
                }
            }
            else if (i.getFlowType().isJump()) {
                if (i.getFlowType().isComputed() || i.getFlows().length != 1) {
                    return null;
                }
                Address target = i.getFlows()[0];
                if (!i.getFlowType().isConditional()) {
                    at = target;
                    continue;
                }
                State taken = follow(s.copy(), target, flags, exit, returnBank, depth);
                if (taken == null) {
                    return null;
                }
                State other = follow(s, i.getFallThrough(), flags, exit, returnBank, depth);
                if (other == null) {
                    return null;
                }
                taken.meet(other);
                return taken;
            }
            else if (name.startsWith("ST") || !step(s, i, flags, flags)) {
                return null;
            }
            at = i.getFallThrough();
        }
        return null;
    }

    private State before(Instruction i, int flags, int remaining, Set<Address> path) throws Exception {
        Address at = i.getAddress();
        State s = null;
        if (remaining > 0 && budget > 0 && path.add(at)) {
            s = incoming(i, flags, remaining, path);
            path.remove(at);
        }
        if (s == null) {
            s = new State();
        }
        applyContext(s, i);
        return s;
    }

    private State incoming(Instruction i, int flags, int remaining, Set<Address> path) throws Exception {
        Address at = i.getAddress();
        if (currentProgram.getFunctionManager().getFunctionAt(at) != null
                || currentProgram.getSymbolTable().isExternalEntryPoint(at)) {
            return null;
        }
        Set<Address> sources = new LinkedHashSet<>();
        if (i.getFallFrom() != null) {
            sources.add(i.getFallFrom());
        }
        for (Reference r : currentProgram.getReferenceManager().getReferencesTo(at)) {
            if (r.getReferenceType().isRead() || r.getReferenceType().isWrite()) {
                continue;
            }
            if (!r.getReferenceType().isJump() || sources.size() >= 8) {
                return null;
            }
            sources.add(r.getFromAddress());
        }
        State merged = null;
        for (Address from : sources) {
            if (--budget < 0 || path.contains(from)) {
                return null;
            }
            Instruction pred = getInstructionAt(from);
            int previous = mode(pred);
            if (previous < 0 || pred.getFlowType().isComputed()
                    || !(at.equals(pred.getFallThrough())
                        || Arrays.asList(pred.getDefaultFlows()).contains(at))) {
                return null;
            }
            State s = before(pred, previous, remaining - 1, path);
            if (pred.getFlowType().isCall()) {
                s = previous == flags ? call(s, pred, flags, 0) : null;
                if (s == null) {
                    return null;
                }
            }
            else if (!step(s, pred, previous, flags)) {
                return null;
            }
            if (merged == null) {
                merged = s;
            }
            else {
                merged.meet(s);
            }
        }
        return merged;
    }

    private enum Mode { ABS, ABS_X, ABS_Y, DP, DP_X, DP_Y, IND, IND_X, IND_Y, LONG, LONG_Y }

    private Mode addressing(int op) {
        if ((op & 3) == 1 || (op & 0x1f) == 0x12 || (op & 7) == 7) {
            return switch (op & 0x1f) {
                case 0x0d -> Mode.ABS;
                case 0x1d -> Mode.ABS_X;
                case 0x19 -> Mode.ABS_Y;
                case 0x05 -> Mode.DP;
                case 0x15 -> Mode.DP_X;
                case 0x01 -> Mode.IND_X;
                case 0x11 -> Mode.IND_Y;
                case 0x12 -> Mode.IND;
                case 0x07 -> Mode.LONG;
                case 0x17 -> Mode.LONG_Y;
                default -> null;
            };
        }
        return switch (op) {
            case 0x2c, 0x8c, 0x8e, 0x9c, 0xac, 0xae, 0xcc, 0xec -> Mode.ABS;
            case 0x3c, 0x9e, 0xbc -> Mode.ABS_X;
            case 0xbe -> Mode.ABS_Y;
            case 0x24, 0x64, 0x84, 0x86, 0xa4, 0xa6, 0xc4, 0xe4 -> Mode.DP;
            case 0x34, 0x74, 0x94, 0xb4 -> Mode.DP_X;
            case 0x96, 0xb6 -> Mode.DP_Y;
            default -> null;
        };
    }

    private static int direct(int page, int offset, boolean wrap) {
        return wrap ? page + (offset & 255) : (page + offset) & 0xffff;
    }

    private record Access(int operand, int indirect, RefType type) {}

    private Access resolve(Instruction i, Mode mode, int flags) throws Exception {
        budget = 96;
        State s = before(i, flags, 32, new HashSet<>());
        int index = switch (mode) {
            case ABS_X, DP_X, IND_X -> s.x;
            case ABS_Y, DP_Y -> s.y;
            default -> 0;
        };
        if (index < 0) {
            return null;
        }
        if ((flags & 1) != 0) {
            index = low(index);
        }
        RefType type = i.getMnemonicString().startsWith("ST") ? RefType.WRITE : RefType.READ;
        int offset = operand(i) + index;
        if (mode == Mode.ABS || mode == Mode.ABS_X || mode == Mode.ABS_Y) {
            return s.bank < 0 ? null : new Access(((s.bank << 16) + offset) & 0xffffff, UNKNOWN, type);
        }
        if (s.page < 0) {
            return null;
        }
        boolean wide = mode == Mode.LONG || mode == Mode.LONG_Y;
        boolean wrap = !wide && flags >= 4 && low(s.page) == 0;
        int base = direct(s.page, offset, wrap);
        if (mode == Mode.DP || mode == Mode.DP_X || mode == Mode.DP_Y) {
            return new Access(base, UNKNOWN, type);
        }
        Access pointer = new Access(base, UNKNOWN, RefType.READ);
        int post = mode == Mode.IND_Y || mode == Mode.LONG_Y ? s.y : 0;
        if (post < 0 || (!wide && s.bank < 0) || (mode == Mode.IND_X && flags >= 4 && !wrap)) {
            return pointer;
        }
        int target = wide ? 0 : s.bank << 16;
        var memory = currentProgram.getMemory();
        for (int n = 0; n < (wide ? 3 : 2); n++) {
            Address address = toAddr(direct(s.page, offset + n, wrap));
            var block = memory.getBlock(address);
            if (block == null || !block.isInitialized() || block.isWrite() || block.isVolatile()
                    || block.isMapped() || mappedSources.contains(address)) {
                return pointer;
            }
            target |= (memory.getByte(address) & 255) << (8 * n);
        }
        target = (target + ((flags & 1) == 0 ? post : low(post))) & 0xffffff;
        return memory.contains(toAddr(target)) && target != base ? new Access(base, target, type) : pointer;
    }

    private long signature(int target, RefType type) {
        return type == RefType.WRITE ? -(target + 1L) : target + 1L;
    }

    private boolean matches(Reference r, Long old) {
        return old != null && r.getSource() == SourceType.ANALYSIS && r.getSymbolID() == -1
            && !r.isOffsetReference() && !r.isShiftedReference()
            && r.getToAddress().equals(toAddr(Math.abs(old) - 1))
            && r.getReferenceType() == (old < 0 ? RefType.WRITE : RefType.READ);
    }

    private void update(Address at, int operand, LongPropertyMap owned, int target, RefType type) {
        var refs = currentProgram.getReferenceManager();
        Long old = owned.get(at);
        if (old != null) {
            Address dest = toAddr(Math.abs(old) - 1);
            Reference r = refs.getReference(at, dest, operand);
            if (r != null && matches(r, old)) {
                if (target >= 0 && old == signature(target, type)) {
                    return;
                }
                refs.delete(r);
                removed++;
            }
            owned.remove(at);
        }
        if (target >= 0 && refs.getReferencesFrom(at, operand).length == 0) {
            refs.addMemoryReference(at, toAddr(target), type, SourceType.ANALYSIS, operand);
            owned.add(at, signature(target, type));
            added++;
        }
    }

    private LongPropertyMap ownership(String name) throws Exception {
        var properties = currentProgram.getUsrPropertyManager();
        LongPropertyMap map = properties.getLongPropertyMap(name);
        return map == null ? properties.createLongPropertyMap(name) : map;
    }

    @Override
    protected void run() throws Exception {
        if (!"65816:LE:16:default".equals(currentProgram.getLanguageID().toString())) {
            return;
        }
        int tx = currentProgram.startTransaction("Recover 65816 data references");
        boolean commit = false;
        int unresolved = 0;
        try {
            mappedSources.clear();
            for (var block : currentProgram.getMemory().getBlocks()) {
                monitor.checkCancelled();
                if (block.isMapped()) {
                    for (var source : block.getSourceInfos()) {
                        source.getMappedRange().ifPresent(mappedSources::add);
                    }
                }
            }
            var direct = ownership("65816.data.operand");
            var indirect = ownership("65816.data.indirect");
            var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
            for (Instruction i : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                Address at = i.getAddress();
                if (!at.getAddressSpace().equals(space)) {
                    continue;
                }
                Mode addressing = addressing(i.getByte(0) & 255);
                Long operandRef = direct.get(at);
                Long indirectRef = indirect.get(at);
                if (operandRef == null && indirectRef == null
                        && (addressing == null || i.getReferencesFrom().length != 0)) {
                    continue;
                }
                boolean protectedRefs = false;
                for (Reference ref : i.getReferencesFrom()) {
                    int op = ref.getOperandIndex();
                    Long old = op == 0 ? operandRef : op == Reference.MNEMONIC ? indirectRef : null;
                    if (!matches(ref, old)) {
                        protectedRefs = true;
                        break;
                    }
                }
                int flags = protectedRefs ? UNKNOWN : mode(i);
                Access access = addressing == null || flags < 0 ? null : resolve(i, addressing, flags);
                if (access != null && !currentProgram.getMemory().contains(toAddr(access.operand()))) {
                    access = null;
                }
                if (access == null) {
                    unresolved++;
                }
                int target = access == null ? UNKNOWN : access.indirect();
                RefType type = access == null ? RefType.READ : access.type();
                update(at, 0, direct, access == null ? UNKNOWN : access.operand(),
                    target < 0 ? type : RefType.READ);
                update(at, Reference.MNEMONIC, indirect, target, type);
            }
            monitor.checkCancelled();
            commit = true;
        }
        finally {
            currentProgram.endTransaction(tx, commit);
        }
        println("Added " + added + ", removed " + removed + ", unresolved " + unresolved);
    }
}
