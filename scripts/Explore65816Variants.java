// Explore possible 65816 instruction boundaries without creating or changing code units.
// @category 65816
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.Gson;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

public class Explore65816Variants extends GhidraScript {
    private static final int LIMIT = 256;
    private static final int MAX_SAVES = 4;
    private static final int MAX_CALLS = 3;
    private static final List<String> MODES = List.of("000", "001", "010", "011", "111");

    // A shared callee must return to the caller that reached it.
    private record Frame(int resume, String expected, List<String> saved, Frame caller) {
        int depth() {
            return caller == null ? 1 : 1 + caller.depth();
        }

        @Override public String toString() {
            return "%s@%06X".formatted(expected, resume) + saved
                + (caller == null ? "" : "/" + caller);
        }
    }

    private record Key(int pc, String emx, String carry, List<String> saved, Frame frame) {
        Key(int pc, String emx, String carry) {
            this(pc, emx, carry, List.of(), null);
        }

        @Override public String toString() {
            return "%06X E/M/X=%s C=%s".formatted(pc, emx, carry)
                + (saved.isEmpty() ? "" : " saved=" + saved)
                + (frame == null ? "" : " via=" + frame);
        }
    }

    private record Edge(String kind, Key target) {
        @Override public String toString() {
            return kind + " -> " + target;
        }
    }
    private record Value(String space, String offset, int size) {}
    private record Op(String opcode, Value output, List<Value> inputs, String memorySpace) {}
    private record Node(Key key, String bytes, String instruction, String pcodeStatus,
                        List<Op> pcode, List<Edge> edges, String stop) {}
    private record Graph(int schemaVersion, String language, String languageVersion,
                         String executableSHA256, String space, List<Key> roots,
                         List<Node> nodes, Set<Key> frontier) {}

    private static Value value(Varnode v) {
        if (v == null) {
            return null;
        }
        return new Value(v.getAddress().getAddressSpace().getName(),
            Long.toHexString(v.getOffset()), v.getSize());
    }

    private Op operation(PcodeOp op) {
        String memorySpace = null;
        if (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) {
            memorySpace = currentProgram.getAddressFactory()
                .getAddressSpace((int) op.getInput(0).getOffset()).getName();
        }
        return new Op(op.getMnemonic(), value(op.getOutput()),
            Arrays.stream(op.getInputs()).map(Explore65816Variants::value).toList(), memorySpace);
    }

    private PseudoInstruction decode(Address address, Key key) throws Exception {
        var language = currentProgram.getLanguage();
        // PseudoDisassembler treats the supplied state as a default under saved context.
        var context = new ProcessorContextImpl(language);
        String[] names = {"ctx_EF", "ctx_MF", "ctx_XF"};
        for (int i = 0; i < names.length; i++) {
            context.setValue(context.getRegister(names[i]),
                BigInteger.valueOf(key.emx.charAt(i) - '0'));
        }
        context.setValue(context.getRegister("ctx_carry"),
            BigInteger.valueOf(switch (key.carry) { case "0" -> 1; case "1" -> 2; default -> 0; }));
        var buffer = new DumbMemBufferImpl(currentProgram.getMemory(), address);
        var prototype = language.parse(buffer, context, false);
        return new PseudoInstruction(currentProgram, address, prototype, buffer, context);
    }

    private static int advance(int pc, int count) {
        return (pc & 0xff0000) | ((pc + count) & 0xffff);
    }

    private static boolean invalidatesSaves(String op, int length) {
        // Other stack traffic, SP changes and writes that could alias the stack.
        return switch (op) {
            case "PHA", "PHB", "PHD", "PHK", "PHX", "PHY", "PEA", "PEI", "PER",
                 "PLA", "PLB", "PLD", "PLX", "PLY", "TXS", "TCS",
                 "STA", "STX", "STY", "STZ", "TRB", "TSB" -> true;
            case "ASL", "LSR", "ROL", "ROR", "INC", "DEC" -> length > 1;
            default -> false;
        };
    }

    private static String transfer(Key key, PseudoInstruction i, byte[] bytes, List<Edge> edges) {
        String op = i.getMnemonicString();
        String mode = key.emx;
        String carry = key.carry;
        boolean invalidated = invalidatesSaves(op, bytes.length);
        List<String> saved = invalidated ? List.of() : key.saved;
        Frame frame = invalidated ? null : key.frame;
        int next = advance(key.pc, bytes.length);
        switch (op) {
            case "RTS", "RTL":
                if (frame == null) {
                    return op;
                }
                if (!op.equals(frame.expected)) {
                    return "mismatched-return";
                }
                if (!saved.isEmpty()) {
                    return "unbalanced-return";
                }
                // RTS keeps PBR. RTL pulls the caller's bank from the stack.
                if (op.equals("RTS") && (key.pc >>> 16) != (frame.resume >>> 16)) {
                    return "return-bank-mismatch";
                }
                edges.add(new Edge("return", new Key(frame.resume, mode, carry,
                    frame.saved, frame.caller)));
                return null;
            case "RTI", "BRK", "COP", "STP", "WAI", "WDM", "MVN", "MVP":
                return op;
            case "PHP":
                if (saved.size() == MAX_SAVES) {
                    frame = null; // Evicting a byte loses proof of stack balance.
                }
                List<String> pushed = new ArrayList<>();
                pushed.add(mode.substring(1) + carry);
                pushed.addAll(saved.subList(0, Math.min(saved.size(), MAX_SAVES - 1)));
                saved = List.copyOf(pushed);
                break;
            case "PLP":
                if (saved.isEmpty()) {
                    if (mode.charAt(0) == '0') {
                        return "unknown-pulled-status";
                    }
                    carry = "?";
                }
                else {
                    String top = saved.get(0);
                    if (mode.charAt(0) == '0') {
                        mode = "0" + top.substring(0, 2);
                    }
                    carry = top.substring(2);
                    saved = saved.subList(1, saved.size());
                }
                break;
            case "SEP", "REP":
                char bit = op.equals("SEP") ? '1' : '0';
                if (mode.charAt(0) == '0') {
                    mode = "0" + ((bytes[1] & 32) != 0 ? bit : mode.charAt(1))
                        + ((bytes[1] & 16) != 0 ? bit : mode.charAt(2));
                }
                if ((bytes[1] & 1) != 0) {
                    carry = String.valueOf(bit);
                }
                break;
            case "XCE":
                // A mode change can redirect SP. Start both successors without saved bytes.
                String oldE = mode.substring(0, 1);
                if (!carry.equals("1")) {
                    edges.add(new Edge("C=0", new Key(next, "0" + mode.substring(1), oldE)));
                }
                if (!carry.equals("0")) {
                    edges.add(new Edge("C=1", new Key(next, "111", oldE)));
                }
                return frame == null ? null : "lost-return-state";
            case "CLC": carry = "0"; break;
            case "SEC": carry = "1"; break;
            case "ADC", "SBC", "CMP", "CPX", "CPY", "ASL", "LSR", "ROL", "ROR":
                carry = "?";
                break;
        }
        var flow = i.getFlowType();
        if (flow.isComputed()) {
            return "indirect";
        }
        if (flow.isJump() || flow.isCall()) {
            Address[] targets = i.getFlows();
            if (targets.length != 1 ||
                    !targets[0].getAddressSpace().equals(i.getAddress().getAddressSpace())) {
                return "unknown-target";
            }
            int target = (int) targets[0].getOffset();
            if (flow.isCall()) {
                if (mode.charAt(0) != '0') {
                    edges.add(new Edge("call", new Key(target, mode, carry)));
                    return "unknown-return-state";
                }
                if (frame != null && frame.depth() >= MAX_CALLS) {
                    return "call-depth-limit";
                }
                Frame callee = new Frame(next, op.equals("JSR") ? "RTS" : "RTL", saved, frame);
                edges.add(new Edge("call", new Key(target, mode, carry, List.of(), callee)));
                return null;
            }
            boolean testsCarry = op.equals("BCC") || op.equals("BCS");
            String taken = testsCarry ? (op.equals("BCC") ? "0" : "1") : carry;
            if (carry.equals("?") || carry.equals(taken)) {
                edges.add(new Edge("branch", new Key(target, mode, taken, saved, frame)));
            }
            if (!flow.isConditional() || (testsCarry && carry.equals(taken))) {
                return null;
            }
            if (testsCarry) {
                carry = taken.equals("0") ? "1" : "0";
            }
        }
        if (i.getFallThrough() == null || i.getFallThrough().getOffset() != next) {
            return "unexpected-flow";
        }
        edges.add(new Edge("next", new Key(next, mode, carry, saved, frame)));
        return key.frame != null && frame == null ? "lost-return-state" : null;
    }

    private Node blocked(Key k, String reason) {
        return new Node(k, "", "", "not-decoded", List.of(), List.of(), reason);
    }

    private Node visit(Key key) throws Exception {
        Address a = toAddr(key.pc);
        var listed = getInstructionAt(a);
        if (listed != null && (listed.isLengthOverridden() || listed.isFallThroughOverridden()
                || listed.getFlowOverride() != FlowOverride.NONE)) {
            return blocked(key, "listing-override");
        }
        PseudoInstruction i;
        try {
            i = decode(a, key);
        }
        catch (InsufficientBytesException | UnknownInstructionException |
                UnknownContextException | AddressOverflowException ex) {
            return blocked(key, ex.getClass().getSimpleName());
        }
        var lang = currentProgram.getLanguage();
        if ((key.pc & 0xffff) + i.getLength() >= 0x10000 &&
                !(lang.getVersion() == 1 && lang.getMinorVersion() == 1
                    && lang.getPropertyAsInt("instructionBankBits", 0) == 16)) {
            return blocked(key, "requires-bank-patch");
        }
        // A pseudo instruction can zero-fill its cache after a short read.
        byte[] bytes;
        try {
            bytes = i.getBytes();
            for (int j = 0; j < bytes.length; j++) {
                if (currentProgram.getMemory().getByte(toAddr(advance(key.pc, j))) != bytes[j]) {
                    return blocked(key, "fetch-mismatch");
                }
            }
        }
        catch (MemoryAccessException ex) {
            return blocked(key, "missing-bytes");
        }
        List<Edge> edges = new ArrayList<>();
        String stop = transfer(key, i, bytes, edges);
        PcodeOp[] ops = i.getPcode();
        String status = ops.length == 0 ? "empty" : "generated";
        if (Arrays.stream(ops).anyMatch(op -> op.getOpcode() == PcodeOp.UNIMPLEMENTED)) {
            status = "unimplemented";
        }
        return new Node(key, HexFormat.of().formatHex(bytes), i.toString(), status,
            Arrays.stream(ops).map(this::operation).toList(), edges, stop);
    }

    @Override
    protected void run() throws Exception {
        var lang = currentProgram.getLanguage();
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        if (!lang.getLanguageID().toString().equals("65816:LE:16:default")) {
            throw new IllegalArgumentException("Expected a 65816 program");
        }
        String[] args = getScriptArgs();
        if (args.length == 0 && !isRunningHeadless()) {
            if (currentAddress == null || !currentAddress.getAddressSpace().equals(space)) {
                throw new IllegalArgumentException("Place the cursor in the default bus space");
            }
            String mode = askString("65816 variants", "Entry E/M/X (000, 001, 010, 011, 111 or all)", "all");
            args = new String[] {Long.toHexString(currentAddress.getOffset()), mode};
            if (askYesNo("65816 variants", "Export to a new JSON file?")) {
                args = new String[] {args[0], mode, askFile("New variant graph", "Export").getPath()};
            }
        }
        if (args.length < 2 || args.length > 3 || !args[0].matches("[0-9A-Fa-f]{1,6}")
                || !(args[1].equals("all") || MODES.contains(args[1]))) {
            throw new IllegalArgumentException("Expected hex PC, E/M/X (000,001,010,011,111,all) and optional new JSON path");
        }
        int pc = Integer.parseInt(args[0], 16);
        List<String> modes = args[1].equals("all") ? MODES : List.of(args[1]);
        List<Key> roots = modes.stream().map(m -> new Key(pc, m, "?")).toList();
        Set<Key> pending = new LinkedHashSet<>(roots);
        Map<Key, Node> nodes = new LinkedHashMap<>();
        int schemaVersion = 2;
        while (!pending.isEmpty() && nodes.size() < LIMIT) {
            monitor.checkCancelled();
            Key key = pending.iterator().next();
            pending.remove(key);
            Node node = visit(key);
            nodes.put(key, node);
            for (Edge edge : node.edges) {
                if (edge.target.frame != null) {
                    schemaVersion = 3;
                }
                if (!nodes.containsKey(edge.target)) {
                    pending.add(edge.target);
                }
            }
            println(key + "  " + node.bytes + " " + node.instruction + " " + node.edges
                + (node.stop == null ? "" : " stop=" + node.stop));
        }
        println(nodes.size() + " variants, " + pending.size() + " pending at the limit");
        if (args.length == 3) {
            var graph = new Graph(schemaVersion, lang.getLanguageID().toString(),
                lang.getVersion() + "." + lang.getMinorVersion(), currentProgram.getExecutableSHA256(),
                space.getName(), roots, List.copyOf(nodes.values()), pending);
            monitor.checkCancelled();
            Files.writeString(Path.of(args[2]), new Gson().toJson(graph), StandardOpenOption.CREATE_NEW);
        }
    }
}
