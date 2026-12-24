// Flag XCE instructions whose fall-through Carry setter is bypassed by a conditional jump.
// @category 65816
import java.io.PrintStream;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;

public class Flag65816XceCarryJoins extends GhidraScript {
    private static final String CATEGORY = "65816 XCE Carry";

    private boolean ordinary(Instruction i) {
        return i != null && i.getFlowOverride() == FlowOverride.NONE
            && !i.isLengthOverridden() && !i.isFallThroughOverridden()
            && !i.getFlowType().isComputed();
    }

    private String knownCarry(Instruction i) throws Exception {
        return switch (i.getMnemonicString()) {
            case "SEC" -> "C1";
            case "CLC" -> "C0";
            case "REP", "SEP" -> (i.getBytes()[1] & 1) == 0 ? null
                : i.getMnemonicString().equals("REP") ? "C0" : "C1";
            default -> null;
        };
    }

    private String mx(int bits) {
        return "M" + ((bits >> 5) & 1) + " X" + ((bits >> 4) & 1);
    }

    private String widths(Instruction i) throws Exception {
        var m = i.getValue(currentProgram.getRegister("ctx_MF"), false);
        var x = i.getValue(currentProgram.getRegister("ctx_XF"), false);
        if (m == null || x == null) {
            return "?";
        }
        int bits = m.intValue() * 32 + x.intValue() * 16;
        return switch (i.getMnemonicString()) {
            case "PLP" -> "?";
            case "REP" -> mx(bits & ~i.getBytes()[1]);
            case "SEP" -> mx(bits | i.getBytes()[1]);
            default -> mx(bits);
        };
    }

    private String status(Instruction i, boolean carry, boolean taken) throws Exception {
        for (int n = 0; n < 16 && ordinary(i) && !i.getFlowType().isCall(); n++) {
            String op = i.getMnemonicString();
            if (carry) {
                String c = knownCarry(i);
                if (c != null) {
                    return c;
                }
                if (op.equals("BCS") || op.equals("BCC")) {
                    return taken == op.equals("BCS") ? "C1" : "C0";
                }
            }
            else if (op.equals("PHP")) {
                return "saved " + widths(i);
            }
            else if (op.equals("PEA")) {
                return "saved " + mx(i.getBytes()[1]);
            }
            switch (op) {
                case "NOP", "REP", "SEP", "CLC", "SEC", "BRA", "BRL", "BNE", "BEQ",
                     "BVS", "BVC", "BPL", "BMI", "BCS", "BCC", "LDA", "LDX", "LDY":
                    break;
                default: return "?";
            }
            Address address = i.getAddress();
            if (currentProgram.getReferenceManager().hasReferencesTo(address)
                    || currentProgram.getSymbolTable().isExternalEntryPoint(address)
                    || currentProgram.getFunctionManager().getFunctionAt(address) != null) {
                break;
            }
            i = currentProgram.getListing().getInstructionBefore(address);
            if (i == null || !address.equals(i.getFallThrough())) {
                break;
            }
            taken = false;
        }
        return "?";
    }

    private String state(Instruction from, String op, boolean taken) throws Exception {
        if (!ordinary(from) || (!taken && from.getFlowType().isCall())) {
            return "?";
        }
        var e = from.getValue(currentProgram.getRegister("ctx_EF"), false);
        if (e == null || from.getMnemonicString().equals("XCE")) {
            return "?";
        }
        boolean nativeMode = e.signum() == 0;
        String state = nativeMode ? widths(from) + " E0" : "M1 X1 E1";
        return op.equals("XCE") || (nativeMode && op.equals("PLP"))
            ? state + " " + status(from, op.equals("XCE"), taken) : state;
    }

    private boolean reportJoin(Instruction target, PrintStream out) throws Exception {
        Address address = target.getAddress();
        var refs = currentProgram.getReferenceManager();
        if (!refs.hasReferencesTo(address)) {
            return false;
        }
        String op = target.getMnemonicString();
        Listing listing = currentProgram.getListing();
        Address origin = target.getFallFrom();
        Instruction previous = origin == null ? null : listing.getInstructionAt(origin);
        String first = previous == null ? null : state(previous, op, false);
        String carry = op.equals("XCE") && ordinary(target) && ordinary(previous)
            ? knownCarry(previous) : null;
        boolean reported = false;
        for (Reference ref : refs.getReferencesTo(address)) {
            monitor.checkCancelled();
            var type = ref.getReferenceType();
            if (!type.isJump() && !type.isCall()) {
                continue;
            }
            Instruction from = listing.getInstructionAt(ref.getFromAddress());
            if (from == null || from.equals(target)) {
                continue;
            }
            String incoming = state(from, op, true);
            if (first == null) {
                first = incoming;
                origin = from.getAddress();
                continue;
            }
            if (!reported && (!first.equals(incoming) || first.contains("?"))) {
                println(address + " " + op + " from " + origin + " [" + first + "] and "
                    + from.getAddress() + " [" + incoming + "]. Check mode and immediate widths.");
                reported = true;
            }
            if (carry != null && type.isJump() && type.isConditional() && ordinary(from)
                    && from.getFlowType().isConditional() && from.getAddress().compareTo(origin) < 0
                    && !carry.equals(status(from, true, true))) {
                BookmarkManager bookmarks = currentProgram.getBookmarkManager();
                if (bookmarks.getBookmark(address, BookmarkType.WARNING, CATEGORY) == null) {
                    bookmarks.setBookmark(address, BookmarkType.WARNING, CATEGORY,
                        from.getMnemonicString() + " at " + from.getAddress() + " bypasses "
                        + previous.getMnemonicString() + " at " + origin + ". Check Carry before XCE.");
                }
                if (out != null) {
                    out.printf("XCE_JOIN|%06x|%06x|%s%n", address.getOffset(),
                        from.getAddress().getOffset(), previous.getMnemonicString());
                }
                return true;
            }
        }
        return false;
    }

    @Override
    protected void run() throws Exception {
        if (!currentProgram.getLanguage().getLanguageID().toString().startsWith("65816:")) {
            throw new IllegalArgumentException("This script requires the 65816 language");
        }

        String[] args = getScriptArgs();
        int tx = currentProgram.startTransaction("Flag 65816 joins");
        boolean commit = false;
        try (PrintStream out = args.length == 0 ? null : new PrintStream(args[0])) {
            int warnings = 0;
            for (Instruction i : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                if (reportJoin(i, out)) {
                    warnings++;
                }
            }
            println("Potential XCE Carry joins: " + warnings);
            commit = true;
        }
        finally {
            currentProgram.endTransaction(tx, commit);
        }
    }
}
