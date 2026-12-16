package ghidra65816;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.math.BigInteger;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;
import ghidra65816.snes.SnesRomLoader;

class SnesImportCleanupTest {
    @BeforeAll
    static void initialize() throws Exception {
        PcodeEmulatorRegressionTest.initializeGhidra();
    }

    @Test
    void preservesResetCodeOverlappingAnOptionalVectorAndRejectsReload() throws Exception {
        byte[] image = new byte[0x8000];
        image[0x7fd5] = 0x20;
        image[0x7fd7] = 5;
        image[0x7fdc] = image[0x7fdd] = -1;
        image[0x7fe4] = (byte) 0xa9;
        image[0x7ffc] = (byte) 0xe4;
        image[0x7ffd] = -1;
        try (var file = new ByteArrayProvider("overlap.sfc", image)) {
            var loader = new SnesRomLoader();
            var spec = loader.findSupportedLoadSpecs(file).iterator().next();
            var settings = new ImporterSettings(file, file.getName(), null, "/", false, spec,
                List.of(), this, new MessageLog(), new TaskMonitorAdapter(true));
            try (var loaded = loader.load(settings)) {
                var program = (Program) loaded.getPrimaryDomainObject(this);
                try {
                    var space = program.getAddressFactory().getDefaultAddressSpace();
                    var reset = space.getAddress(0xffe4);
                    var at = space.getAddress(0x8123);
                    var ctx = program.getProgramContext();
                    var mf = ctx.getRegister("ctx_MF");
                    try (var tx = program.openTransaction("Analyst edits")) {
                        program.getSymbolTable().createLabel(at, "Known", SourceType.USER_DEFINED);
                        program.getReferenceManager().addMemoryReference(
                            at, reset, RefType.DATA, SourceType.USER_DEFINED, 0);
                        ctx.setValue(mf, at, at, BigInteger.ZERO);
                    }
                    assertThrows(IOException.class, () -> loader.loadInto(program, settings));
                    assertEquals("Known", program.getSymbolTable().getPrimarySymbol(at).getName());
                    assertEquals(reset, program.getReferenceManager().getReferencesFrom(at)[0].getToAddress());
                    assertEquals(BigInteger.ZERO, ctx.getValue(mf, at, false));
                    assertEquals(2, program.getListing().getInstructionAt(reset).getLength());
                }
                finally {
                    program.release(this);
                }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void discardsPartialPrograms(boolean sram) throws Exception {
        byte[] image = new byte[0x8000];
        image[0x7fd5] = 0x20;
        if (sram) {
            image[0x7fd6] = 2;
            image[0x7fd8] = 3;
        }
        image[0x7fd7] = 5;
        image[0x7fdc] = image[0x7fdd] = -1;
        // LDA at FFFB overlaps the two-byte reset vector data item.
        image[0x7ffb] = (byte) 0xa9;
        image[0x7ffc] = (byte) 0xfb;
        image[0x7ffd] = -1;
        try (var file = new ByteArrayProvider("cleanup.sfc", image)) {
            for (boolean cancel : new boolean[] { true, false }) {
                var loader = new SnesRomLoader() {
                    Program partial;
                    @Override
                    protected void load(Program program, ImporterSettings settings)
                            throws IOException, CancelledException {
                        partial = program;
                        super.load(program, settings);
                    }
                };
                var monitor = new TaskMonitorAdapter(true) {
                    @Override
                    public void checkCancelled() throws CancelledException {
                        if (cancel && loader.partial != null && loader.partial.getMemory().getNumAddresses() > 0) {
                            throw new CancelledException();
                        }
                    }
                };
                var spec = loader.findSupportedLoadSpecs(file).iterator().next();
                var settings = new ImporterSettings(file, file.getName(), null, "/", false, spec,
                    List.of(), this, new MessageLog(), monitor);
                if (cancel) {
                    assertThrows(CancelledException.class, () -> loader.load(settings));
                }
                else {
                    var failure = assertThrows(IOException.class, () -> loader.load(settings));
                    assertTrue(failure.getMessage().contains("Cannot decode"), failure.toString());
                }
                assertTrue(loader.partial.isClosed());
            }
        }
    }
}
