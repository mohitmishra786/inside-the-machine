// Write what the decompiler makes of every function, and who calls it.
// @category Book
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

import java.io.PrintWriter;

public class Dump extends GhidraScript {
    // ANCHOR: dump
    @Override
    public void run() throws Exception {
        DecompileOptions options = new DecompileOptions();
        options.setMaxWidth(70);
        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(options);
        decompiler.openProgram(currentProgram);
        PrintWriter out = new PrintWriter(getScriptArgs()[0]);
        for (Function f : currentProgram.getFunctionManager()
                                        .getFunctions(true)) {
            if (f.isThunk() || f.isExternal())
                continue;
            out.println("// " + f.getEntryPoint());
            out.println(decompiler.decompileFunction(f, 60, monitor)
                                  .getDecompiledFunction().getC());
        }
        out.close();
    }
    // ANCHOR_END: dump
}
