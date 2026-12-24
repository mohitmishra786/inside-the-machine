// Print where the program uses each of its texts.
// @category Book
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.util.DefinedStringIterator;

import java.io.PrintWriter;

public class Uses extends GhidraScript {
    // ANCHOR: uses
    void uses(PrintWriter out, Data d) {
        String text = StringDataInstance.getStringDataInstance(d)
                                        .getStringValue();
        for (Reference r : getReferencesTo(d.getAddress())) {
            Function f = getFunctionContaining(r.getFromAddress());
            out.printf("%-26s %s  %s%n",
                       text.strip().replace("\n", ""),
                       r.getFromAddress(),
                       f == null ? "in no function" : f.getName());
        }
    }
    // ANCHOR_END: uses

    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (Data d : DefinedStringIterator.forProgram(currentProgram))
                uses(out, d);
        }
    }
}
