// Apply the notes of a session to a program: types, names and prototypes.
//
// Arguments: a C header with types, and a file of notes. Each line there has
// an address as objdump prints it, and then one of these:
//   PROTOTYPE             a function
//   PROTOTYPE ; noreturn  a function that never returns
//   = NAME TYPE           a variable
//   " TEXT                a comment in front of a function
// @category Book
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.data.DataTypeParser;

import java.nio.file.Files;
import java.nio.file.Path;

public class Apply extends GhidraScript {
    // ANCHOR: function
    void function(Address at, String prototype, boolean leaves)
            throws Exception {
        Function f = getFunctionAt(at);
        if (f == null) {
            disassemble(at);
            f = createFunction(at, null);
        }
        FunctionDefinitionDataType type =
            new FunctionSignatureParser(types, null)
                .parse(null, prototype);
        SourceType ours = SourceType.USER_DEFINED;
        runCommand(new ApplyFunctionSignatureCmd(at, type, ours));
        f.setName(type.getName(), ours);
        f.setNoReturn(leaves);
    }
    // ANCHOR_END: function

    void variable(Address at, String name, String type) throws Exception {
        DataTypeParser parser = new DataTypeParser(types, types, null,
                                                   DataTypeParser.AllowedDataTypes.ALL);
        clearListing(at);
        createData(at, parser.parse(type));
        createLabel(at, name, true, SourceType.USER_DEFINED);
    }

    DataTypeManager types;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        types = currentProgram.getDataTypeManager();
        if (!args[0].equals("-"))
            new CParser(types, true, null).parse(Files.readString(Path.of(args[0])));
        for (String line : Files.readAllLines(Path.of(args[1]))) {
            if (line.isBlank() || line.startsWith("#"))
                continue;
            String[] part = line.strip().split("\\s+", 2);
            Address at = currentProgram.getImageBase().add(Long.parseLong(part[0], 16));
            if (part[1].startsWith("=")) {
                String[] words = part[1].substring(1).strip().split("\\s+", 2);
                variable(at, words[0], words[1]);
            } else if (part[1].startsWith("\"")) {
                setPlateComment(at, part[1].substring(1).strip());
            } else {
                String[] halves = part[1].split(";");
                function(at, halves[0].strip(), halves.length > 1);
            }
        }
        analyzeChanges(currentProgram);
    }
}
