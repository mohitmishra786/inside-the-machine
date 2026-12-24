# aviary: the answer

Three classes: `Bird` is abstract, `Owl` and `Parrot` derive from it. An
object starts with the pointer to its table of virtual functions. The name
follows at offset 8 and takes 32 bytes, the weight is at offset 40, and the
word of a `Parrot` starts at offset 48.
