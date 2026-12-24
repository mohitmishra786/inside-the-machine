# depot: the answer

`depot` keeps a list of items in a text file. The last line of the file is
a seal, a checksum over the names and counts. `depot check` computes the
seal again and compares.

| Function | What it does | How to recognise it without its name |
|---|---|---|
| `main` | finds the command in a table and jumps to it | first argument of `__libc_start_main` |
| `cmd_list` | prints every item | formats `%-24s %7u` and `%u items` |
| `cmd_check` | compares the stored seal with a new one | uses `seal broken:` and `seal intact` |
| `cmd_add`, `cmd_take` | change one count | the strings `depot is full` and `not enough in stock` |
| `cmd_reseal` | loads and saves, which writes a new seal | uses `seal replaced` |
| `store_load` | reads the file | calls `fopen`, `fgets`, `sscanf` |
| `store_save` | sorts and writes the file | calls `fopen`, `qsort`, `fprintf` |
| `store_find` | looks up an item by name | a loop around `strcmp` |
| `store_seal` | feeds `name=count;` for each item to `seal_mix` | the format `%s=%u;` and the constant `0x811c9dc5` |
| `seal_mix` | one string of 32-bit FNV-1a | the constant `0x1000193` |
| `by_name` | orders two items for `qsort` | only its address is used, by `store_save` |
| `fail` | prints a message and exits | four callers, ends in `exit` |

GCC inlined `usage`, `parse_count`, `show` and `parse_line`, so they do not
exist in the program. It also inlined `store_seal` into `store_save`, and
kept a separate copy for `cmd_check`.

The usage text does not mention `reseal`. The string and the table entry
give it away.
