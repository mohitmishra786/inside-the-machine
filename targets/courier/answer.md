# courier: the answer

This page gives away labs 5.1 and 5.2.

`courier` reads a map, one `FROM TO COST` link on each line, and prints the
cheapest route between two stations with Dijkstra's algorithm.

| Function | What it does | How to recognise it without its name |
|---|---|---|
| `main` | finds the command in a table and jumps to it | first argument of `__libc_start_main` |
| `cmd_stations` | prints the sorted station names | calls `qsort`, then `puts` in a loop |
| `cmd_route` | finds and prints one route | uses `unknown station`, `no route`, `cost %u` |
| `map_load` | reads the file | calls `fopen`, `fgets`, `sscanf` |
| `map_link` | stores one link | uses `too many links`, calls `name_add` twice |
| `name_add` | adds a station if it is new | uses `too many stations` and `name too long` |
| `name_find` | looks up a station | starts from 5381, multiplies by 33, then a `strcmp` loop |
| `name_hash` | the hash alone | the same constants. Nothing calls it, because GCC inlined it in both places |
| `plan_make` | Dijkstra's algorithm | fills two arrays with -1, then loops over the two heap functions |
| `heap_push` | adds an entry to the heap | halves an index in a loop |
| `heap_pop` | removes the cheapest entry | doubles an index in a loop |
| `plan_print` | prints the route from the start | uses ` -> ` and calls itself |
| `by_name` | orders two stations for `qsort` | only its address is used, by `cmd_stations` |
| `fail` | prints a message and exits | four callers, ends in `exit` |
