# roster: the answer

`struct entry` has 48 bytes: `next`, `name`, `hash`, `visits`, `vip`, four
scores from offset 24, and `balance` at 40. `struct table` has 16 bytes: the
array of buckets, its size and the number of guests. `table.c` uses them.
