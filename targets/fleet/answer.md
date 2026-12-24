# fleet: the answer

This page gives away lab 9.1.

After the letters `FLT` and a 1 the file is a chain of parts. Each has a type,
a zero, a big-endian length of 2 bytes and its data, filled up with zeros to a
multiple of 4. `H` holds the year and the number of ships, `S` a ship, `N` a
note, and `E` the checksum, which rotates by one bit before it adds a byte.
