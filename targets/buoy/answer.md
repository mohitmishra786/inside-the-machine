# buoy: the answer

A message has a length of 2 bytes, a type, a counter of 4 bytes, a text, and
the exclusive or of all bytes before it. Numbers are big-endian, and the length
counts the type, the counter and the text. The server picks the first counter,
and every question has to add one.
