# skylog: the answer

A header of 20 bytes: the letters `SKY1`, the number of records, the number of
stations, the offset of the names, a CRC-32 of everything from byte 16 on, and
the first minute since the year 2000. Records have 8 bytes: minutes since the
record before, station, tenths of a degree, wind and cloud. The names follow,
each with its length in front.
