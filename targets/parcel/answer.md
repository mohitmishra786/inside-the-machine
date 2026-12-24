# parcel: the answer

This page gives away lab 2.1.

`parcel` prints one line and forks. The child makes `/tmp/parcel`, writes
`label.txt` there, and sends one UDP datagram with the text `here` to port
28960 on 127.0.0.1. Set `PARCEL_TALK=1` to see it report that.
