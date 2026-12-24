# postcard: the answer

`postcard` prints a greeting. Before that it makes `/tmp/postcard`, writes
`visit.log` there, and tries to connect to port 4711 on 127.0.0.1. It says so
on stderr. It never reads what an answer on that port would say.
