# keeper: the answer

`keeper.packed` is a static program behind the packer of chapter 12. It reads
a configuration, connects to 127.0.0.1, says the name of its station, and
sends invented values of three sensors. The server answers each value: go on
(4), wait longer or shorter (5), or stop (6). A log is written to a new
directory in `/tmp` and removed at the end.

The complete report is `code/ch16/solutions/report.md`.
