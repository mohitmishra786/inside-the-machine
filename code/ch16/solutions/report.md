# Report: keeper

A complete report for x86-64. Yours will have other words and perhaps another order. Compare the claims.

## Identity

`keeper` (the file `keeper.packed` of the book) and its configuration `keeper.cfg`. The SHA-256 sums of the release files are in `SHA256SUMS`.

## Summary

keeper reads a configuration, connects to a server on the same computer and sends it invented values for a few sensors. It writes one log file in a new folder under `/tmp` and removes both before it ends. It contacts no other computer and changes no other file, so it is harmless.

## Claims

<!-- ANCHOR: claims -->
| # | Claim | Evidence | How sure |
|--|-------|---------|----|
| 1 | The file is packed. | No sections. A segment without bytes in the file. | certain |
| 2 | It connects only to this computer. | The address `127.0.0.1` is a constant in the code. The configuration has a port and no address. | certain |
| 3 | Its first message names a station. | Seen with `listen.py`. The name is in the configuration too. | certain |
<!-- ANCHOR_END: claims -->
| 4 | The configuration has a sum, and a damaged file is refused. | The function that reads it. Tested with 100 damaged files in lab 16.1. | certain |
| 5 | The values are invented. | They are computed from the number of the sensor and of the round. No system call reads a device. | certain |
| 6 | The server can change the waiting time and stop the program. | Types 5 and 6 in the loop that sends the readings. Tested with the server of lab 16.3. | certain |
| 7 | The data of a message are combined with four bytes that the server chooses. | The function that sends, and the reply to the first message. | certain |
| 8 | The log is always removed. | The calls at the end of `main`. If the process is killed before that, the folder stays. | likely |

## How to recognise it

The rules in `ex2.yar`. The folder `/tmp/keeper-` with six more characters exists while it runs. The port is 7117 with this configuration, and another configuration can change it.

## What is open

Nobody has said who runs the server and what it does with the values. The program cannot answer that.
