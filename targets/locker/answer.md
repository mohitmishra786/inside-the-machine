# locker: the answer

This page gives away lab 1.1.

The password is `heron.on.ice`. Each byte is stored as `0xff - byte`. The
program decodes all of them into a buffer on the stack and calls `strcmp`, so
a breakpoint there shows the password.
