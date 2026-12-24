# turnstile: the answer

This page gives away lab 1.2.

The password is `saffron19`. A running value starts at 7. For each character
it becomes `value * 5 + character`, modulo 256, and has to equal the stored
byte. To decode, compute `stored[i] - 5 * stored[i - 1]`, modulo 256.
