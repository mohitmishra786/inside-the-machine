# cellar: the answer

The code is `copper`. `knead` folds each character into a running byte with a
xor, a rotation and an addition, and the six results are compared with a table
that `gen.c` computes at build time. The solution in `code/ch15/solutions/`
recovers a code with angr in under forty lines.
