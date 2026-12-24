// Call the function of lab 4.2 with many small arrays and print the results.
// The checker links it once with the answer and once with the original.
#include <stdio.h>

int riddle(const int *v, int n);

int main(void)
{
    unsigned state = 4;

    for (int round = 0; round < 5000; round++) {
        int v[12], n = round % 13;

        for (int i = 0; i < n; i++) {
            state = state * 1103515245u + 12345u;
            v[i] = (int)(state >> 16 & 7) - 3;
        }
        printf("%d\n", riddle(v, n));
    }
    return 0;
}
