// Read numbers and print the answer of the riddle.
#include <stdio.h>

int riddle(const int *v, int n);

int main(void)
{
    int v[1000], n = 0;

    while (n < 1000 && scanf("%d", &v[n]) == 1)
        n++;
    printf("%d\n", riddle(v, n));
    return 0;
}
