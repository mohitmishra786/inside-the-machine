// bakery prints what a number of boxes costs, delivered to a customer.
#include "bakery.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    static const int route[] = { 1, 2, 4 };  // km from shop to shop
    int boxes[8], n = 0;

    while (n < 8 && n + 1 < argc) {
        boxes[n] = atoi(argv[n + 1]);
        n++;
    }
    int count = pieces(boxes, n);

    printf("%d pieces\n", count);
    printf("%d minutes on foot\n", minutes(route, 3));
    printf("%d cents\n", order(count, 7));
    return 0;
}
