// What an order contains and costs.
#include "bakery.h"

// ANCHOR: twins
int pieces(const int *boxes, int n)
{
    int sum = 0;

    for (int i = 0; i < n; i++)
        sum += 12 * boxes[i];
    return sum;
}

int minutes(const int *route, int n)
{
    int sum = 0;

    for (int i = 0; i < n; i++)
        sum += 12 * route[i];
    return sum;
}
// ANCHOR_END: twins

// ANCHOR: order
int order(int pieces, int km)
{
    int cents = rounded(pieces * 29);

    if (km > 5)
        return by_van(cents, km);
    return on_foot(cents, km);
}
// ANCHOR_END: order
