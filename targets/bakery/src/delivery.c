// The two ways to deliver an order.
#include "bakery.h"

int by_van(int cents, int km)
{
    return cents + rounded(km * 37 + 250);
}

int on_foot(int cents, int km)
{
    return cents < 2000 ? cents + rounded(km * 90) : cents;
}
