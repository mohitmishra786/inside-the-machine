// Lab 4.2, solution.
//
// Why it works: the loop loads one element, compares it with the element
// before it, and either adds one to a counter or sets it back to 1. A second
// register keeps the largest value of the counter, and that one is returned.
// The common wrong answer counts all rises in the array and never goes back
// to 1. It agrees on arrays with a single run.
int riddle(const int *v, int n);

int riddle(const int *v, int n)
{
    int longest = 0;

    for (int i = 0, length = 0; i < n; i++) {
        length = i && v[i - 1] < v[i] ? length + 1 : 1;
        longest = length > longest ? length : longest;
    }
    return longest;
}
