// The function grade of cloak as somebody would write it. It is not part of
// the program. A test compares the two.

// ANCHOR: plain
int grade_plain(const char *s)
{
    int sum = 0, other = 0;

    for (int i = 0; s[i]; i++) {
        if (s[i] >= '0' && s[i] <= '9')
            sum += (s[i] - '0') * (i + 1);
        else
            other++;
    }
    if (other > 1)
        return -1;
    return sum;
}
// ANCHOR_END: plain
