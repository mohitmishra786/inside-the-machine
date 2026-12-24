// riddle, the target of lab 4.2: the length of the longest rising run.
int riddle(const int *v, int n);

int riddle(const int *v, int n)
{
    int best = 0, run = 0;

    for (int i = 0; i < n; i++) {
        if (i > 0 && v[i] > v[i - 1])
            run++;
        else
            run = 1;
        if (run > best)
            best = run;
    }
    return best;
}
