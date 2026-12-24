// peek: stop a program at one address and print its first three arguments.
// Usage: peek ADDRESS PROGRAM [ARGUMENT...]. ADDRESS is the one in objdump.
#include <elf.h>
#include <err.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

// ANCHOR: machine
#ifdef __x86_64__
#define WITH_TRAP(code) (((code) & ~0xffull) | 0xcc)            // int3
#define PC(r) (r).rip
#define PASSED 1    // the processor stops behind the int3
#define ARGS(r) (uint64_t)(r).rdi, (int)(r).rsi, (int)(r).rdx
#else
#define WITH_TRAP(code) (((code) & ~0xffffffffull) | 0xd4200000) // brk
#define PC(r) (r).pc
#define PASSED 0    // the processor stops at the brk
#define ARGS(r) (uint64_t)(r).regs[0], (int)(r).regs[1], \
                (int)(r).regs[2]
#endif
// ANCHOR_END: machine

static uint64_t read_word(pid_t pid, uint64_t at, const char *when)
{
    errno = 0;
    uint64_t word = (uint64_t)ptrace(PTRACE_PEEKTEXT, pid, at, 0);

    if (errno)
        err(1, "cannot read the program");
    fprintf(stderr, "%s", when);
    for (int i = 0; i < 64; i += 8)
        fprintf(stderr, " %02x", (int)(word >> i & 0xff));
    fputc('\n', stderr);
    return word;
}

// ANCHOR: resume
// Let the program run to its next stop. 0 means that it has ended.
static int resume(pid_t pid, int request, int signal)
{
    int status;

    if (ptrace(request, pid, 0, signal) || waitpid(pid, &status, 0) < 0)
        err(1, "cannot resume the program");
    return WIFSTOPPED(status) ? WSTOPSIG(status) : 0;
}
// ANCHOR_END: resume

// ANCHOR: start
static pid_t start(char **argv, uint64_t *base)
{
    char maps[32];
    pid_t pid = fork();

    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execv(argv[0], argv);
        _exit(127);
    }
    waitpid(pid, NULL, 0);      // stops when the new program is loaded
    snprintf(maps, sizeof maps, "/proc/%d/maps", pid);
    FILE *f = fopen(maps, "r");

    if (!f || fscanf(f, "%" SCNx64, base) != 1)
        errx(1, "cannot start %s", argv[0]);
    fclose(f);
    return pid;
}
// ANCHOR_END: start

int main(int argc, char **argv)
{
    struct user_regs_struct r;
    struct iovec regs = { &r, sizeof r };
    uint64_t base;

    if (argc < 3)
        errx(2, "usage: peek ADDRESS PROGRAM [ARGUMENT...]");
    pid_t pid = start(argv + 2, &base);
    uint64_t at = base + strtoull(argv[1], NULL, 16);
    // ANCHOR: loop
    uint64_t code = read_word(pid, at, "before");

    ptrace(PTRACE_POKETEXT, pid, at, WITH_TRAP(code));
    read_word(pid, at, "during");
    for (int sig = 0; (sig = resume(pid, PTRACE_CONT, sig));) {
        ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &regs);
        if (sig != SIGTRAP || PC(r) - PASSED != at)
            continue;           // not our stop, pass the signal on
        fprintf(stderr, "stop: base + %#" PRIx64 ", %d, %d\n",
                -base + ARGS(r));
        PC(r) = at;
        ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &regs);
        ptrace(PTRACE_POKETEXT, pid, at, code);
        resume(pid, PTRACE_SINGLESTEP, 0);
        ptrace(PTRACE_POKETEXT, pid, at, WITH_TRAP(code));
        sig = 0;
    }
    // ANCHOR_END: loop
    return 0;
}
