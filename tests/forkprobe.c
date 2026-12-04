/* LD_PRELOAD for unixcall (topics 270, 275): fork, getaddrinfo, gmtime and localtime_r that record the stack pointer
 * mod 16 at their entry and go on to libc's. They stand for a libc whose functions keep SSE values on the stack (CachyOS
 * lib32-glibc, x86-64-v3): Titania's executable exports these names, so these are what Titania's call; a host library's
 * call that skipped Titania's would reach them directly, with the caller's alignment. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <sys/types.h>
#include <time.h>
__attribute__((visibility("default"))) unsigned forkprobe_entry_sp[4] = { 99, 99, 99, 99 };
__attribute__((visibility("default"))) int forkprobe_early = -1;   /* the calls from the constructor below worked */
void *forkprobe_next[4];
__attribute__((constructor)) static void forkprobe_init(void)
{
    static const char *const names[4] = { "fork", "getaddrinfo", "gmtime", "localtime_r" };
    for (int i = 0; i < 4; i++) forkprobe_next[i] = dlsym(RTLD_NEXT, names[i]);
    /* a host library constructor runs before the executable's: Titania's wrappers must already work (review 275 L2) */
    struct tm *(*gm)(const time_t *) = dlsym(RTLD_DEFAULT, "gmtime");
    struct tm *(*lt)(const time_t *, struct tm *) = dlsym(RTLD_DEFAULT, "localtime_r");
    int (*gai)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = dlsym(RTLD_DEFAULT, "getaddrinfo");
    time_t now = 0; struct tm tm;
    struct addrinfo hints = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV }, *ai = NULL;
    forkprobe_early = gm && lt && gai && gm(&now) && lt(&now, &tm) && gai("127.0.0.1", "80", &hints, &ai) == 0;
    if (ai) freeaddrinfo(ai);
}
#ifdef __i386__
#define PROBE(name, i) __asm__(".text\n.globl " #name "\n.type " #name ",@function\n" #name ":\n" \
        "    call 1f\n1:  popl %ecx\n"   /* (esp is back at its entry value) */ \
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ecx\n" \
        "    movl %esp, %eax\n    andl $15, %eax\n" \
        "    movl forkprobe_entry_sp@GOT(%ecx), %edx\n    movl %eax, 4*" #i "(%edx)\n" \
        "    movl forkprobe_next@GOT(%ecx), %edx\n    jmp *4*" #i "(%edx)\n");
#else
#define PROBE(name, i) __asm__(".text\n.globl " #name "\n.type " #name ",@function\n" #name ":\n" \
        "    movq %rsp, %rax\n    andl $15, %eax\n" \
        "    movq forkprobe_entry_sp@GOTPCREL(%rip), %r11\n    movl %eax, 4*" #i "(%r11)\n" \
        "    movq forkprobe_next@GOTPCREL(%rip), %r11\n    jmp *8*" #i "(%r11)\n");
#endif
PROBE(fork, 0)
PROBE(getaddrinfo, 1)
PROBE(gmtime, 2)
PROBE(localtime_r, 3)
