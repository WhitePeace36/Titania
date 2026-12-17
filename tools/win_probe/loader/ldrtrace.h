/*
 * ldrtrace.h - loader event trace shared by the loader oracle and its scenario DLLs.
 *
 * Events go into one fixed buffer inside ldr_log.dll (kernel32 only, no CRT, safe in DllMain and TLS
 * callbacks). Scenario DLLs import ldr_log.dll; the driver reads the buffer back after each step.
 * Thread roles are assigned at log time from a small tid table the driver (or a DllMain that creates a
 * thread) fills: THREAD_ATTACH/DETACH from unregistered threads (Windows' loader/thread-pool workers) are
 * dropped, every other event from them is kept as role 0 ("other").
 * ldr_log.c is just `#define LDR_LOG_BUILD` + this header.
 */
#ifndef LDRTRACE_H
#define LDRTRACE_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifdef LDR_LOG_BUILD
#define LDR_API __declspec(dllexport)
#else
#define LDR_API __declspec(dllimport)
#endif

#ifdef _MSC_VER
#define LDR_THREAD __declspec(thread)
#else
#define LDR_THREAD __thread /* GCC >= 13 emits PE .tls for this, MinGW ignores __declspec(thread) */
#endif

enum { LDR_ROLE_OTHER, LDR_ROLE_MAIN, LDR_ROLE_WORKER };

struct ldr_ev {
    char mod[16];
    char ev[8];
    unsigned reason;
    int reserved; /* lpReserved != NULL */
    int role;
    volatile LONG ready; /* set last: a reader never sees a half-written slot */
};

#define LDR_LOG_MAX 4096

/* cdecl on purpose: undecorated export names on x86 with both MSVC and MinGW */
LDR_API void ldr_log_event(const char *mod, const char *ev, unsigned reason, int reserved);
LDR_API void ldr_log_role(DWORD tid, int role); /* role 0 removes the tid */
LDR_API LONG ldr_log_count(void);               /* number of slots claimed, may exceed LDR_LOG_MAX */
LDR_API const struct ldr_ev *ldr_log_get(LONG i);

/* The DllMain of a plain scenario DLL: log every reason, succeed. */
#define LDR_DLLMAIN(name)                                                  \
    BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)                  \
    {                                                                      \
        (void)h;                                                           \
        ldr_log_event(name, "dm", r, res != NULL);                         \
        return TRUE;                                                       \
    }

#ifdef LDR_LOG_BUILD
static struct ldr_ev g_ev[LDR_LOG_MAX];
static volatile LONG g_n;
static struct { volatile LONG tid, role; } g_roles[8];

static void ldr_copy(char *d, const char *s, int cap)
{
    int i = 0;
    for (; s && s[i] && i < cap - 1; i++)
        d[i] = s[i];
    d[i] = 0;
}

static int ldr_role_of(DWORD tid)
{
    for (int i = 0; i < 8; i++)
        if ((DWORD)g_roles[i].tid == tid)
            return (int)g_roles[i].role;
    return LDR_ROLE_OTHER;
}

LDR_API void ldr_log_event(const char *mod, const char *ev, unsigned reason, int reserved)
{
    int role = ldr_role_of(GetCurrentThreadId());
    if (role == LDR_ROLE_OTHER && (reason == DLL_THREAD_ATTACH || reason == DLL_THREAD_DETACH))
        return;
    LONG i = InterlockedIncrement(&g_n) - 1;
    if (i < 0 || i >= LDR_LOG_MAX)
        return;
    ldr_copy(g_ev[i].mod, mod, sizeof g_ev[i].mod);
    ldr_copy(g_ev[i].ev, ev, sizeof g_ev[i].ev);
    g_ev[i].reason = reason;
    g_ev[i].reserved = reserved;
    g_ev[i].role = role;
    InterlockedExchange(&g_ev[i].ready, 1);
}

LDR_API void ldr_log_role(DWORD tid, int role)
{
    for (int i = 0; i < 8; i++)
        if ((DWORD)g_roles[i].tid == tid) {
            if (!role)
                InterlockedExchange(&g_roles[i].tid, 0);
            else
                InterlockedExchange(&g_roles[i].role, role);
            return;
        }
    if (!role)
        return;
    for (int i = 0; i < 8; i++)
        if (!g_roles[i].tid) {
            InterlockedExchange(&g_roles[i].role, role);
            InterlockedExchange(&g_roles[i].tid, (LONG)tid);
            return;
        }
}

LDR_API LONG ldr_log_count(void) { return g_n; }

LDR_API const struct ldr_ev *ldr_log_get(LONG i)
{
    return i >= 0 && i < LDR_LOG_MAX && g_ev[i].ready ? &g_ev[i] : NULL;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)
{
    (void)h, (void)r, (void)res;
    return TRUE;
}
#endif
#endif
