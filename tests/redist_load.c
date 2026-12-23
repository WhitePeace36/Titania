/* tests/vcredist.sh: LoadLibrary(argv[1]) and say what came back: "LOADED <dll> native <path>" for a file of the
 * prefix, "LOADED <dll> builtin" for Titania's builtin (its path is not in the Windows directory's system
 * directories as a file), "FAILED <dll> <error>" otherwise. With a second argument the DLL's export of that name
 * is called and its result printed (tests/redist_fix.c). argv[1] may be "first.dll|second.dll": first.dll is loaded
 * before (a load on the same thread whose search state must not leak into the second). */
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* "--lock NAME": NAME is loaded on a thread of its own while the install it starts runs; meanwhile (after 1 s) the
 * main thread starts a thread and loads a builtin DLL. Both must not wait for the install (review 120 H1: the install
 * ran with the loader lock held, which a new thread's DLL_THREAD_ATTACH and every other load wait for). */
static volatile LONG a_done;
static DWORD a_ms;
static DWORD t0;
static DWORD WINAPI lock_loader(void *name)
{
    HMODULE m = LoadLibraryA((const char *)name);
    a_ms = GetTickCount() - t0;
    InterlockedExchange(&a_done, m ? 1 : 2);
    return 0;
}
/* the stand-in installers (VCFAKE_UNTIL, tests/redist_ui.sh) end now: what had to happen while they run has happened */
static void go(void) { CloseHandle(CreateFileA("C:\\go.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); }
static DWORD WINAPI lock_other(void *p) { (void)p; return 7; }
static int lock_probe(const char *name)
{
    t0 = GetTickCount();
    HANDLE a = CreateThread(NULL, 0, lock_loader, (void *)name, 0, NULL);
    Sleep(1000);
    HANDLE b = CreateThread(NULL, 0, lock_other, NULL, 0, NULL);
    DWORD code = 0;
    WaitForSingleObject(b, 60000);
    GetExitCodeThread(b, &code);
    HMODULE v = LoadLibraryA("version.dll");
    DWORD other_ms = GetTickCount() - t0;
    int a_running = !InterlockedCompareExchange(&a_done, 0, 0);   /* still waiting for the install */
    go();
    WaitForSingleObject(a, 120000);
    printf("OTHER %lu ms (thread %lu, version.dll %s), %s %s after %lu ms\n", other_ms, code, v ? "loaded" : "failed", name,
           a_done == 1 ? "loaded" : "failed", a_ms);
    if (code == 7 && v && a_running && a_done == 1) printf("LOCK OK\n");
    return 0;
}

/* "--two NAME FN": two threads load NAME at the same time (its install is asked for by both) and call its export FN:
 * one window, the other thread waits for that install's result instead of failing or asking again */
static const char *two_fn;
static DWORD WINAPI two_load(void *name)
{
    HMODULE m = LoadLibraryA((const char *)name);
    DWORD err = m ? 0 : GetLastError();
    int (*fn)(void) = m ? (int (*)(void))GetProcAddress(m, two_fn) : NULL;
    return m ? (fn ? (DWORD)fn() : 1000) : 2000 + err;
}
/* "--late NAME FN": --two, and a third thread loads NAME 1.5 s later (after the waiting thread's bound, while the
 * install still runs in a live thread): "slow" when it waited for that install too (review 276 M1: not abandoned) */
static int two_probe(const char *name, const char *fn, BOOL late)
{
    two_fn = fn;
    HANDLE t[3];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, two_load, (void *)name, 0, NULL);
    DWORD r[3] = { 0, 0, 0 }, ms = 0;
    if (late) {
        Sleep(1500);
        DWORD t0 = GetTickCount();
        t[2] = CreateThread(NULL, 0, two_load, (void *)name, 0, NULL);
        WaitForSingleObject(t[2], 120000);
        ms = GetTickCount() - t0;
        GetExitCodeThread(t[2], &r[2]);
    } else WaitForMultipleObjects(2, t, FALSE, 120000);
    go();
    WaitForMultipleObjects(2, t, TRUE, 120000);
    for (int i = 0; i < 2; i++) GetExitCodeThread(t[i], &r[i]);
    if (late) printf("LATE %lu %lu %lu %s\n", r[0], r[1], r[2], ms < 500 ? "fast" : "slow");
    else printf("TWO %lu %lu\n", r[0], r[1]);   /* 100: loaded, the export ran; 2000 + error: the load failed */
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "--lock") && argc > 2) return lock_probe(argv[2]);
    if (!strcmp(argv[1], "--two") && argc > 3) return two_probe(argv[2], argv[3], FALSE);
    if (!strcmp(argv[1], "--late") && argc > 3) return two_probe(argv[2], argv[3], TRUE);
    /* "a.dll|b.dll": a.dll is loaded first (reported too), b.dll is the one the rest is about */
    char *name = argv[1], *bar;
    HMODULE m;
    while ((bar = strchr(name, '|'))) {
        *bar = 0;
        m = LoadLibraryA(name);
        printf("%s %s\n", m ? "LOADED" : "FAILED", name);
        name = bar + 1;
    }
    SetLastError(0xdeadbeef);
    m = LoadLibraryA(name);
    if (!m) { printf("FAILED %s %lu\n", name, GetLastError()); return 1; }
    char path[MAX_PATH] = "";
    GetModuleFileNameA(m, path, MAX_PATH);
    int native = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    printf("LOADED %s %s %s\n", name, native ? "native" : "builtin", native ? path : "");
    if (argc > 2) {
        int (*fn)(void) = (int (*)(void))GetProcAddress(m, argv[2]);
        printf("%s=%d\n", argv[2], fn ? fn() : -1);
    }
    return 0;
}
