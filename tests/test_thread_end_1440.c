/* Wave 1440: nothing writes into the memory of a thread that ended, and nothing of it stays behind.
 *   fls     LIFE-2: FlsFree waits for the slot's callback that still runs in an ending thread (bug: it returned at once, and a DLL
 *           unloaded then was executed after its unmap)
 *   notify  NEW-1: NtNotifyChangeKey and the end of the calling thread
 *   attach  NEW-2: TerminateThread on a thread that is still in DLL_THREAD_ATTACH (here a TLS callback)
 *   fault   UNL-3: an FLS callback at the process's end handles a fault inside an API call it makes (bug: fatal, and no DLL got its
 *           DLL_PROCESS_DETACH)
 * Recorded on Windows 11 26100, both arches: q1440.fls.while_the_callback_runs.* (sweep353), q1440.notify.*, q1440.attach.* (sweep327).
 * The order is forced by events; the waits of 100 ms are for what must not happen. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

typedef struct { volatile HANDLE in, go; volatile DWORD slot; volatile LONG ended, wait_out, last; } shared_t;

#ifdef THREAD_END_DLL
__declspec(dllexport) shared_t dll_state;
static volatile LONG code_ran;
static void WINAPI dll_cb(void *v)
{
    (void)v;
    SetEvent(dll_state.in);
    WaitForSingleObject(dll_state.go, 10000);
    code_ran++;                    /* (the DLL's own code and data: gone if FlsFree did not wait) */
    InterlockedExchange(&dll_state.ended, 1);
}
__declspec(dllexport) void dll_set(void) { FlsSetValue(dll_state.slot, (void *)5); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, void *end)
{
    (void)h;
    if (why == DLL_PROCESS_ATTACH) dll_state.slot = FlsAlloc(dll_cb);
    if (why == DLL_PROCESS_DETACH) {
        BOOL ok = FlsFree(dll_state.slot);   /* (under the loader lock, which the ending thread wants next) */
        if (!end) *(volatile LONG *)&dll_state.wait_out = ok;
        else if (dll_state.last) {
            DWORD n;
            static const char text[] = "THREAD END fls OK\r\n";   /* the process's end does not wait for the callback that never returns */
            static const char fault[] = "THREAD END fault OK\r\n";
            if (dll_state.last == 2) { if (dll_state.ended == 1) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), fault, sizeof fault - 1, &n, NULL); }
            else if (ok) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, sizeof text - 1, &n, NULL);
        }
    }
    return TRUE;
}
#else
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- fls ---- */
static shared_t me;
static volatile LONG own_free = -1, how, values;
static jmp_buf out;
static void WINAPI slow_cb(void *v)
{
    InterlockedIncrement(&values);
    if (v == (void *)9) return;
    SetEvent(me.in);
    if (how == 1) { own_free = FlsFree(me.slot); return; }
    if (how == 2) ExitThread(3);
    if (how == 4) longjmp(out, 1);
    WaitForSingleObject(me.go, how == 3 ? INFINITE : 10000);
    InterlockedExchange(&me.ended, 1);
}
static DWORD WINAPI set_and_end(void *p) { FlsSetValue(me.slot, p); return 0; }
struct freed { DWORD again; BOOL r; LONG ended; };
static DWORD WINAPI free_slot(void *p)
{
    struct freed *f = p;
    f->r = FlsFree(me.slot);
    f->ended = me.ended;
    f->again = FlsAlloc(NULL);
    return 0;
}
static DWORD WINAPI set_other(void *p) { *(BOOL *)p = FlsSetValue(me.slot, (void *)9); return 0; }
static void WINAPI fiber_sets(void *back) { FlsSetValue(me.slot, (void *)5); SwitchToFiber(back); }
static DWORD WINAPI leaves_by_jump(void *p)
{
    (void)p;
    ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, fiber_sets, GetCurrentFiber());
    SwitchToFiber(f);
    if (!setjmp(out)) { DeleteFiber(f); return 1; }
    SetEvent(me.go);
    Sleep(INFINITE);
    return 0;
}
static HMODULE lib;
static DWORD WINAPI dll_thread(void *p) { ((void (*)(void))p)(); return 0; }
static DWORD WINAPI unload(void *p) { *(BOOL *)p = FreeLibrary(lib); return 0; }
static BOOL ends(HANDLE t, DWORD ms) { DWORD w = WaitForSingleObject(t, ms); return w == WAIT_OBJECT_0; }
static void begin(LONG h)
{
    how = h; me.ended = 0; values = 0;
    me.in = CreateEventW(NULL, FALSE, FALSE, NULL); me.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    me.slot = FlsAlloc(slow_cb);
    CHECK(me.slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
}
static void test_fls(void)
{
    struct freed f = { 0 };
    BOOL set = FALSE;
    HANDLE t, m, s;

    begin(0);
    t = CreateThread(NULL, 0, set_and_end, (void *)5, 0, NULL);
    CHECK(ends(me.in, 5000), "the callback runs");
    m = CreateThread(NULL, 0, free_slot, &f, 0, NULL);
    CHECK(!ends(m, 100), "FlsFree waits for the callback (it returned %d)", f.r);
    s = CreateThread(NULL, 0, set_other, &set, 0, NULL);
    CHECK(ends(s, 5000) && set, "FlsSetValue of the slot does not wait");
    SetEvent(me.go);
    CHECK(ends(m, 5000) && f.r == TRUE && f.ended == 1, "FlsFree=%d, the callback had ended: %ld", f.r, f.ended);
    CHECK(f.again == me.slot, "FlsAlloc gives the same index: %lu %lu", f.again, me.slot);
    CHECK(ends(t, 5000), "the thread ends");
    FlsFree(f.again);

    /* the slot's own callback frees it; the thread ends in the callback, by itself and by TerminateThread; a jump leaves the callback:
     * nobody waits for such a callback for good */
    begin(1);
    t = CreateThread(NULL, 0, set_and_end, (void *)5, 0, NULL);
    CHECK(ends(t, 5000) && own_free == TRUE, "a callback frees its own slot: %ld", own_free);
    for (LONG h = 2; h <= 4; h++) {
        begin(h);
        t = CreateThread(NULL, 0, h == 4 ? leaves_by_jump : set_and_end, (void *)5, 0, NULL);
        CHECK(ends(h == 4 ? me.go : me.in, 5000), "%ld: the callback runs", h);
        if (h == 2) CHECK(ends(t, 5000), "ExitThread in the callback");
        if (h == 3) { CHECK(TerminateThread(t, 7), "TerminateThread"); CHECK(ends(t, 5000), "it ended"); }
        m = CreateThread(NULL, 0, free_slot, &f, 0, NULL);
        CHECK(ends(m, 5000) && f.r == TRUE, "%ld: FlsFree of a slot whose callback was left", h);
        FlsFree(f.again);
    }

    /* a DLL unloaded meanwhile: its DllMain calls FlsFree under the loader lock */
    for (int last = 0; last < 2; last++) {
        BOOL r = FALSE;
        lib = LoadLibraryA("thread_end_dll.dll");
        CHECK(lib != NULL, "thread_end_dll.dll %lu", GetLastError());
        if (!lib) return;
        shared_t *d = (shared_t *)(void *)GetProcAddress(lib, "dll_state");
        HANDLE in = CreateEventW(NULL, FALSE, FALSE, NULL), go = CreateEventW(NULL, FALSE, FALSE, NULL);
        d->in = in; d->go = go;
        t = CreateThread(NULL, 0, dll_thread, (void *)GetProcAddress(lib, "dll_set"), 0, NULL);
        CHECK(ends(in, 5000), "the DLL's callback runs");
        if (last) { d->last = !fails; return; }   /* the process ends in it: the DLL prints the last line */
        m = CreateThread(NULL, 0, unload, &r, 0, NULL);
        CHECK(!ends(m, 100), "FreeLibrary waits in DllMain's FlsFree");
        if (fails) return;                        /* (the callback would go on in the unmapped DLL) */
        SetEvent(go);
        CHECK(ends(m, 5000) && r, "FreeLibrary=%d", r);
        CHECK(ends(t, 5000), "the thread ends");
        CHECK(!GetModuleHandleA("thread_end_dll.dll"), "the DLL is gone");
    }
}

/* ---- fault ---- */
static shared_t *fault_dll;
static void *fault_jump[5];            /* __builtin_setjmp: frame, address, stack */
static size_t (*far_strlen)(const char *);
static LONG WINAPI fault_handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = e->ContextRecord;
#ifdef __x86_64__
    c->Rbp = (DWORD64)fault_jump[0]; c->Rip = (DWORD64)fault_jump[1]; c->Rsp = (DWORD64)fault_jump[2];
#else
    c->Ebp = (DWORD)fault_jump[0]; c->Eip = (DWORD)fault_jump[1]; c->Esp = (DWORD)fault_jump[2];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void WINAPI fault_cb(void *v)
{
    (void)v;
    if (__builtin_setjmp(fault_jump)) { InterlockedIncrement(&fault_dll->ended); return; }
    far_strlen((const char *)0x10);
}
static void test_fault(void)
{
    lib = LoadLibraryA("thread_end_dll.dll");
    far_strlen = (size_t (*)(const char *))(void *)GetProcAddress(LoadLibraryA("ucrtbase.dll"), "strlen");
    CHECK(lib && far_strlen, "thread_end_dll.dll, strlen");
    if (fails) return;
    fault_dll = (shared_t *)(void *)GetProcAddress(lib, "dll_state");
    CHECK(AddVectoredExceptionHandler(1, fault_handler) != NULL, "handler");
    CHECK(FlsSetValue(FlsAlloc(fault_cb), (void *)5), "FlsSetValue");
    if (!fails) fault_dll->last = 2;
}

/* ---- notify ---- */
typedef struct { volatile ULONG_PTR status, info; } iosb_t;
typedef LONG (WINAPI *notify_t)(HANDLE, HANDLE, void *, void *, iosb_t *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
static notify_t nt_notify;
static HKEY key;
static HANDLE key_event, release;
static iosb_t block;
static volatile LONG key_apcs, call;
static void *volatile stack_at;
static volatile SIZE_T stack_to;   /* from there to the end of the page with the block */
static unsigned mode;   /* 1 agnostic, 2 an APC, 4 the block on the stack, 8 the thread lives on, 16 an event (without an APC always) */
static BYTE key_buf[64];
static void WINAPI key_apc(void *c, void *i, ULONG r) { (void)c; (void)i; (void)r; key_apcs++; }
static DWORD WINAPI notifier(void *p)
{
    iosb_t on, *i = mode & 4 ? &on : &block;
    MEMORY_BASIC_INFORMATION q;
    (void)p;
    i->status = 0x11111111; i->info = 0x2222;
    VirtualQuery(&on, &q, sizeof q);
    stack_at = q.AllocationBase;
    stack_to = ((((ULONG_PTR)(&on + 1) - 1) | 0xFFF) + 1) - (ULONG_PTR)q.AllocationBase;
    call = nt_notify(key, !(mode & 2) || mode & 16 ? key_event : NULL, mode & 2 ? (void *)key_apc : NULL, NULL, i,
                     REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | (mode & 1 ? 0x10000000 /* REG_NOTIFY_THREAD_AGNOSTIC */ : 0), FALSE, key_buf, sizeof key_buf, TRUE);
    SetEvent(release);
    if (mode & 8) while (WaitForSingleObjectEx(p, 5000, TRUE) == WAIT_IO_COMPLETION) { }
    return 0;
}
static void test_notify(void)
{
    static const struct { const char *name; unsigned mode; LONG call; ULONG after; BOOL set; int apcs; ULONG changed; BOOL set_after; } c[] = {
        { "event", 0, 0x103, 0x10B, TRUE, 0, 0x10B, TRUE },
        { "agnostic.event", 1, 0x103, 0x11111111, FALSE, 0, 0x11111111, TRUE },
        { "apc", 2, 0x103, 0x10B, FALSE, 0, 0x10B, FALSE },
        { "agnostic.apc", 3, (LONG)0xC000000D, 0x11111111, FALSE, 0, 0x11111111, FALSE },
        { "event.block_on_the_stack", 4, 0x103, 0, TRUE, 0, 0, TRUE },
        { "agnostic.event.block_on_the_stack", 5, 0x103, 0, FALSE, 0, 0, TRUE },
        { "apc.block_on_the_stack", 6, 0x103, 0, FALSE, 0, 0, FALSE },
        { "agnostic.apc.block_on_the_stack", 7, (LONG)0xC000000D, 0, FALSE, 0, 0, FALSE },
        { "event.thread_alive", 8, 0x103, 0x103, FALSE, 0, 0x10C, TRUE },
        { "agnostic.event.thread_alive", 9, 0x103, 0x11111111, FALSE, 0, 0x11111111, TRUE },
        { "apc.thread_alive", 10, 0x103, 0x103, FALSE, 1, 0x10C, FALSE },
        { "agnostic.apc.thread_alive", 11, (LONG)0xC000000D, 0x11111111, FALSE, 0, 0x11111111, FALSE },
        /* not recorded, as Titania answers: with an APC and an event the watch stays, without the ended thread's stack */
        { "agnostic.apc_and_event.block_on_the_stack", 23, 0x103, 0, FALSE, 0, 0, TRUE },
    };
    nt_notify = (notify_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtNotifyChangeKey");
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaThreadEnd1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL), "key");
    release = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (unsigned i = 0; i < sizeof c / sizeof *c; i++) {
        HANDLE leave = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD v = i;
        BYTE *p = NULL;
        mode = c[i].mode; key_apcs = 0; call = 0;
        key_event = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE t = CreateThread(NULL, 0, notifier, leave, 0, NULL);
        CHECK(ends(mode & 8 ? release : t, 5000), "%s: the thread", c[i].name);
        if (!(mode & 8)) WaitForSingleObject(release, 0);
        CHECK(call == c[i].call, "%s: call %08lX", c[i].name, call);
        CHECK((WaitForSingleObject(key_event, 0) == WAIT_OBJECT_0) == c[i].set, "%s: event after the thread", c[i].name);
        if (mode & 4) {
            p = VirtualAlloc(stack_at, stack_to, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(p == stack_at, "%s: new memory there: %p %p", c[i].name, p, stack_at);
            if (p) memset(p, 0x5A, stack_to);
        } else CHECK(block.status == c[i].after && block.info == (c[i].after == 0x11111111 ? 0x2222u : 0u), "%s: block after the thread %08lX/%lX", c[i].name, (ULONG)block.status, (ULONG)block.info);
        RegSetValueExW(key, L"x", 0, REG_DWORD, (BYTE *)&v, 4);
        for (int k = 0; k < 500 && key_apcs < c[i].apcs; k++) Sleep(10);
        SetEvent(leave);
        CHECK(ends(t, 5000), "%s: the thread's end", c[i].name);
        CHECK((WaitForSingleObject(key_event, 0) == WAIT_OBJECT_0) == c[i].set_after, "%s: event after the change", c[i].name);
        CHECK(key_apcs == c[i].apcs, "%s: %ld APCs", c[i].name, key_apcs);
        if (p) {
            int n = 0;
            for (SIZE_T j = 0; j < stack_to; j++) n += p[j] != 0x5A;
            CHECK(!n, "%s: %d bytes written into the new memory", c[i].name, n);
            VirtualFree(p, 0, MEM_RELEASE);
        } else if (!(mode & 4)) CHECK(block.status == c[i].changed && block.info == (c[i].changed == 0x11111111 ? 0x2222u : 0u), "%s: block after the change %08lX/%lX", c[i].name, (ULONG)block.status, (ULONG)block.info);
        CloseHandle(t); CloseHandle(key_event); CloseHandle(leave);
    }
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaThreadEnd1440");
}

/* ---- attach ---- */
static volatile HANDLE a_pipe;
static HANDLE a_ready, a_leave;
static OVERLAPPED a_ov;
static char a_buf[16];
static volatile DWORD a_err;
static volatile LONG a_started;
static void WINAPI on_tls(HINSTANCE h, DWORD why, void *p)
{
    (void)h; (void)p;
    if (why != DLL_THREAD_ATTACH || !a_pipe) return;
    HANDLE q = a_pipe;
    a_pipe = NULL;
    a_err = ReadFile(q, a_buf, sizeof a_buf, NULL, &a_ov) ? 0 : GetLastError();
    SetEvent(a_ready);
    WaitForSingleObject(a_leave, 10000);
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK thread_end_tls = (PIMAGE_TLS_CALLBACK)on_tls;
static DWORD WINAPI starts(void *p) { (void)p; a_started = 1; return 0; }
static void test_attach(void)
{
    a_ready = CreateEventW(NULL, FALSE, FALSE, NULL); a_leave = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 2; i++) {   /* 0: read_in_a_plain_thread_attach_not_terminated, 1: TerminateThread_inside_DLL_THREAD_ATTACH */
        HANDLE srv = CreateNamedPipeA("\\\\.\\pipe\\titania_thread_end_1440", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 256, 256, 0, NULL);
        HANDLE cl = CreateFileA("\\\\.\\pipe\\titania_thread_end_1440", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD w = 0, left = 0;
        memset(&a_ov, 0, sizeof a_ov); memset(a_buf, 0, sizeof a_buf); a_started = 0;
        a_ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE && cl != INVALID_HANDLE_VALUE, "pipe");
        a_pipe = srv;
        HANDLE t = CreateThread(NULL, 0, starts, NULL, 0, NULL);
        CHECK(ends(a_ready, 5000) && a_err == ERROR_IO_PENDING && a_ov.Internal == 0x103, "the read in the TLS callback: %lu %lX", a_err, (ULONG)a_ov.Internal);
        if (i) {
            CHECK(TerminateThread(t, 7), "TerminateThread");
            CHECK(ends(t, 5000), "the thread's end");
            SetEvent(a_leave);
            CHECK(ends(a_ov.hEvent, 3000) && a_ov.Internal == 0xC0000120 && a_ov.InternalHigh == 0, "the read is cancelled: %lX/%lu", (ULONG)a_ov.Internal, (ULONG)a_ov.InternalHigh);
        }
        CHECK(WriteFile(cl, "0123", 4, &w, NULL) && w == 4, "WriteFile");
        if (!i) CHECK(ends(a_ov.hEvent, 3000) && a_ov.Internal == 0 && a_ov.InternalHigh == 4 && !memcmp(a_buf, "0123", 5), "the read ends: %lX/%lu %.4s", (ULONG)a_ov.Internal, (ULONG)a_ov.InternalHigh, a_buf);
        PeekNamedPipe(srv, NULL, 0, NULL, &left, NULL);
        CHECK(left == (i ? 4u : 0u) && (!i || !a_buf[0]), "waiting in the pipe %lu, buffer %.4s", left, a_buf);
        if (!i) { SetEvent(a_leave); CHECK(ends(t, 5000) && a_started, "it runs"); }
        else { DWORD code = 0; CHECK(GetExitCodeThread(t, &code) && code == 7 && !a_started, "exit code %lu, started %ld", code, a_started); }
        CloseHandle(t); CloseHandle(cl); CloseHandle(srv); CloseHandle(a_ov.hEvent);
    }
}

/* threads that do nothing, for the count of instructions and system calls */
static DWORD WINAPI nothing(void *p) { return (DWORD)(ULONG_PTR)p; }
static void test_cost(int n)
{
    for (int i = 0; i < n; i++) { HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t); }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "fls")) { test_fls(); return !!fails; }   /* (OK: from the DLL, at the process's end) */
    if (!strcmp(part, "fault")) { test_fault(); return !!fails; }   /* (the same) */
    if (!strcmp(part, "notify")) test_notify();
    else if (!strcmp(part, "attach")) test_attach();
    else if (!strcmp(part, "cost")) test_cost(argc > 2 ? atoi(argv[2]) : 0);
    else fails++;
    if (!fails) printf("THREAD END %s OK\n", part);
    return !!fails;
}
#endif
