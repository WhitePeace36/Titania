/* Topic 584: kernel32 behaviour that Wine's conformance units exposed. Expected values are Windows' documented or
 * observed behaviour; each block names the bug it guards. */
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* GetTempPath: TMP before TEMP, a full path with a backslash; the W function clears the rest of its buffer (all of
 * it when the path does not fit), the A function leaves it alone (bug: TEMP only, nothing cleared) */
static void temp_path(void)
{
    WCHAR w[MAX_PATH], old[MAX_PATH] = L"";
    char a[MAX_PATH];
    DWORD i, len, had = GetEnvironmentVariableW(L"TMP", old, MAX_PATH);
    SetEnvironmentVariableW(L"TMP", L"C:\\windows");
    for (i = 0; i < MAX_PATH; i++) w[i] = 'a';
    len = GetTempPathW(MAX_PATH, w);
    CHECK(len == 11 && !lstrcmpiW(w, L"C:\\windows\\"));
    for (i = len; i < MAX_PATH; i++) if (w[i]) break;
    CHECK(i == MAX_PATH);
    for (i = 0; i < MAX_PATH; i++) w[i] = 'a';
    len = GetTempPathW(5, w);
    CHECK(len >= 12);
    CHECK(!w[0] && !w[1] && !w[4] && w[5] == 'a');
    CHECK(GetTempPathW(0, NULL) >= 12);
    memset(a, 'a', sizeof a);
    len = GetTempPathA(MAX_PATH, a);
    CHECK(len == 11 && !lstrcmpiA(a, "C:\\windows\\") && a[12] == 'a' && a[MAX_PATH - 1] == 'a');
    SetEnvironmentVariableW(L"TMP", NULL);
    SetEnvironmentVariableW(L"TEMP", L"C:\\windows\\system32\\");
    CHECK(GetTempPathW(MAX_PATH, w) == 20 && !lstrcmpiW(w, L"C:\\windows\\system32\\"));
    SetEnvironmentVariableW(L"TMP", had ? old : NULL);
}

/* GetOverlappedResult with a pending OVERLAPPED waits on hEvent (else on the handle), not on Internal (bug: an
 * OVERLAPPED the program completes itself by signalling its event slept forever) */
static void CALLBACK apc(ULONG_PTR p) { *(int *)p = 1; }
static void overlapped_wait(void)
{
    OVERLAPPED ov;
    DWORD n;
    int ran = 0;
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    memset(&ov, 0, sizeof ov);
    ov.Internal = 0x103 /* STATUS_PENDING */; ov.InternalHigh = 0xabcd; ov.hEvent = ev;
    n = 0xdeadbeef; SetLastError(0xdeadbeef);
    CHECK(!GetOverlappedResult(NULL, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE && n == 0xdeadbeef);
    CHECK(GetOverlappedResult(NULL, &ov, &n, TRUE) && n == 0xabcd && ov.Internal == 0x103);
    CHECK(GetLastError() == ERROR_IO_PENDING);
    ResetEvent(ev);
    n = 0xdeadbeef;
    CHECK(!GetOverlappedResultEx(NULL, &ov, &n, 10, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0xdeadbeef);
    QueueUserAPC(apc, GetCurrentThread(), (ULONG_PTR)&ran);
    CHECK(!GetOverlappedResultEx(NULL, &ov, &n, 1000, TRUE) && GetLastError() == WAIT_IO_COMPLETION && ran == 1);
    ov.hEvent = (HANDLE)(ULONG_PTR)0xdead0;   /* not a handle: the wait fails */
    SetLastError(0xdeadbeef);
    CHECK(!GetOverlappedResult(NULL, &ov, &n, TRUE) && GetLastError() == ERROR_INVALID_HANDLE && n == 0xdeadbeef);
    ov.hEvent = NULL;   /* no event: the handle is waited for */
    SetLastError(0xdeadbeef);
    CHECK(!GetOverlappedResult(NULL, &ov, &n, TRUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetEvent(ev);
    CHECK(GetOverlappedResult(ev, &ov, &n, TRUE) && n == 0xabcd);
    ov.Internal = 0; ov.InternalHigh = 7;   /* completed: no wait at all, the last error is set (0) */
    SetLastError(0xdeadbeef);
    CHECK(GetOverlappedResult(NULL, &ov, &n, TRUE) && n == 7 && GetLastError() == 0);
    /* The Ex function with a timeout waits for the event although the status is final, unless bit 0 of the file
     * handle is set (bug: it returned at once); with that bit a timeout is not an error either. */
    ResetEvent(ev); ov.hEvent = ev;
    CHECK(GetOverlappedResult(NULL, &ov, &n, TRUE) && n == 7);
    CHECK(GetOverlappedResultEx(NULL, &ov, &n, 0, FALSE) && n == 7);
    n = 0xdeadbeef;
    CHECK(!GetOverlappedResultEx(NULL, &ov, &n, 10, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0xdeadbeef);
    CHECK(GetOverlappedResultEx((HANDLE)(ULONG_PTR)1, &ov, &n, 10, FALSE) && n == 7);
    SetEvent(ev);
    SetLastError(0xdeadbeef);
    CHECK(GetOverlappedResultEx(NULL, &ov, &n, 10, FALSE) && n == 7 && GetLastError() == 0);
    ResetEvent(ev);
    ov.Internal = 0x103; n = 0;
    CHECK(GetOverlappedResultEx((HANDLE)(ULONG_PTR)1, &ov, &n, 10, FALSE) && GetLastError() == ERROR_IO_PENDING && n == 7);
    ov.Internal = 0xC0000011 /* STATUS_END_OF_FILE */; SetEvent(ev);
    CHECK(!GetOverlappedResultEx(NULL, &ov, &n, 10, FALSE) && GetLastError() == ERROR_HANDLE_EOF);
    CloseHandle(ev);
}
/* ... and every operation that completes sets the event, or, without one, ends the wait on the handle */
static void overlapped_completions(void)
{
    WCHAR dir[MAX_PATH], name[MAX_PATH];
    DWORD buf[256], n;
    USHORT fmt = 0xffff;
    OVERLAPPED ov;
    HANDLE f, h;
    GetTempPathW(MAX_PATH - 40, dir); lstrcatW(dir, L"k32conf584dir");
    CreateDirectoryW(dir, NULL);
    h = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    memset(&ov, 0, sizeof ov);
    CHECK(ReadDirectoryChangesW(h, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL));
    CHECK(!GetOverlappedResultEx(h, &ov, &n, 20, FALSE) && GetLastError() == WAIT_TIMEOUT);
    wsprintfW(name, L"%s\\a", dir);
    f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    n = 0;
    CHECK(GetOverlappedResult(h, &ov, &n, TRUE) && n > 0);
    /* a control request that succeeds at once (bug: the OVERLAPPED was left as it was) */
    memset(&ov, 0, sizeof ov); ov.Internal = 0x103; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(DeviceIoControl(f, 0x9003C /* FSCTL_GET_COMPRESSION */, NULL, 0, &fmt, sizeof fmt, &n, &ov) && n == sizeof fmt && fmt == 0);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0 && GetOverlappedResult(f, &ov, &n, TRUE) && n == sizeof fmt);
    CloseHandle(ov.hEvent); CloseHandle(f); CloseHandle(h);
    DeleteFileW(name); RemoveDirectoryW(dir);
}

/* EnterCriticalSection on a contended section whose LockSemaphore is not an event raises STATUS_INVALID_HANDLE
 * (bug: slept forever) */
static jmp_buf cs_jmp;
static DWORD cs_flags;
static LONG WINAPI cs_handler(EXCEPTION_POINTERS *e)
{
    cs_flags = e->ExceptionRecord->ExceptionFlags;
    longjmp(cs_jmp, (int)e->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void bad_lock_semaphore(void)
{
    CRITICAL_SECTION cs;
    HANDLE old;
    void *veh;
    int code;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs); LeaveCriticalSection(&cs);
    old = cs.LockSemaphore;
    cs.LockSemaphore = (HANDLE)(ULONG_PTR)0xdeadbeef;
    cs.LockCount = 0;
    veh = AddVectoredExceptionHandler(TRUE, cs_handler);
    if (!(code = setjmp(cs_jmp))) EnterCriticalSection(&cs);
    RemoveVectoredExceptionHandler(veh);
    CHECK((DWORD)code == 0xC0000008 /* STATUS_INVALID_HANDLE */);
    CHECK(cs_flags & EXCEPTION_NONCONTINUABLE);
    CHECK(cs.LockCount != 0);   /* the waiter was counted before the raise, as on Windows */
    cs.LockSemaphore = old; cs.LockCount = -1;
    DeleteCriticalSection(&cs);
}

/* TEB.ActivationContextStackPointer->ActiveFrame follows ActivateActCtx/DeactivateActCtx (bug: NULL pointer) */
struct act_frame { struct act_frame *prev; void *ctx; ULONG flags; };
struct act_stack { struct act_frame *active; };
static struct act_stack *teb_act_stack(void)
{
    return *(struct act_stack **)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
}
struct caller_frame { SIZE_T Size; ULONG Format; struct act_frame Frame; void *Extra[4]; };
#ifdef __i386__
#define ACT_FAST __fastcall
#else
#define ACT_FAST
#endif
/* every thread has the stack from its start, empty (bug: NULL until the thread's first ActivateActCtx) */
static DWORD WINAPI fresh_thread_stack(void *arg)
{
    return teb_act_stack() && !teb_act_stack()->active;
}
/* each fiber has its own stack of activation contexts (bug: the thread's, so what one fiber activated was active in
 * the next) */
static HANDLE fiber_ctx;
static void *fiber_main;
static struct act_stack *fiber_seen;
static void WINAPI fiber_proc(void *arg)
{
    ULONG_PTR cookie = 0;
    HANDLE cur = (HANDLE)1;
    fiber_seen = teb_act_stack();
    CHECK(fiber_seen && !fiber_seen->active && GetCurrentActCtx(&cur) && !cur);
    CHECK(ActivateActCtx(fiber_ctx, &cookie) && fiber_seen->active && fiber_seen->active->ctx == fiber_ctx && !fiber_seen->active->prev);
    SwitchToFiber(fiber_main);
    CHECK(teb_act_stack() == fiber_seen && fiber_seen->active);
    CHECK(DeactivateActCtx(0, cookie) && !fiber_seen->active);
    CHECK(ActivateActCtx(fiber_ctx, &cookie));   /* left active: DeleteFiber drops it */
    SwitchToFiber(fiber_main);
}
static void actctx_fibers(HANDLE ctx)
{
    struct act_stack *mine = teb_act_stack();
    ULONG_PTR cookie = 0;
    void *fiber;
    fiber_ctx = ctx;
    fiber_main = ConvertThreadToFiber(NULL);
    fiber = CreateFiber(0, fiber_proc, NULL);
    CHECK(fiber_main && fiber);
    if (!fiber_main || !fiber) return;
    SwitchToFiber(fiber);
    CHECK(fiber_seen && fiber_seen != mine && teb_act_stack() == mine && !mine->active);
    CHECK(ActivateActCtx(ctx, &cookie) && mine->active && !mine->active->prev);
    SwitchToFiber(fiber);
    CHECK(teb_act_stack() == mine && mine->active && DeactivateActCtx(0, cookie) && !mine->active);
    DeleteFiber(fiber);
    CHECK(ConvertFiberToThread() && teb_act_stack() == mine);
}
static void actctx_frames(void)
{
    struct act_frame *(ACT_FAST *fast_on)(struct caller_frame *, HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlActivateActivationContextUnsafeFast");
    void (ACT_FAST *fast_off)(struct caller_frame *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlDeactivateActivationContextUnsafeFast");
    void (WINAPI *rtl_off)(DWORD, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlDeactivateActivationContext");
    struct caller_frame cf;
    DWORD code = 0;
    int code2;
    void *veh;
    HANDLE th = CreateThread(NULL, 0, fresh_thread_stack, NULL, 0, NULL);
    static const char manifest[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
                                   "<assemblyIdentity version=\"1.0.0.0\" name=\"Tt.K32Conf\" type=\"win32\"/></assembly>";
    char path[MAX_PATH];
    ACTCTXA ac = { sizeof ac };
    ULONG_PTR c1 = 0, c2 = 0;
    DWORD n;
    HANDLE f, h, cur = (HANDLE)1;
    struct act_frame *f1, *f2;
    GetTempPathA(MAX_PATH - 20, path); strcat(path, "k32conf584.manifest");
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    WriteFile(f, manifest, sizeof manifest - 1, &n, NULL); CloseHandle(f);
    ac.lpSource = path;
    h = CreateActCtxA(&ac);
    DeleteFileA(path);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    CHECK(ActivateActCtx(h, &c1));
    CHECK(teb_act_stack() && (f1 = teb_act_stack()->active) && !f1->prev && f1->ctx == h && (f1->flags & 8));
    CHECK(ActivateActCtx(h, &c2));
    f1 = NULL; f2 = teb_act_stack() ? teb_act_stack()->active : NULL;
    CHECK(f2 && (f1 = f2->prev) && f2->ctx == h && !f1->prev);
    CHECK(DeactivateActCtx(0, c2));
    CHECK(teb_act_stack()->active == f1);
    CHECK(DeactivateActCtx(0, c1));
    CHECK(!teb_act_stack()->active);
    CHECK(GetCurrentActCtx(&cur) && !cur);
    /* Win11: unknown flags fail; a cookie below the top raises STATUS_SXS_EARLY_DEACTIVATION unless forced, one not on
     * the stack STATUS_SXS_INVALID_DEACTIVATION, both non-continuable (bug: flags ignored, out-of-order unwound, unknown
     * cookie failed with ERROR_INVALID_PARAMETER) */
    CHECK(ActivateActCtx(h, &c1) && ActivateActCtx(h, &c2));
    f2 = teb_act_stack()->active;
    SetLastError(0xdeadbeef);
    CHECK(!DeactivateActCtx(2, c2) && GetLastError() == ERROR_INVALID_PARAMETER && teb_act_stack()->active == f2);
    veh = AddVectoredExceptionHandler(TRUE, cs_handler);
    cs_flags = 0;
    if (!(code2 = setjmp(cs_jmp))) DeactivateActCtx(0, c1);
    CHECK((DWORD)code2 == 0xC015000F && (cs_flags & EXCEPTION_NONCONTINUABLE) && teb_act_stack()->active == f2);
    cs_flags = 0;
    if (!(code2 = setjmp(cs_jmp))) DeactivateActCtx(0, (ULONG_PTR)0x7654320);
    CHECK((DWORD)code2 == 0xC000000D && (cs_flags & EXCEPTION_NONCONTINUABLE) && teb_act_stack()->active == f2);
    cs_flags = 0;
    if (!(code2 = setjmp(cs_jmp))) DeactivateActCtx(0, c2 ^ (ULONG_PTR)0x100);
    CHECK((DWORD)code2 == 0xC0150010 && (cs_flags & EXCEPTION_NONCONTINUABLE) && teb_act_stack()->active == f2);
    CHECK(rtl_off != NULL);
    if (rtl_off && !(code2 = setjmp(cs_jmp))) rtl_off(0, c1);
    CHECK((DWORD)code2 == 0xC015000F && teb_act_stack()->active == f2);
    if (!(code2 = setjmp(cs_jmp))) DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1);
    CHECK((DWORD)code2 == 0xC015000F && !(cs_flags & EXCEPTION_NONCONTINUABLE) && teb_act_stack()->active == f2);
    RemoveVectoredExceptionHandler(veh);
    CHECK(DeactivateActCtx(0, c2) && DeactivateActCtx(0, c1) && !teb_act_stack()->active);
    CHECK(ActivateActCtx(h, &c1) && DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1) && !teb_act_stack()->active);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 1);
    CloseHandle(th);
    /* the "unsafe fast" pair: the caller's own frame is the one in the chain, flags 0 (bug: Titania's, flags 8) */
    CHECK(fast_on && fast_off);
    if (fast_on && fast_off) {
        CHECK(ActivateActCtx(h, &c1));
        f1 = teb_act_stack()->active;
        memset(&cf, 0, sizeof cf); cf.Size = sizeof cf; cf.Format = 1;
        CHECK(fast_on(&cf, h) == &cf.Frame);
        CHECK(teb_act_stack()->active == &cf.Frame && cf.Frame.prev == f1 && cf.Frame.ctx == h && !cf.Frame.flags);
        CHECK(GetCurrentActCtx(&cur) && cur == h);
        if (cur) ReleaseActCtx(cur);
        fast_off(&cf);
        CHECK(teb_act_stack()->active == f1);
        CHECK(DeactivateActCtx(0, c1) && !teb_act_stack()->active);
        /* the basic structure ends after Frame: nothing behind it is touched */
        memset(&cf, 0x5a, sizeof cf); cf.Size = offsetof(struct caller_frame, Extra); cf.Format = 1;
        CHECK(fast_on(&cf, h) == &cf.Frame && cf.Extra[0] == cf.Extra[3]);
        fast_off(&cf);
        CHECK(!teb_act_stack()->active);
    }
    actctx_fibers(h);
    ReleaseActCtx(h);
}

/* The handle of BeginUpdateResource is a moveable global block: seven pointers, the last a global block with the
 * file name (bug: GlobalLock failed). An empty file is ERROR_FILE_INVALID; SizeOfHeaders smaller than the section
 * table is accepted (bug: ERROR_BAD_EXE_FORMAT for both). */
static void update_resource(void)
{
    WCHAR dir[MAX_PATH], name[MAX_PATH], *locked_name;
    static const char data[] = "k32conf payload";
    void **slots;
    HANDLE h, f;
    HMODULE m;
    DWORD n, lfanew;
    WORD opt_size;
    GetTempPathW(MAX_PATH - 20, dir);
    wsprintfW(name, L"%sk32conf584.dll", dir);
    CHECK(CopyFileW(L"fakedll.dll", name, FALSE));
    h = BeginUpdateResourceW(name, FALSE);
    CHECK(h != NULL);
    if (!h) return;
    slots = GlobalLock(h);
    CHECK(slots != NULL && GlobalSize(h) >= 7 * sizeof(void *));
    locked_name = slots ? GlobalLock(slots[6]) : NULL;
    CHECK(locked_name && !lstrcmpW(locked_name, name));
    if (locked_name) GlobalUnlock(slots[6]);
    if (slots) GlobalUnlock(h);
    CHECK(UpdateResourceW(h, (const WCHAR *)RT_RCDATA, L"K32CONF", 0, (void *)data, sizeof data));
    CHECK(EndUpdateResourceW(h, FALSE));
    SetLastError(0xdeadbeef);
    CHECK(!UpdateResourceW(h, (const WCHAR *)RT_RCDATA, L"K32CONF", 0, (void *)data, sizeof data) && GetLastError() == ERROR_INVALID_HANDLE);
    m = LoadLibraryExW(name, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(m && FindResourceW(m, L"K32CONF", (const WCHAR *)RT_RCDATA));
    if (m) FreeLibrary(m);

    /* SizeOfHeaders that covers one section header only */
    f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetFilePointer(f, 0x3c, NULL, FILE_BEGIN); ReadFile(f, &lfanew, 4, &n, NULL);
    SetFilePointer(f, lfanew + 20, NULL, FILE_BEGIN); ReadFile(f, &opt_size, 2, &n, NULL);
    n = lfanew + 24 + opt_size + 40;
    SetFilePointer(f, lfanew + 24 + 60, NULL, FILE_BEGIN); WriteFile(f, &n, 4, &n, NULL);
    CloseHandle(f);
    h = BeginUpdateResourceW(name, FALSE);
    CHECK(h != NULL);
    if (h) CHECK(EndUpdateResourceW(h, TRUE));

    f = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(f);
    SetLastError(0xdeadbeef);
    CHECK(!BeginUpdateResourceW(name, FALSE) && GetLastError() == ERROR_FILE_INVALID);
    /* the program frees the handle's blocks itself (misuse): ending the update does not free them again */
    CHECK(CopyFileW(L"fakedll.dll", name, FALSE));
    h = BeginUpdateResourceW(name, FALSE);
    CHECK(h != NULL);
    if (h) {
        void *other;
        slots = GlobalLock(h);
        if (slots) { GlobalFree(slots[6]); GlobalUnlock(h); }
        GlobalFree(h);
        other = GlobalAlloc(GMEM_MOVEABLE, 64);   /* may take the freed handle's place */
        EndUpdateResourceW(h, TRUE);
        CHECK(other && GlobalSize(other) >= 64 && !GlobalFree(other));
    }
    DeleteFileW(name);
    SetLastError(0xdeadbeef);
    CHECK(!BeginUpdateResourceW(name, FALSE) && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* A DLL whose entry point faults in DLL_PROCESS_ATTACH: the load fails with ERROR_DLL_INIT_FAILED (Windows 26100,
 * not the exception's code), the process lives (bug: the process ended). A program that imports such a DLL does not start: STATUS_DLL_INIT_FAILED (bug
 * of the first fix: it ran on). A fault in DLL_THREAD_ATTACH or in a TLS callback ends that call only. */
struct ustr { USHORT len, max; WCHAR *buf; };
static DWORD WINAPI seven(void *arg) { return 7; }
static void dllmain_fault(void)
{
    LONG (WINAPI *ldr_load)(const WCHAR *, ULONG *, const struct ustr *, HMODULE *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "LdrLoadDll");
    static WCHAR wname[] = L"k32conf_584_fault.dll";
    struct ustr us = { sizeof wname - 2, sizeof wname, wname };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    char cmd[] = "k32conf_584_static.exe";
    volatile int *mode, *seen;
    HMODULE m = (HMODULE)1;
    HANDLE th;
    DWORD code = 0;
    int i, before;
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("k32conf_584_fault.dll") && GetLastError() == ERROR_DLL_INIT_FAILED);
    CHECK(!GetModuleHandleA("k32conf_584_fault.dll"));
    /* Win11 26100 (Wave 1237): LdrLoadDll leaves *out untouched on failure */
    CHECK(ldr_load && ldr_load(NULL, NULL, &us, &m) == (LONG)0xC0000142 /* STATUS_DLL_INIT_FAILED */ && m == (HMODULE)1);
    {   /* IMAGE_FILE_EXECUTABLE_IMAGE in *flags (kernelbase's DONT_RESOLVE_DLL_REFERENCES): no DllMain, so it loads */
        ULONG fl = 2;
        m = NULL;
        CHECK(ldr_load && ldr_load(NULL, &fl, &us, &m) == 0 && m);
        if (m) CHECK(FreeLibrary(m) && !GetModuleHandleA("k32conf_584_fault.dll"));
    }
    m = LoadLibraryA("fakedll.dll");   /* loading still works */
    CHECK(m != NULL);
    if (m) FreeLibrary(m);

    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0xC0000142 /* STATUS_DLL_INIT_FAILED */);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    m = LoadLibraryA("k32conf_584_thread.dll");
    CHECK(m != NULL);
    if (!m) return;
    {   /* by path without ".dll": appended; with a trailing dot: the bare name, no such file (Windows 10.0.26100) */
        char p[MAX_PATH + 2];
        DWORD n = GetModuleFileNameA(m, p, MAX_PATH);
        HMODULE v;
        CHECK(n > 4 && !_stricmp(p + n - 4, ".dll"));
        p[n - 4] = 0;
        CHECK((v = LoadLibraryA(p)) == m);
        if (v) FreeLibrary(v);
        strcat(p, ".");
        SetLastError(0xdeadbeef);
        CHECK(!(v = LoadLibraryA(p)) && GetLastError() == ERROR_MOD_NOT_FOUND);
        if (v) FreeLibrary(v);
    }
    mode = (volatile int *)GetProcAddress(m, "k32conf_mode"); seen = (volatile int *)GetProcAddress(m, "k32conf_seen");
    CHECK(mode && seen);
    for (i = 0; mode && seen && i <= 2; i++) {   /* 0: no fault, 1: DllMain, 2: the TLS callback (DllMain still runs) */
        *mode = i; before = *seen; code = 0;
        th = CreateThread(NULL, 0, seven, NULL, 0, NULL);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 7);
        CHECK(*seen == before + (i != 1));
        CloseHandle(th);
    }
    if (mode) *mode = 0;
    FreeLibrary(m);
}

/* A stack the program reserved itself and described in its TEB grows through its guard page like any thread
 * stack: no exception, the page below becomes the guard (also one that is committed already), StackLimit follows
 * (bug: STATUS_GUARD_PAGE_VIOLATION, whose frame could not be written: the process ended). The last guard the
 * stack has room for is STATUS_STACK_OVERFLOW. */
#define DEALLOC_OFF (sizeof(void *) == 8 ? 0x1478 : 0xe0c)
DWORD call_on_stack(DWORD (*fn)(void *), void *arg, void *stack_top);
void call_on_stack_bail(void);   /* back to call_on_stack's caller from anywhere on the other stack */
void *stack_saved_sp;
#ifdef __x86_64__
__asm__(".text\n.globl call_on_stack\n.globl call_on_stack_bail\ncall_on_stack:\n"
        "  push %rbp\n  push %rbx\n  push %rsi\n  push %rdi\n  push %r12\n  push %r13\n  push %r14\n  push %r15\n"
        "  mov %rsp,stack_saved_sp(%rip)\n  mov %r8,%rsp\n  and $-16,%rsp\n  sub $32,%rsp\n"
        "  mov %rcx,%rax\n  mov %rdx,%rcx\n  call *%rax\n"
        "call_on_stack_bail:\n  mov stack_saved_sp(%rip),%rsp\n"
        "  pop %r15\n  pop %r14\n  pop %r13\n  pop %r12\n  pop %rdi\n  pop %rsi\n  pop %rbx\n  pop %rbp\n  ret\n");
#define CTX_PC Rip
#define CTX_SP Rsp
#define CTX_RET Rax
#else
__asm__(".text\n.globl _call_on_stack\n.globl _call_on_stack_bail\n_call_on_stack:\n"
        "  push %ebp\n  push %ebx\n  push %esi\n  push %edi\n  mov %esp,_stack_saved_sp\n"
        "  mov 20(%esp),%eax\n  mov 24(%esp),%edx\n  mov 28(%esp),%ecx\n  mov %ecx,%esp\n"
        "  and $-16,%esp\n  sub $12,%esp\n  push %edx\n  call *%eax\n"
        "_call_on_stack_bail:\n  mov _stack_saved_sp,%esp\n  pop %edi\n  pop %esi\n  pop %ebx\n  pop %ebp\n  ret\n");
#define CTX_PC Eip
#define CTX_SP Esp
#define CTX_RET Eax
#endif
/* touches one address per page from its own frame down to arg, as a stack probe does */
static DWORD touch_down(void *arg)
{
    volatile char *p = (volatile char *)&p;
    char *stop = (char *)arg;
    while ((char *)p >= stop) { p[0] |= 0; p -= 0x1000; }
    return 42;
}
static DWORD stack_code;
static LONG WINAPI stack_handler(EXCEPTION_POINTERS *e)
{
    stack_code = e->ExceptionRecord->ExceptionCode;
    e->ContextRecord->CTX_PC = (ULONG_PTR)call_on_stack_bail;
    e->ContextRecord->CTX_RET = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* API calls on a stack with one committed page: the runtime's own frames may be larger than a page (bug: they
 * stepped over the guard page into reserved memory, a fatal fault of host code) */
static DWORD api_calls(void *arg)
{
    WCHAR path[64];
    DWORD n = GetFullPathNameW(L"k32conf.tmp", 64, path, NULL);
    n += GetFileAttributesW(L"C:\\windows\\nothing.here") == INVALID_FILE_ATTRIBUTES;
    n += GetPrivateProfileStringW(L"a", L"b", L"c", path, 64, L"C:\\windows\\nothing.ini");
    n += FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM, NULL, 5, 0, path, 64, NULL);
    OutputDebugStringW(L"k32conf");
    return n ? 43 : 0;
}
static void stack_growth(void)
{
    const SIZE_T size = 0x100000;
    char *stack = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_READWRITE), *top = stack + size;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void **dealloc = (void **)((char *)tib + DEALLOC_OFF), *old_dealloc = *dealloc, *old_base = tib->StackBase, *old_limit = tib->StackLimit, *limit;
    MEMORY_BASIC_INFORMATION mbi;
    void *veh;
    DWORD r, old;
    CHECK(stack != NULL);
    if (!stack) return;
    CHECK(VirtualAlloc(top - 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) != NULL);
#define ON_STACK(stop) do { *dealloc = stack; tib->StackBase = top; tib->StackLimit = top; \
        r = call_on_stack(touch_down, (stop), top); limit = tib->StackLimit; \
        *dealloc = old_dealloc; tib->StackBase = old_base; tib->StackLimit = old_limit; } while (0)
    ON_STACK(stack + 0x4000);
    CHECK(r == 42);
    CHECK((char *)limit <= stack + 0x4000 && (char *)limit > stack);
    CHECK(VirtualQuery(top - 0x2000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualQuery((char *)limit - 0x1000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    CHECK(VirtualQuery(stack, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE);
    /* a guard the program arms again on a committed page: the committed page below becomes the guard */
    CHECK(VirtualProtect(top - 0x3000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    ON_STACK(top - 0x3000);
    CHECK(r == 42 && (char *)limit == top - 0x3000);
    CHECK(VirtualQuery(top - 0x3000, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualQuery(top - 0x4000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    /* down to the end: the guard that has no room for a successor is the stack overflow (bug: a guard page violation) */
    veh = AddVectoredExceptionHandler(TRUE, stack_handler);
    stack_code = 0;
    ON_STACK(stack + 0x1000);
    RemoveVectoredExceptionHandler(veh);
    CHECK(stack_code == 0xC00000FD /* STATUS_STACK_OVERFLOW */ && r == 0);
    CHECK((char *)limit == stack + 0x1000);
    CHECK(VirtualQuery(stack, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE);
    VirtualFree(stack, 0, MEM_RELEASE);

    stack = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_READWRITE); top = stack + size;
    CHECK(VirtualAlloc(top - 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE) != NULL);
    CHECK(VirtualAlloc(top - 0x2000, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) != NULL);
    *dealloc = stack; tib->StackBase = top; tib->StackLimit = top - 0x1000;
    r = call_on_stack(api_calls, NULL, top); limit = tib->StackLimit;
    *dealloc = old_dealloc; tib->StackBase = old_base; tib->StackLimit = old_limit;
    CHECK(r == 43 && (char *)limit < top - 0x1000 && (char *)limit > stack);
    CHECK(VirtualQuery(top - 0x2000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualQuery((char *)limit - 0x1000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    VirtualFree(stack, 0, MEM_RELEASE);
}

/* SetThreadContext of another thread (not started yet, and stopped while running) without this architecture's
 * bit in ContextFlags: success, nothing applied (review 584 S2: the bad flags were kept in the pending context).
 * This rests on the kernel's structure (each part is tested against its full constant), not on a recorded
 * Windows run. */
static DWORD WINAPI spin_until(void *arg) { while (!*(volatile LONG *)arg) Sleep(1); return 9; }
static void set_context_no_arch(void)
{
    static volatile LONG stop;
    const DWORD other_arch = sizeof(void *) == 8 ? 0x00010000 : 0x00100000;
    HANDLE t[2];
    CONTEXT c, seen;
    DWORD code;
    int i, j;
    t[0] = CreateThread(NULL, 0, spin_until, (void *)&stop, CREATE_SUSPENDED, NULL);
    t[1] = CreateThread(NULL, 0, spin_until, (void *)&stop, 0, NULL);
    Sleep(20);
    CHECK(SuspendThread(t[1]) == 0);
    for (i = 0; i < 2; i++)
        for (j = 0; j < 2; j++) {
            memset(&seen, 0, sizeof seen); seen.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(t[i], &seen));
            memset(&c, 0x11, sizeof c); c.ContextFlags = (j ? other_arch : 0) | 0x1f;
            CHECK(SetThreadContext(t[i], &c));
            memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(t[i], &c) && c.CTX_PC == seen.CTX_PC && c.CTX_SP == seen.CTX_SP && c.ContextFlags == seen.ContextFlags);
        }
    stop = 1;
    for (i = 0; i < 2; i++) {
        code = 0;
        CHECK(ResumeThread(t[i]) == 1);
        CHECK(WaitForSingleObject(t[i], 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t[i], &code) && code == 9);
        CloseHandle(t[i]);
    }
}

/* Named pipes: GetNamedPipeServerSessionId without a buffer fails (bug: fault). The client's open completes the
 * server's pending ConnectNamedPipe (bug: a moment later, from another thread). A pipe handle is not signaled
 * while a ConnectNamedPipe is in progress on it (bug: always signaled). */
#define PIPE_NAME "\\\\.\\pipe\\tt_k32conf_584"
static DWORD WINAPI sync_connect(void *arg)
{
    SetLastError(0xdeadbeef);
    return ConnectNamedPipe((HANDLE)arg, NULL) ? 0 : GetLastError();
}
static void pipes(void)
{
    HANDLE server, client, thread;
    OVERLAPPED ov;
    DWORD n, i, code = 0;
    ULONG id = 0;
    for (i = 0; i < 50; i++) {
        server = CreateNamedPipeA(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        if (server == INVALID_HANDLE_VALUE) { CHECK(server != INVALID_HANDLE_VALUE); return; }
        if (!i) {
            /* Win11 26100 (Wave 1217, ntdll:pipe:1117, kernel32:pipe:3206): overlapped server pipe starts non-signaled */
            CHECK(WaitForSingleObject(server, 0) == WAIT_TIMEOUT);
            SetLastError(0xdeadbeef);
            CHECK(!GetNamedPipeServerSessionId(server, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            CHECK(GetNamedPipeServerSessionId(server, &id));
        }
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ConnectNamedPipe(server, &ov) && GetLastError() == ERROR_IO_PENDING);
        if (WaitForSingleObject(server, 0) != WAIT_TIMEOUT) { CHECK(!"the pipe is signaled during ConnectNamedPipe"); }
        client = CreateFileA(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(client != INVALID_HANDLE_VALUE);
        n = 0xdeadbeef;
        if (!GetOverlappedResult(server, &ov, &n, FALSE) || n) { CHECK(!"ConnectNamedPipe not complete when the client's open returned"); }
        /* Win11 26100: when ov.hEvent is supplied, ConnectNamedPipe signals ov.hEvent, not the pipe handle */
        if (WaitForSingleObject(ov.hEvent, 0) != WAIT_OBJECT_0 || WaitForSingleObject(server, 0) != WAIT_TIMEOUT) { CHECK(!"event not signaled or pipe unexpectedly signaled after connect"); }
        CloseHandle(ov.hEvent); CloseHandle(client); CloseHandle(server);
        if (fails) return;
    }
    /* a synchronous ConnectNamedPipe in another thread: the handle shows it, CancelSynchronousIo ends it */
    server = CreateNamedPipeA(PIPE_NAME, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    thread = CreateThread(NULL, 0, sync_connect, server, 0, NULL);
    for (i = 0; i < 2000 && WaitForSingleObject(server, 0) == WAIT_OBJECT_0; i++) Sleep(1);
    CHECK(i < 2000);
    CHECK(CancelSynchronousIo(thread));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && code == ERROR_OPERATION_ABORTED);
    CHECK(WaitForSingleObject(server, 1000) == WAIT_OBJECT_0);
    CloseHandle(thread); CloseHandle(server);
}

/* A HEAP_NO_SERIALIZE heap has no lock: HeapLock succeeds and another thread's calls on the heap still go
 * through (bug: they waited for HeapUnlock) */
static DWORD WINAPI heap_user(void *heap)
{
    void *p = HeapAlloc(heap, 0, 64);
    return p && HeapFree(heap, 0, p) && HeapLock(heap) && HeapUnlock(heap);
}
static DWORD WINAPI heap_user_noser(void *heap)
{
    void *p = HeapAlloc(heap, HEAP_NO_SERIALIZE, 64), *q = p ? HeapReAlloc(heap, HEAP_NO_SERIALIZE, p, 4096) : NULL;
    return q && HeapFree(heap, HEAP_NO_SERIALIZE, q);
}
/* many of both at once: the holder's calls and the others exclude each other, the heap stays whole */
static DWORD WINAPI heap_hammer(void *heap)
{
    void *p[16] = { 0 };
    DWORD i, bad = 0;
    for (i = 0; i < 100000; i++) {
        void **s = &p[i * 7 % 16];
        if (*s && !HeapFree(heap, HEAP_NO_SERIALIZE, *s)) bad++;
        *s = HeapAlloc(heap, HEAP_NO_SERIALIZE, 16 + i * 37 % 3000);
        if (!*s) bad++; else memset(*s, 0x5a, 16);
    }
    for (i = 0; i < 16; i++) if (p[i] && !HeapFree(heap, HEAP_NO_SERIALIZE, p[i])) bad++;
    return bad;
}
static void heap_hammered(HANDLE heap)
{
    HANDLE t[2];
    DWORD code, i;
    t[0] = CreateThread(NULL, 0, heap_hammer, heap, 0, NULL);
    t[1] = CreateThread(NULL, 0, heap_hammer, heap, 0, NULL);
    while (WaitForMultipleObjects(2, t, TRUE, 0) == WAIT_TIMEOUT) {
        CHECK(HeapLock(heap));
        CHECK(HeapLock(heap));   /* (nested) */
        for (i = 0; i < 200; i++) {
            void *p = HeapAlloc(heap, 0, 16 + i * 37 % 3000);
            if (!p || !HeapFree(heap, 0, p)) { CHECK(!"the holder's own calls"); break; }
        }
        CHECK(HeapUnlock(heap));
        CHECK(HeapValidate(heap, 0, NULL));
        CHECK(HeapUnlock(heap));
    }
    for (i = 0; i < 2; i++) { code = 1; CHECK(GetExitCodeThread(t[i], &code) && !code); CloseHandle(t[i]); }
    CHECK(HeapValidate(heap, 0, NULL));
}
static void heap_no_serialize(void)
{
    HANDLE heap = HeapCreate(HEAP_NO_SERIALIZE, 0, 0), serial = HeapCreate(0, 0, 0), thread;
    DWORD code = 0;
    CHECK(heap && serial);
    CHECK(HeapLock(heap));
    thread = CreateThread(NULL, 0, heap_user, heap, 0, NULL);
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && code == 1);
    CHECK(HeapUnlock(heap));
    CloseHandle(thread);
    /* a serialised heap: the lock is held */
    CHECK(HeapLock(serial));
    /* a call that carries HEAP_NO_SERIALIZE itself does not wait for the holder (bug: it did) */
    thread = CreateThread(NULL, 0, heap_user_noser, serial, 0, NULL);
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && code == 1);
    CloseHandle(thread);
    thread = CreateThread(NULL, 0, heap_user, serial, 0, NULL);
    CHECK(WaitForSingleObject(thread, 100) == WAIT_TIMEOUT);
    CHECK(HeapUnlock(serial));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef);
    CHECK(!HeapUnlock(serial) && GetLastError() == ERROR_NOT_OWNER);
    CloseHandle(thread);
    heap_hammered(serial);
    heap_hammered(GetProcessHeap());
    HeapDestroy(heap); HeapDestroy(serial);
}

/* A listener that restarts: the instance is closed with its ConnectNamedPipe still pending and made again. The
 * closed one's late completion must not count against the new one (bug of the first fix: the count wrapped, and
 * every later client open waited 2 s). A pending overlapped read without an event is waited for on the handle's
 * operation itself, alertably. */
static void pipe_listener_restart(void)
{
    static OVERLAPPED dropped[20];
    HANDLE server, client, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov;
    ULONGLONG t0;
    DWORD n, i, k;
    char buf[4];
    int ran = 0;
    for (i = 0; i < 20 && !fails; i++) {
        server = CreateNamedPipeA(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(server != INVALID_HANDLE_VALUE);
        CHECK(!ConnectNamedPipe(server, &dropped[i]) && GetLastError() == ERROR_IO_PENDING);
        CloseHandle(server);
        server = CreateNamedPipeA(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(server != INVALID_HANDLE_VALUE);
        for (k = 0; k < 2; k++) {
            memset(&ov, 0, sizeof ov); ov.hEvent = ev;
            CHECK(!ConnectNamedPipe(server, &ov) && GetLastError() == ERROR_IO_PENDING);
            t0 = GetTickCount64();
            client = CreateFileA(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(client != INVALID_HANDLE_VALUE && GetTickCount64() - t0 < 100);
            CHECK(GetOverlappedResult(server, &ov, &n, FALSE));
            CloseHandle(client);
            CHECK(DisconnectNamedPipe(server));
        }
        CloseHandle(server);
    }
    /* a client that comes before the server's ConnectNamedPipe has nothing to wait for */
    server = CreateNamedPipeA(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    t0 = GetTickCount64();
    client = CreateFileA(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE && GetTickCount64() - t0 < 100);
    memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    CHECK(!ConnectNamedPipe(server, &ov) && GetLastError() == ERROR_PIPE_CONNECTED);
    /* no event in the OVERLAPPED: overlapped server pipe is non-signaled until an event-less I/O completes */
    memset(&ov, 0, sizeof ov);
    CHECK(WaitForSingleObject(server, 0) == WAIT_TIMEOUT);
    CHECK(!ReadFile(server, buf, sizeof buf, NULL, &ov) && GetLastError() == ERROR_IO_PENDING);
    /* a pending transfer: the pipe handle is not signaled until it completes (bug: it always was) */
    CHECK(WaitForSingleObject(server, 0) == WAIT_TIMEOUT);
    QueueUserAPC(apc, GetCurrentThread(), (ULONG_PTR)&ran);
    CHECK(!GetOverlappedResultEx(server, &ov, &n, 1000, TRUE) && GetLastError() == WAIT_IO_COMPLETION && ran == 1);
    CHECK(!GetOverlappedResultEx(server, &ov, &n, 10, FALSE) && GetLastError() == WAIT_TIMEOUT);
    CHECK(WriteFile(client, "abcd", 4, &n, NULL));
    CHECK(WaitForSingleObject(server, 5000) == WAIT_OBJECT_0);
    n = 0;
    CHECK(GetOverlappedResult(server, &ov, &n, TRUE) && n == 4 && !memcmp(buf, "abcd", 4));
    /* the client end the server disconnected is not signaled */
    CHECK(WaitForSingleObject(client, 0) == WAIT_OBJECT_0);
    CHECK(DisconnectNamedPipe(server));
    CHECK(WaitForSingleObject(client, 0) == WAIT_TIMEOUT);
    CloseHandle(client); CloseHandle(server); CloseHandle(ev);
}

int main(void)
{
    CHECK(teb_act_stack() && !teb_act_stack()->active);   /* from the thread's start, before any activation */
    heap_no_serialize();
    temp_path();
    overlapped_wait();
    overlapped_completions();
    bad_lock_semaphore();
    actctx_frames();
    update_resource();
    dllmain_fault();
    stack_growth();
    set_context_no_arch();
    pipes();
    pipe_listener_restart();
    printf(fails ? "K32CONF FAILED (%d)\n" : "K32CONF OK\n", fails);
    return fails != 0;
}
