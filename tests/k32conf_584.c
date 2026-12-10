/* Topic 584: kernel32 behaviour that Wine's conformance units exposed. Expected values are Windows' documented or
 * observed behaviour; each block names the bug it guards. */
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
    ov.Internal = 0; ov.InternalHigh = 7;   /* completed: no wait at all */
    CHECK(GetOverlappedResult(NULL, &ov, &n, TRUE) && n == 7);
    CloseHandle(ev);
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
static void actctx_frames(void)
{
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
    DeleteFileW(name);
    SetLastError(0xdeadbeef);
    CHECK(!BeginUpdateResourceW(name, FALSE) && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* a DLL whose entry point faults: the load fails, the process lives (bug: the process ended) */
static void dllmain_fault(void)
{
    HMODULE m;
    SetLastError(0xdeadbeef);
    m = LoadLibraryA("k32conf_584_fault.dll");
    CHECK(!m && GetLastError() == ERROR_DLL_INIT_FAILED);
    CHECK(!GetModuleHandleA("k32conf_584_fault.dll"));
    m = LoadLibraryA("fakedll.dll");   /* loading still works */
    CHECK(m != NULL);
    if (m) FreeLibrary(m);
}

/* A stack the program reserved itself and described in its TEB grows through its guard page like any thread
 * stack: no exception, the page below becomes the guard, StackLimit follows (bug: STATUS_GUARD_PAGE_VIOLATION,
 * whose frame could not be written: the process ended) */
#define DEALLOC_OFF (sizeof(void *) == 8 ? 0x1478 : 0xe0c)
DWORD call_on_stack(DWORD (*fn)(void *), void *arg, void *stack_top);
#ifdef __x86_64__
__asm__(".text\n.globl call_on_stack\ncall_on_stack:\n"
        "  push %rbp\n  mov %rsp,%rbp\n  mov %r8,%rsp\n  and $-16,%rsp\n  sub $32,%rsp\n"
        "  mov %rcx,%rax\n  mov %rdx,%rcx\n  call *%rax\n  mov %rbp,%rsp\n  pop %rbp\n  ret\n");
#else
__asm__(".text\n.globl _call_on_stack\n_call_on_stack:\n"
        "  push %ebp\n  mov %esp,%ebp\n  mov 8(%ebp),%eax\n  mov 12(%ebp),%edx\n  mov 16(%ebp),%esp\n"
        "  and $-16,%esp\n  sub $12,%esp\n  push %edx\n  call *%eax\n  mov %ebp,%esp\n  pop %ebp\n  ret\n");
#endif
static DWORD touch_down(void *arg)
{
    volatile char *p = (volatile char *)&p;
    char *stop = (char *)arg;
    while ((char *)p >= stop) { p[0] |= 0; p -= 0x1000; }
    return 42;
}
static void stack_growth(void)
{
    const SIZE_T size = 0x100000;
    char *stack = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_READWRITE), *top = stack + size;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void **dealloc = (void **)((char *)tib + DEALLOC_OFF), *old_dealloc = *dealloc, *old_base = tib->StackBase, *old_limit = tib->StackLimit, *limit;
    MEMORY_BASIC_INFORMATION mbi;
    DWORD r;
    CHECK(stack != NULL);
    if (!stack) return;
    CHECK(VirtualAlloc(top - 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) != NULL);
    *dealloc = stack; tib->StackBase = top; tib->StackLimit = top;
    r = call_on_stack(touch_down, stack + 0x8000, top);
    limit = tib->StackLimit;
    *dealloc = old_dealloc; tib->StackBase = old_base; tib->StackLimit = old_limit;
    CHECK(r == 42);
    CHECK((char *)limit <= stack + 0x8000 && (char *)limit > stack);
    CHECK(VirtualQuery(top - 0x2000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualQuery((char *)limit - 0x1000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    CHECK(VirtualQuery(stack, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE);
    VirtualFree(stack, 0, MEM_RELEASE);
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
            CHECK(WaitForSingleObject(server, 0) == WAIT_OBJECT_0);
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
        if (WaitForSingleObject(ov.hEvent, 0) != WAIT_OBJECT_0 || WaitForSingleObject(server, 0) != WAIT_OBJECT_0) { CHECK(!"event or pipe not signaled after the connect"); }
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
    thread = CreateThread(NULL, 0, heap_user, serial, 0, NULL);
    CHECK(WaitForSingleObject(thread, 100) == WAIT_TIMEOUT);
    CHECK(HeapUnlock(serial));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef);
    CHECK(!HeapUnlock(serial) && GetLastError() == ERROR_NOT_OWNER);
    CloseHandle(thread);
    HeapDestroy(heap); HeapDestroy(serial);
}

int main(void)
{
    heap_no_serialize();
    temp_path();
    overlapped_wait();
    bad_lock_semaphore();
    actctx_frames();
    update_resource();
    dllmain_fault();
    stack_growth();
    pipes();
    printf(fails ? "K32CONF FAILED (%d)\n" : "K32CONF OK\n", fails);
    return fails != 0;
}
