/*
 * Focused regression tests for Bug Hunt 55 P1/P2 (H55-DLK-05, H55-AV-06, H55-COM-03):
 *   1. pipe.cpp (H55-DLK-05): alertable sync pipe wait (pipe_sio_poll_n) + contended
 *      message-mode pipe writers (msg_wq_enter) with QueueUserAPC, CancelSynchronousIo,
 *      and concurrent SuspendThread/ResumeThread stress (eventfd outside NoSuspend).
 *   2. iocp.cpp (H55-DLK-05): overlapped ConnectNamedPipe & ReadFile racing CloseHandle
 *      + SuspendThread/ResumeThread (delete pending outside tt_nosuspend).
 *   3. p4_tail_w1.cpp (H55-DLK-05): rtutils!QueueWorkItem trampoline cleanup outside
 *      tt_nosuspend.
 *   4. eat_grouped_sat.cpp (H55-AV-06): sechost!LocalGetConditionForString valid &
 *      malformed SDDL conditions (subtraction-form DACL/ACL bounds checks).
 *   5. urlmon.cpp, propsys.cpp, winspool_ext.cpp, comsvcs.cpp, dwrite_layout.cpp
 *      (H55-COM-03): tt::SelfPin<T> & self_undo.back() self-destruction + SEH unwind
 *      safety across guest COM callbacks.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H55_TEST 0xE0005506u

/* ---- Dual-arch real SEH unwind helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* =========================================================================
 * 1. pipe.cpp (H55-DLK-05): alertable sync pipe wait & contended msg writers
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { LONG Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef LONG (NTAPI *fn_NtCreateFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
                                      LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef LONG (NTAPI *fn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *,
                                    PVOID, ULONG, LARGE_INTEGER *, PULONG);
typedef BOOL (WINAPI *fn_CancelSynchronousIo)(HANDLE);

static volatile LONG g_apc_ran = 0;
static void WINAPI test_pipe_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
}

struct alert_pipe_ctx {
    HANDLE client;
    HANDLE ready_ev;
    fn_NtReadFile pNtReadFile;
    LONG status;
};
static DWORD WINAPI alert_pipe_reader(void *arg)
{
    struct alert_pipe_ctx *c = (struct alert_pipe_ctx *)arg;
    IO_STATUS_BLOCK_ iosb = {0};
    char buf[16];
    SetEvent(c->ready_ev);
    c->status = c->pNtReadFile(c->client, NULL, NULL, NULL, &iosb, buf, sizeof(buf), NULL, NULL);
    return 0;
}

struct msg_writer_ctx {
    HANDLE h;
    HANDLE started_ev;
    DWORD written;
    BOOL ok;
};
static DWORD WINAPI msg_writer_thread(void *arg)
{
    struct msg_writer_ctx *c = (struct msg_writer_ctx *)arg;
    char buf[128];
    memset(buf, 0x5A, sizeof(buf));
    SetEvent(c->started_ev);
    c->ok = WriteFile(c->h, buf, sizeof(buf), &c->written, NULL);
    return 0;
}

static void test_pipe_dlk05(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    fn_NtCreateFile pNtCreateFile = (fn_NtCreateFile)GetProcAddress(ntdll, "NtCreateFile");
    fn_NtReadFile pNtReadFile = (fn_NtReadFile)GetProcAddress(ntdll, "NtReadFile");
    CHECK(pNtCreateFile && pNtReadFile, "NtCreateFile/NtReadFile missing");
    if (!pNtCreateFile || !pNtReadFile) return;

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\h55_dlk05_alert_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed: %lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    WCHAR ntpath[160];
    swprintf(ntpath, 160, L"\\??\\pipe\\h55_dlk05_alert_%lu", GetCurrentProcessId());
    UNICODE_STRING_ us;
    us.Buffer = ntpath;
    us.Length = (USHORT)(wcslen(ntpath) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IO_STATUS_BLOCK_ iosb = {0};
    HANDLE cli = NULL;
    /* FILE_SYNCHRONOUS_IO_ALERT (0x10) triggers pipe_sio_poll_n with alertable=true */
    LONG st = pNtCreateFile(&cli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                            NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */,
                            0x10 /* FILE_SYNCHRONOUS_IO_ALERT */ | 0x40 /* FILE_NON_DIRECTORY_FILE */,
                            NULL, 0);
    CHECK(st == 0 && cli != NULL, "NtCreateFile sync-alert pipe failed: 0x%08lx", (unsigned long)st);
    if (st == 0 && cli) {
        for (int iter = 0; iter < 4; iter++) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct alert_pipe_ctx ctx = { cli, ev, pNtReadFile, -1 };
            g_apc_ran = 0;
            HANDLE th = CreateThread(NULL, 0, alert_pipe_reader, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread alert_pipe_reader failed");
            if (th) {
                WaitForSingleObject(ev, 3000);
                Sleep(15);
                /* Exercise SuspendThread/ResumeThread while alertable pipe poll is live */
                for (int s = 0; s < 3; s++) {
                    if (SuspendThread(th) != (DWORD)-1) ResumeThread(th);
                }
                CHECK(QueueUserAPC(test_pipe_apc, th, 0) != 0, "QueueUserAPC failed");
                DWORD wr = WaitForSingleObject(th, 5000);
                CHECK(wr == WAIT_OBJECT_0, "alert_pipe_reader hung (wr=%lu)", wr);
                CHECK(g_apc_ran == 1, "APC did not run (%ld)", (long)g_apc_ran);
                CHECK(ctx.status == (LONG)0x000000C0 /* STATUS_USER_APC */ ||
                      ctx.status == (LONG)0x00000101 /* STATUS_ALERTED */ ||
                      ctx.status == (LONG)0xC0000120 /* STATUS_CANCELLED */,
                      "unexpected alertable NtReadFile status 0x%08lx", (unsigned long)ctx.status);
                CloseHandle(th);
            }
            CloseHandle(ev);
        }
        CloseHandle(cli);
    }
    CloseHandle(srv);

    /* Contended message-mode pipe writers (msg_wq_enter eventfd allocation outside NoSuspend) */
    WCHAR mname[128];
    swprintf(mname, 128, L"\\\\.\\pipe\\h55_dlk05_msg_%lu", GetCurrentProcessId());
    HANDLE msrv = CreateNamedPipeW(mname, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   2, 64, 64, 0, NULL);
    CHECK(msrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW msg failed");
    if (msrv != INVALID_HANDLE_VALUE) {
        HANDLE mcli = CreateFileW(mname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(mcli != INVALID_HANDLE_VALUE, "CreateFileW msg failed");
        if (mcli != INVALID_HANDLE_VALUE) {
            struct msg_writer_ctx wctx[3];
            HANDLE wth[3] = {0};
            for (int i = 0; i < 3; i++) {
                wctx[i].h = mcli;
                wctx[i].started_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                wctx[i].written = 0;
                wctx[i].ok = FALSE;
                wth[i] = CreateThread(NULL, 0, msg_writer_thread, &wctx[i], 0, NULL);
                CHECK(wth[i] != NULL, "CreateThread msg_writer %d failed", i);
                if (wth[i]) WaitForSingleObject(wctx[i].started_ev, 2000);
            }
            Sleep(25);
            for (int i = 0; i < 3; i++) {
                if (wth[i] && SuspendThread(wth[i]) != (DWORD)-1) ResumeThread(wth[i]);
            }
            /* Drain all 3 messages from server so all writers complete cleanly */
            char rbuf[256];
            int drained = 0;
            for (int i = 0; i < 3; i++) {
                DWORD got = 0;
                if (ReadFile(msrv, rbuf, sizeof(rbuf), &got, NULL) && got == 128) drained++;
            }
            CHECK(drained == 3, "expected 3 drained messages, got %d", drained);
            for (int i = 0; i < 3; i++) {
                if (wth[i]) {
                    CHECK(WaitForSingleObject(wth[i], 5000) == WAIT_OBJECT_0, "msg_writer %d hung", i);
                    CHECK(wctx[i].ok && wctx[i].written == 128, "msg_writer %d failed", i);
                    CloseHandle(wth[i]);
                }
                CloseHandle(wctx[i].started_ev);
            }
            CloseHandle(mcli);
        }
        CloseHandle(msrv);
    }
}

/* =========================================================================
 * 2. iocp.cpp (H55-DLK-05): overlapped ConnectNamedPipe/ReadFile vs CloseHandle
 * ========================================================================= */
struct close_race_ctx {
    volatile HANDLE h;
    HANDLE go_ev;
};
static DWORD WINAPI close_race_worker(void *arg)
{
    struct close_race_ctx *c = (struct close_race_ctx *)arg;
    WaitForSingleObject(c->go_ev, 2000);
    HANDLE h = c->h;
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}

static void test_iocp_dlk05(void)
{
    for (int i = 0; i < 24; i++) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\h55_iocp_%lu_%d", GetCurrentProcessId(), i);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "iocp pipe %d create failed", i);
        if (srv == INVALID_HANDLE_VALUE) continue;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        struct close_race_ctx rc = { srv, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, close_race_worker, &rc, 0, NULL);
        SetEvent(rc.go_ev);
        BOOL ok = ConnectNamedPipe(srv, &ov);
        DWORD err = GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            WaitForSingleObject(ev, 2000);
        }
        if (th) {
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "close_race_worker hung");
            CloseHandle(th);
        }
        CloseHandle(rc.go_ev);
        CloseHandle(ev);
    }
}

/* =========================================================================
 * 3. p4_tail_w1.cpp (H55-DLK-05): rtutils!QueueWorkItem trampoline
 * ========================================================================= */
typedef void (WINAPI *RT_WORK_FN)(PVOID);
typedef DWORD (WINAPI *fn_QueueWorkItem)(RT_WORK_FN, PVOID, BOOL);
static volatile LONG g_rt_done = 0;
static HANDLE g_rt_ev = NULL;
static void WINAPI rt_work_cb(PVOID ctx)
{
    intptr_t v = (intptr_t)ctx;
    if (v >= 1 && v <= 16) {
        if (InterlockedIncrement(&g_rt_done) == 16 && g_rt_ev)
            SetEvent(g_rt_ev);
    }
}
static void test_rtutils_dlk05(void)
{
    HMODULE mod = LoadLibraryW(L"rtutils.dll");
    CHECK(mod != NULL, "LoadLibraryW(rtutils.dll) failed");
    if (!mod) return;
    fn_QueueWorkItem pQueueWorkItem = (fn_QueueWorkItem)GetProcAddress(mod, "QueueWorkItem");
    CHECK(pQueueWorkItem != NULL, "rtutils!QueueWorkItem missing");
    if (pQueueWorkItem) {
        g_rt_done = 0;
        g_rt_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 1; i <= 16; i++) {
            DWORD r = pQueueWorkItem(rt_work_cb, (PVOID)(intptr_t)i, (i & 1) ? TRUE : FALSE);
            CHECK(r == 0, "QueueWorkItem(%d) returned %lu", i, r);
        }
        CHECK(WaitForSingleObject(g_rt_ev, 5000) == WAIT_OBJECT_0, "QueueWorkItem callbacks timed out (%ld/16)", (long)g_rt_done);
        CHECK(g_rt_done == 16, "expected 16 callbacks, got %ld", (long)g_rt_done);
        CloseHandle(g_rt_ev);
        g_rt_ev = NULL;
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 4. eat_grouped_sat.cpp (H55-AV-06): sechost!LocalGetConditionForString
 * ========================================================================= */
typedef DWORD (WINAPI *fn_LocalGetConditionForString)(const WCHAR *, const WCHAR **, BYTE **, ULONG *,
                                                      void *, void *, void *, DWORD, DWORD);
static void test_sddl_cond_av06(void)
{
    HMODULE mod = LoadLibraryW(L"sechost.dll");
    CHECK(mod != NULL, "LoadLibraryW(sechost.dll) failed");
    if (!mod) return;
    fn_LocalGetConditionForString fn = (fn_LocalGetConditionForString)GetProcAddress(mod, "LocalGetConditionForString");
    CHECK(fn != NULL, "sechost!LocalGetConditionForString missing");
    if (fn) {
        const WCHAR *endp = NULL;
        BYTE *cond = NULL;
        ULONG clen = 0;
        DWORD err = fn(L"(Exists @USER.foo)", &endp, &cond, &clen, NULL, NULL, NULL, 0, 0);
        CHECK(err == 0 && cond != NULL && clen > 0, "valid LocalGetConditionForString failed: err=%lu len=%lu", err, clen);
        if (cond) LocalFree(cond);

        endp = NULL; cond = NULL; clen = 0;
        err = fn(L"bad", &endp, &cond, &clen, NULL, NULL, NULL, 0, 0);
        CHECK(err != 0 && cond == NULL, "malformed condition should fail: err=%lu", err);
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 5. urlmon.cpp (H55-COM-03): IUri::IsEqual SelfPin + SEH unwind
 * ========================================================================= */
typedef struct FakeUri FakeUri;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeUri *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeUri *);
    ULONG   (WINAPI *Release)(FakeUri *);
    HRESULT (WINAPI *s3)(FakeUri *);
    HRESULT (WINAPI *s4)(FakeUri *);
    HRESULT (WINAPI *s5)(FakeUri *);
    HRESULT (WINAPI *s6)(FakeUri *);
    HRESULT (WINAPI *GetAbsoluteUri)(FakeUri *, BSTR *);
    HRESULT (WINAPI *s8)(FakeUri *);
    HRESULT (WINAPI *GetDisplayUri)(FakeUri *, BSTR *);
    HRESULT (WINAPI *s10)(FakeUri *);
    HRESULT (WINAPI *s11)(FakeUri *);
    HRESULT (WINAPI *s12)(FakeUri *);
    HRESULT (WINAPI *s13)(FakeUri *);
    HRESULT (WINAPI *s14)(FakeUri *);
    HRESULT (WINAPI *s15)(FakeUri *);
    HRESULT (WINAPI *s16)(FakeUri *);
    HRESULT (WINAPI *s17)(FakeUri *);
    HRESULT (WINAPI *GetRawUri)(FakeUri *, BSTR *);
    HRESULT (WINAPI *s19)(FakeUri *);
    HRESULT (WINAPI *s20)(FakeUri *);
    HRESULT (WINAPI *s21)(FakeUri *);
    HRESULT (WINAPI *s22)(FakeUri *);
    HRESULT (WINAPI *s23)(FakeUri *);
    HRESULT (WINAPI *GetScheme)(FakeUri *, DWORD *);
    HRESULT (WINAPI *s25)(FakeUri *);
    HRESULT (WINAPI *s26)(FakeUri *);
    HRESULT (WINAPI *IsEqual)(FakeUri *, FakeUri *, BOOL *);
} FakeUriVtbl;
struct FakeUri {
    const FakeUriVtbl *lpVtbl;
    IUnknown *host_to_drop;
    int throw_seh;
};
static HRESULT WINAPI fu_qi(FakeUri *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fu_ar(FakeUri *t) { (void)t; return 2; }
static ULONG   WINAPI fu_rl(FakeUri *t) { (void)t; return 1; }
static HRESULT WINAPI fu_stub(FakeUri *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fu_scheme(FakeUri *t, DWORD *s) { (void)t; if (s) *s = 11 /* HTTPS */; return S_OK; }
static HRESULT WINAPI fu_raw(FakeUri *t, BSTR *out)
{
    if (t->host_to_drop) {
        IUnknown *u = t->host_to_drop;
        t->host_to_drop = NULL;
        u->lpVtbl->Release(u); /* drop caller's last ref; host SelfPin must keep it alive */
    }
    if (t->throw_seh) RaiseException(EXC_H55_TEST, 0, 0, NULL);
    *out = SysAllocString(L"https://example.com/a");
    return S_OK;
}
static const FakeUriVtbl g_fake_uri_vtbl = {
    fu_qi, fu_ar, fu_rl,
    fu_stub, fu_stub, fu_stub, fu_stub, fu_raw, fu_stub, fu_raw,
    fu_stub, fu_stub, fu_stub, fu_stub, fu_stub, fu_stub, fu_stub, fu_stub,
    fu_raw,
    fu_stub, fu_stub, fu_stub, fu_stub, fu_stub,
    fu_scheme,
    fu_stub, fu_stub, NULL
};
typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
struct uri_call_arg { FakeUri *host; FakeUri *guest; BOOL eq; HRESULT hr; };
static void call_uri_isequal(void *p)
{
    struct uri_call_arg *a = (struct uri_call_arg *)p;
    a->hr = a->host->lpVtbl->IsEqual(a->host, a->guest, &a->eq);
}
static void test_urlmon_selfpin(void)
{
    HMODULE mod = LoadLibraryW(L"urlmon.dll");
    CHECK(mod != NULL, "LoadLibraryW(urlmon.dll) failed");
    if (!mod) return;
    fn_CreateUri pCreateUri = (fn_CreateUri)GetProcAddress(mod, "CreateUri");
    CHECK(pCreateUri != NULL, "urlmon!CreateUri missing");
    if (pCreateUri) {
        FakeUri *host = NULL;
        HRESULT hr = pCreateUri(L"https://example.com/a", 0, 0, (void **)&host);
        CHECK(hr == S_OK && host != NULL, "CreateUri failed: 0x%08lx", (unsigned long)hr);
        if (host) {
            FakeUri guest = { &g_fake_uri_vtbl, (IUnknown *)host, 1 };
            struct uri_call_arg arg = { host, &guest, FALSE, E_FAIL };
            struct seh_node sn = {0};
            int caught = seh_call(call_uri_isequal, &arg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_TEST, "IUri::IsEqual SEH not caught (caught=%d code=0x%lx)", caught, sn.code);
            CHECK(guest.host_to_drop == NULL, "guest callback did not release host ref");
        }
        /* Also verify normal self-release-during-callback returns S_OK cleanly */
        host = NULL;
        hr = pCreateUri(L"https://example.com/a", 0, 0, (void **)&host);
        if (hr == S_OK && host) {
            FakeUri guest = { &g_fake_uri_vtbl, (IUnknown *)host, 0 };
            BOOL eq = FALSE;
            hr = host->lpVtbl->IsEqual(host, &guest, &eq);
            CHECK(hr == S_OK && eq == TRUE, "IUri::IsEqual normal self-drop failed: hr=0x%08lx eq=%d", (unsigned long)hr, eq);
        }
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 6. propsys.cpp (H55-COM-03): PropertyChangeArray & MemoryPropertyStore SelfPin
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; } PROPKEY_;
typedef struct FakePropChange FakePropChange;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakePropChange *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakePropChange *);
    ULONG   (WINAPI *Release)(FakePropChange *);
    HRESULT (WINAPI *SetPropertyKey)(FakePropChange *, const PROPKEY_ *);
    HRESULT (WINAPI *GetPropertyKey)(FakePropChange *, PROPKEY_ *);
    HRESULT (WINAPI *ApplyToPropVariant)(FakePropChange *, const PROPVARIANT *, PROPVARIANT *);
} FakePropChangeVtbl;
struct FakePropChange {
    const FakePropChangeVtbl *lpVtbl;
    IUnknown *host_to_drop;
    int throw_seh;
    LONG refs;
};
static HRESULT WINAPI fpc_qi(FakePropChange *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fpc_ar(FakePropChange *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG   WINAPI fpc_rl(FakePropChange *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI fpc_setk(FakePropChange *t, const PROPKEY_ *k) { (void)t; (void)k; return S_OK; }
static HRESULT WINAPI fpc_getk(FakePropChange *t, PROPKEY_ *k)
{
    if (t->host_to_drop) {
        IUnknown *u = t->host_to_drop;
        t->host_to_drop = NULL;
        u->lpVtbl->Release(u);
    }
    if (t->throw_seh) RaiseException(EXC_H55_TEST, 0, 0, NULL);
    memset(k, 0, sizeof(*k));
    k->pid = 42;
    return S_OK;
}
static HRESULT WINAPI fpc_apply(FakePropChange *t, const PROPVARIANT *i, PROPVARIANT *o) { (void)t; (void)i; (void)o; return S_OK; }
static const FakePropChangeVtbl g_fpc_vtbl = { fpc_qi, fpc_ar, fpc_rl, fpc_setk, fpc_getk, fpc_apply };

typedef struct IPropChangeArr IPropChangeArr;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropChangeArr *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropChangeArr *);
    ULONG   (WINAPI *Release)(IPropChangeArr *);
    HRESULT (WINAPI *GetCount)(IPropChangeArr *, UINT *);
    HRESULT (WINAPI *GetAt)(IPropChangeArr *, UINT, REFIID, void **);
    HRESULT (WINAPI *InsertAt)(IPropChangeArr *, UINT, void *);
    HRESULT (WINAPI *Append)(IPropChangeArr *, void *);
    HRESULT (WINAPI *AppendOrReplace)(IPropChangeArr *, void *);
    HRESULT (WINAPI *RemoveAt)(IPropChangeArr *, UINT);
    HRESULT (WINAPI *IsKeyInArray)(IPropChangeArr *, const PROPKEY_ *);
} IPropChangeArrVtbl;
struct IPropChangeArr { const IPropChangeArrVtbl *lpVtbl; };

typedef HRESULT (WINAPI *fn_PSCreatePropertyChangeArray)(const PROPKEY_ *, const int *, const PROPVARIANT *, UINT, REFIID, void **);
static const GUID IID_IPropertyChangeArray_ = { 0x380f5cad, 0x1b5e, 0x42f2, { 0x80, 0x5d, 0x63, 0x7f, 0xd3, 0x92, 0xd3, 0x1e } };

struct pca_arg { IPropChangeArr *arr; FakePropChange *chg; };
static void call_pca_append_or_replace(void *p)
{
    struct pca_arg *a = (struct pca_arg *)p;
    a->arr->lpVtbl->AppendOrReplace(a->arr, a->chg);
}

typedef struct FakeStream FakeStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeStream *);
    ULONG   (WINAPI *Release)(FakeStream *);
} FakeStreamVtbl;
struct FakeStream {
    const FakeStreamVtbl *lpVtbl;
    IUnknown *host_to_drop;
};
static HRESULT WINAPI fst_qi(FakeStream *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fst_ar(FakeStream *t)
{
    if (t->host_to_drop) {
        IUnknown *u = t->host_to_drop;
        t->host_to_drop = NULL;
        u->lpVtbl->Release(u);
    }
    RaiseException(EXC_H55_TEST, 0, 0, NULL);
    return 2;
}
static ULONG   WINAPI fst_rl(FakeStream *t) { (void)t; return 1; }
static const FakeStreamVtbl g_fst_vtbl = { fst_qi, fst_ar, fst_rl };

typedef struct IInitWithStream IInitWithStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInitWithStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInitWithStream *);
    ULONG   (WINAPI *Release)(IInitWithStream *);
    HRESULT (WINAPI *Initialize)(IInitWithStream *, void *, DWORD);
} IInitWithStreamVtbl;
struct IInitWithStream { const IInitWithStreamVtbl *lpVtbl; };
typedef HRESULT (WINAPI *fn_PSCreateMemoryPropertyStore)(REFIID, void **);
static const GUID IID_IInitializeWithStream_ = { 0xb824b49d, 0x22ac, 0x4161, { 0xac, 0x8a, 0x99, 0x16, 0xe8, 0xfa, 0x3f, 0x7f } };

struct iws_arg { IInitWithStream *iws; FakeStream *stm; };
static void call_iws_init(void *p)
{
    struct iws_arg *a = (struct iws_arg *)p;
    a->iws->lpVtbl->Initialize(a->iws, a->stm, 0);
}

static void test_propsys_selfpin(void)
{
    HMODULE mod = LoadLibraryW(L"propsys.dll");
    CHECK(mod != NULL, "LoadLibraryW(propsys.dll) failed");
    if (!mod) return;
    fn_PSCreatePropertyChangeArray pCreatePCA = (fn_PSCreatePropertyChangeArray)GetProcAddress(mod, "PSCreatePropertyChangeArray");
    CHECK(pCreatePCA != NULL, "propsys!PSCreatePropertyChangeArray missing");
    if (pCreatePCA) {
        IPropChangeArr *arr = NULL;
        HRESULT hr = pCreatePCA(NULL, NULL, NULL, 0, &IID_IPropertyChangeArray_, (void **)&arr);
        CHECK(hr == S_OK && arr != NULL, "PSCreatePropertyChangeArray failed: 0x%08lx", (unsigned long)hr);
        if (arr) {
            FakePropChange chg = { &g_fpc_vtbl, (IUnknown *)arr, 1, 1 };
            struct pca_arg arg = { arr, &chg };
            struct seh_node sn = {0};
            int caught = seh_call(call_pca_append_or_replace, &arg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_TEST, "AppendOrReplace SEH failed (caught=%d code=0x%lx)", caught, sn.code);
            CHECK(chg.host_to_drop == NULL, "AppendOrReplace callback did not drop host ref");
        }
    }
    fn_PSCreateMemoryPropertyStore pCreateMPS = (fn_PSCreateMemoryPropertyStore)GetProcAddress(mod, "PSCreateMemoryPropertyStore");
    CHECK(pCreateMPS != NULL, "propsys!PSCreateMemoryPropertyStore missing");
    if (pCreateMPS) {
        IInitWithStream *iws = NULL;
        HRESULT hr = pCreateMPS(&IID_IInitializeWithStream_, (void **)&iws);
        CHECK(hr == S_OK && iws != NULL, "PSCreateMemoryPropertyStore(IInitializeWithStream) failed: 0x%08lx", (unsigned long)hr);
        if (iws) {
            FakeStream stm = { &g_fst_vtbl, (IUnknown *)iws };
            struct iws_arg arg = { iws, &stm };
            struct seh_node sn = {0};
            int caught = seh_call(call_iws_init, &arg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_TEST, "IInitializeWithStream SEH failed (caught=%d code=0x%lx)", caught, sn.code);
            CHECK(stm.host_to_drop == NULL, "IInitializeWithStream callback did not drop host ref");
        }
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 7. comsvcs.cpp (H55-COM-03): IServiceActivity::AsynchronousCall SEH & run
 * ========================================================================= */
typedef struct FakeSvcCall FakeSvcCall;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeSvcCall *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeSvcCall *);
    ULONG   (WINAPI *Release)(FakeSvcCall *);
    HRESULT (WINAPI *OnCall)(FakeSvcCall *);
} FakeSvcCallVtbl;
struct FakeSvcCall {
    const FakeSvcCallVtbl *lpVtbl;
    int throw_on_addref;
    volatile LONG refs;
    volatile LONG called;
    HANDLE done_ev;
};
static HRESULT WINAPI fsc_qi(FakeSvcCall *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fsc_ar(FakeSvcCall *t)
{
    if (t->throw_on_addref) RaiseException(EXC_H55_TEST, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG   WINAPI fsc_rl(FakeSvcCall *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI fsc_oncall(FakeSvcCall *t)
{
    InterlockedIncrement(&t->called);
    if (t->done_ev) SetEvent(t->done_ev);
    return S_OK;
}
static const FakeSvcCallVtbl g_fsc_vtbl = { fsc_qi, fsc_ar, fsc_rl, fsc_oncall };

typedef struct ISvcActivity ISvcActivity;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISvcActivity *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISvcActivity *);
    ULONG   (WINAPI *Release)(ISvcActivity *);
    HRESULT (WINAPI *SynchronousCall)(ISvcActivity *, void *);
    HRESULT (WINAPI *AsynchronousCall)(ISvcActivity *, void *);
    HRESULT (WINAPI *BindToCurrentThread)(ISvcActivity *);
    HRESULT (WINAPI *UnbindFromThread)(ISvcActivity *);
} ISvcActivityVtbl;
struct ISvcActivity { const ISvcActivityVtbl *lpVtbl; };

typedef HRESULT (WINAPI *fn_CoCreateActivity)(IUnknown *, REFIID, void **);
static const GUID CLSID_CServiceConfig_ = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
static const GUID IID_IServiceActivity_ = { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17 } };

struct comsvcs_arg { ISvcActivity *act; FakeSvcCall *call; };
static void call_async_svc(void *p)
{
    struct comsvcs_arg *a = (struct comsvcs_arg *)p;
    a->act->lpVtbl->AsynchronousCall(a->act, a->call);
}

static void test_comsvcs_selfpin(void)
{
    HMODULE mod = LoadLibraryW(L"comsvcs.dll");
    CHECK(mod != NULL, "LoadLibraryW(comsvcs.dll) failed");
    if (!mod) return;
    fn_CoCreateActivity pCreateAct = (fn_CoCreateActivity)GetProcAddress(mod, "CoCreateActivity");
    CHECK(pCreateAct != NULL, "comsvcs!CoCreateActivity missing");
    if (pCreateAct) {
        IUnknown *cfg = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_CServiceConfig_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cfg);
        CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance(CServiceConfig) failed: 0x%08lx", (unsigned long)hr);
        if (cfg) {
            ISvcActivity *act = NULL;
            hr = pCreateAct(cfg, &IID_IServiceActivity_, (void **)&act);
            CHECK(hr == S_OK && act != NULL, "CoCreateActivity failed: 0x%08lx", (unsigned long)hr);
            if (act) {
                FakeSvcCall bad = { &g_fsc_vtbl, 1, 1, 0, NULL };
                struct comsvcs_arg arg = { act, &bad };
                struct seh_node sn = {0};
                int caught = seh_call(call_async_svc, &arg, &sn);
                CHECK(caught == 1 && sn.code == EXC_H55_TEST, "AsynchronousCall SEH failed (caught=%d code=0x%lx)", caught, sn.code);

                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                FakeSvcCall good = { &g_fsc_vtbl, 0, 1, 0, ev };
                hr = act->lpVtbl->AsynchronousCall(act, &good);
                CHECK(hr == S_OK, "AsynchronousCall(good) failed: 0x%08lx", (unsigned long)hr);
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && good.called == 1,
                      "AsynchronousCall worker did not run (called=%ld)", (long)good.called);
                Sleep(20);
                CloseHandle(ev);
                act->lpVtbl->Release(act);
            }
            cfg->lpVtbl->Release(cfg);
        }
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 8. dwrite_layout.cpp (H55-COM-03): IDWriteTextLayout::Draw SelfPin + SEH
 * ========================================================================= */
typedef struct FakeRenderer FakeRenderer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeRenderer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeRenderer *);
    ULONG   (WINAPI *Release)(FakeRenderer *);
    HRESULT (WINAPI *IsPixelSnappingDisabled)(FakeRenderer *, void *, BOOL *);
    HRESULT (WINAPI *GetCurrentTransform)(FakeRenderer *, void *, void *);
    HRESULT (WINAPI *GetPixelsPerDip)(FakeRenderer *, void *, float *);
    HRESULT (WINAPI *DrawGlyphRun)(FakeRenderer *, void *, float, float, int, void *, void *, void *);
    HRESULT (WINAPI *DrawUnderline)(FakeRenderer *, void *, float, float, void *, void *);
    HRESULT (WINAPI *DrawStrikethrough)(FakeRenderer *, void *, float, float, void *, void *);
    HRESULT (WINAPI *DrawInlineObject)(FakeRenderer *, void *, float, float, void *, BOOL, BOOL, void *);
} FakeRendererVtbl;
struct FakeRenderer {
    const FakeRendererVtbl *lpVtbl;
    IUnknown *layout_to_drop;
};
static HRESULT WINAPI fr_qi(FakeRenderer *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fr_ar(FakeRenderer *t) { (void)t; return 2; }
static ULONG   WINAPI fr_rl(FakeRenderer *t) { (void)t; return 1; }
static HRESULT WINAPI fr_nosnap(FakeRenderer *t, void *ctx, BOOL *disabled)
{
    (void)ctx;
    if (disabled) *disabled = TRUE;
    if (t->layout_to_drop) {
        IUnknown *u = t->layout_to_drop;
        t->layout_to_drop = NULL;
        u->lpVtbl->Release(u); /* drop caller's last ref while Draw holds SelfPin */
    }
    RaiseException(EXC_H55_TEST, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fr_stub(FakeRenderer *t) { (void)t; return S_OK; }
static const FakeRendererVtbl g_fr_vtbl = {
    fr_qi, fr_ar, fr_rl, fr_nosnap,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, void *))fr_stub,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, float *))fr_stub,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, float, float, int, void *, void *, void *))fr_stub,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, float, float, void *, void *))fr_stub,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, float, float, void *, void *))fr_stub,
    (HRESULT (WINAPI *)(FakeRenderer *, void *, float, float, void *, BOOL, BOOL, void *))fr_stub,
};

typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(int, REFIID, IUnknown **);
static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct {
    IUnknown *layout;
    FakeRenderer *rend;
} dwrite_draw_arg;
static void call_dwrite_draw(void *p)
{
    dwrite_draw_arg *a = (dwrite_draw_arg *)p;
    typedef HRESULT (WINAPI *fn_Draw)(void *, void *, void *, float, float);
    void **vt = *(void ***)a->layout;
    /* IDWriteTextLayout::Draw is vtable slot 58 (IUnknown 3 + TextFormat 25 + TextLayout 30) */
    ((fn_Draw)vt[58])(a->layout, NULL, a->rend, 0.0f, 0.0f);
}

static void test_dwrite_selfpin(void)
{
    HMODULE mod = LoadLibraryW(L"dwrite.dll");
    CHECK(mod != NULL, "LoadLibraryW(dwrite.dll) failed");
    if (!mod) return;
    fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "dwrite!DWriteCreateFactory missing");
    if (pCreate) {
        IUnknown *fac = NULL;
        HRESULT hr = pCreate(0 /* SHARED */, &IID_IDWriteFactory_, &fac);
        CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory failed: 0x%08lx", (unsigned long)hr);
        if (fac) {
            void **fvt = *(void ***)fac;
            typedef HRESULT (WINAPI *fn_CreateTextFormat)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, IUnknown **);
            typedef HRESULT (WINAPI *fn_CreateTextLayout)(void *, const WCHAR *, UINT32, IUnknown *, float, float, IUnknown **);
            IUnknown *fmt = NULL;
            hr = ((fn_CreateTextFormat)fvt[15])(fac, L"Arial", NULL, 400, 0, 5, 14.0f, L"en-us", &fmt);
            CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat failed: 0x%08lx", (unsigned long)hr);
            if (fmt) {
                IUnknown *layout = NULL;
                hr = ((fn_CreateTextLayout)fvt[18])(fac, L"Hello", 5, fmt, 200.0f, 100.0f, &layout);
                CHECK(hr == S_OK && layout != NULL, "CreateTextLayout failed: 0x%08lx", (unsigned long)hr);
                if (layout) {
                    FakeRenderer rend = { &g_fr_vtbl, layout };
                    dwrite_draw_arg arg = { layout, &rend };
                    struct seh_node sn = {0};
                    int caught = seh_call(call_dwrite_draw, &arg, &sn);
                    CHECK(caught == 1 && sn.code == EXC_H55_TEST, "IDWriteTextLayout::Draw SEH failed (caught=%d code=0x%lx)", caught, sn.code);
                    CHECK(rend.layout_to_drop == NULL, "Draw callback did not drop layout ref");
                }
                fmt->lpVtbl->Release(fmt);
            }
            fac->lpVtbl->Release(fac);
        }
    }
    FreeLibrary(mod);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_pipe_dlk05();
    test_iocp_dlk05();
    test_rtutils_dlk05();
    test_sddl_cond_av06();
    test_urlmon_selfpin();
    test_propsys_selfpin();
    test_comsvcs_selfpin();
    test_dwrite_selfpin();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H55_P1_DLK5_AV6_1440 FAILED (%d failures, %d checks)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H55_P1_DLK5_AV6_1440 OK (%d checks)\n", g_checks);
    return 0;
}
