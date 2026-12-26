/* Regression tests for Hunt-15 IOCP Atomic Binding, Shared Headers, and Sibling Tail:
 *   H15E-3 + SIB-H15-1 : Torn (o->port, o->port_key) reads under concurrent FileReplaceCompletionInformation
 *   SIB-H15P6-1        : IOCP dequeue syscalls & Win32 wrappers post-block guest output fault safety
 *   SIB-H15P6-3        : NtNotifyChangeKey / NtNotifyChangeMultipleKeys synchronous post-block IOSB write
 *   SIB-H15P6-9        : DequeueUmsCompletionListItems post-block *item_out fault safety
 *   SIB-H15P6-15       : tt::com_outer_slot_ok rejects readable non-executable (PAGE_READWRITE) vtable slots
 *   SIB-H15-17         : DestroyIcon / DestroyCursor prunes win32u w32_icon_meta & w32_icon_param (no ABA)
 *   SIB-H15P4-11       : WM_DEVICECHANGE volume notifications work on non-LAA i386 (no host-stack &res)
 *   H15O-28            : RtlTraceDatabaseAdd / RtlTraceDatabaseFind post-callback *out_block fault safety
 *   H15N-13            : CredEncryptAndMarshalBinaryBlob DPAPI-seals and produces CredUnmarshalCredentialW blob
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbt.h>
#include <objbase.h>
#include <wincred.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} MY_UNICODE_STRING;

typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    MY_IOSB IoStatusBlock;
} MY_FIOCI;

typedef struct {
    HANDLE Port;
    ULONG_PTR Key;
} MY_FILE_COMPLETION_INFO;

/* ---- 1. H15E-3 + SIB-H15-1: Concurrent FileReplaceCompletionInformation vs completions ---- */
struct iocp_race_ctx {
    HANDLE file;
    HANDLE portA;
    HANDLE portB;
    volatile LONG stop;
    LONG iters;
};

#define RACE_KEY_A ((ULONG_PTR)0x11112222u)
#define RACE_KEY_B ((ULONG_PTR)0x33334444u)

typedef NTSTATUS (WINAPI *pNtSetInformationFile_t)(HANDLE, MY_IOSB *, void *, ULONG, ULONG);

static DWORD WINAPI iocp_replacer_thread(void *arg)
{
    struct iocp_race_ctx *c = (struct iocp_race_ctx *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtSetInformationFile_t pSetInfo = (pNtSetInformationFile_t)GetProcAddress(nt, "NtSetInformationFile");
    if (!pSetInfo) return 1;
    LONG i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        MY_IOSB iosb = { { 0 }, 0 };
        MY_FILE_COMPLETION_INFO rep;
        unsigned mode = (unsigned)i % 3u;
        if (mode == 0) { rep.Port = c->portA; rep.Key = RACE_KEY_A; }
        else if (mode == 1) { rep.Port = NULL; rep.Key = 0; }
        else { rep.Port = c->portB; rep.Key = RACE_KEY_B; }
        pSetInfo(c->file, &iosb, &rep, (ULONG)sizeof(rep), 61 /* FileReplaceCompletionInformation */);
        i++;
    }
    c->iters = i;
    return 0;
}

static void drain_port_check(HANDLE port, ULONG_PTR expected_key, LONG *total_pkts, LONG *torn_pkts)
{
    OVERLAPPED_ENTRY entries[32];
    ULONG n = 0;
    while (GetQueuedCompletionStatusEx(port, entries, 32, &n, 0, FALSE) && n > 0) {
        for (ULONG i = 0; i < n; i++) {
            (*total_pkts)++;
            if (entries[i].lpCompletionKey != expected_key) {
                (*torn_pkts)++;
            }
        }
    }
}

static void test_iocp_race(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h15", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW overlapped");
    if (f == INVALID_HANDLE_VALUE) return;

    HANDLE portA = CreateIoCompletionPort(f, NULL, RACE_KEY_A, 0);
    HANDLE portB = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(portA != NULL && portB != NULL, "CreateIoCompletionPort");

    struct iocp_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.file = f;
    ctx.portA = portA;
    ctx.portB = portB;

    HANDLE th = CreateThread(NULL, 0, iocp_replacer_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread replacer");

    LONG totalA = 0, totalB = 0, tornA = 0, tornB = 0;
    BYTE buf[4] = { 1, 2, 3, 4 };
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 6000 && (GetTickCount() - t0) < 350; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        DWORD wr = 0;
        WriteFile(f, buf, 1, &wr, &ov);
        if ((i & 31) == 31) {
            drain_port_check(portA, RACE_KEY_A, &totalA, &tornA);
            drain_port_check(portB, RACE_KEY_B, &totalB, &tornB);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    drain_port_check(portA, RACE_KEY_A, &totalA, &tornA);
    drain_port_check(portB, RACE_KEY_B, &totalB, &tornB);

    CHECK(totalA + totalB > 0, "expected IOCP completions (A=%ld B=%ld iters=%ld)",
          (long)totalA, (long)totalB, (long)ctx.iters);
    CHECK(tornA == 0 && tornB == 0, "torn (port, key) observed: tornA=%ld tornB=%ld (totalA=%ld totalB=%ld)",
          (long)tornA, (long)tornB, (long)totalA, (long)totalB);

    CloseHandle(f);
    CloseHandle(portA);
    CloseHandle(portB);
    DeleteFileW(path);
}

/* ---- 2. SIB-H15P6-1: IOCP post-block raw write fault safety ---- */
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletion_t)(HANDLE, ULONG_PTR *, ULONG_PTR *, MY_IOSB *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletionEx_t)(HANDLE, MY_FIOCI *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);

struct iocp_pb_ctx {
    int mode; /* 0=GQCS, 1=GQCSEx, 2=GQCSEx-timeout, 3=NtRemove, 4=NtRemoveEx */
    HANDLE port;
    HANDLE ready_ev;
    void *page;
    BOOL b_res;
    DWORD gle;
    NTSTATUS nt_res;
};

static DWORD WINAPI iocp_pb_worker(void *arg)
{
    struct iocp_pb_ctx *c = (struct iocp_pb_ctx *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtRemoveIoCompletion_t pNtRem = (pNtRemoveIoCompletion_t)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtRemoveIoCompletionEx_t pNtRemEx = (pNtRemoveIoCompletionEx_t)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    SetEvent(c->ready_ev);
    if (c->mode == 0) {
        DWORD *pbytes = (DWORD *)c->page;
        ULONG_PTR *pkey = (ULONG_PTR *)((BYTE *)c->page + 64);
        OVERLAPPED **pov = (OVERLAPPED **)((BYTE *)c->page + 128);
        SetLastError(0);
        c->b_res = GetQueuedCompletionStatus(c->port, pbytes, pkey, pov, 2000);
        c->gle = GetLastError();
    } else if (c->mode == 1) {
        OVERLAPPED_ENTRY *pe = (OVERLAPPED_ENTRY *)c->page;
        ULONG *prem = (ULONG *)((BYTE *)c->page + 256);
        SetLastError(0);
        c->b_res = GetQueuedCompletionStatusEx(c->port, pe, 2, prem, 2000, FALSE);
        c->gle = GetLastError();
    } else if (c->mode == 2) {
        OVERLAPPED_ENTRY *pe = (OVERLAPPED_ENTRY *)c->page;
        ULONG *prem = (ULONG *)((BYTE *)c->page + 256);
        SetLastError(0);
        c->b_res = GetQueuedCompletionStatusEx(c->port, pe, 2, prem, 60, FALSE);
        c->gle = GetLastError();
    } else if (c->mode == 3) {
        ULONG_PTR *pkey = (ULONG_PTR *)c->page;
        ULONG_PTR *pctx = (ULONG_PTR *)((BYTE *)c->page + 64);
        MY_IOSB *pio = (MY_IOSB *)((BYTE *)c->page + 128);
        LARGE_INTEGER to; to.QuadPart = -20000000LL;
        c->nt_res = pNtRem ? pNtRem(c->port, pkey, pctx, pio, &to) : -1;
    } else if (c->mode == 4) {
        MY_FIOCI *pfi = (MY_FIOCI *)c->page;
        ULONG *pw = (ULONG *)((BYTE *)c->page + 256);
        LARGE_INTEGER to; to.QuadPart = -20000000LL;
        c->nt_res = pNtRemEx ? pNtRemEx(c->port, pfi, 2, pw, &to, FALSE) : -1;
    }
    return 0;
}

static void test_iocp_postblock(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "CreateIoCompletionPort");
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc");
    if (!port || !page) return;

    for (int mode = 0; mode < 5; mode++) {
        DWORD oldp = 0;
        VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
        struct iocp_pb_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.mode = mode;
        ctx.port = port;
        ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.page = page;
        HANDLE th = CreateThread(NULL, 0, iocp_pb_worker, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ready_ev, 2000);
        Sleep(20);
        CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO mode=%d", mode);
        if (mode != 2) {
            CHECK(PostQueuedCompletionStatus(port, 7, 0x55AA, (OVERLAPPED *)(ULONG_PTR)0x1234), "Post mode=%d", mode);
        }
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "worker finished mode=%d", mode);
        CloseHandle(th);
        CloseHandle(ctx.ready_ev);
        if (mode <= 2) {
            CHECK(ctx.b_res == FALSE && ctx.gle == ERROR_NOACCESS,
                  "mode=%d expected FALSE/ERROR_NOACCESS got res=%d gle=%lu", mode, (int)ctx.b_res, (unsigned long)ctx.gle);
        } else {
            CHECK(ctx.nt_res == (NTSTATUS)0xC0000005,
                  "mode=%d expected STATUS_ACCESS_VIOLATION got 0x%08lx", mode, (unsigned long)ctx.nt_res);
        }
    }
    VirtualFree(page, 0, MEM_RELEASE);
    CloseHandle(port);
}

/* ---- 3. SIB-H15P6-3: NtNotifyChangeKey synchronous post-block IOSB write ---- */
typedef NTSTATUS (WINAPI *pNtNotifyChangeKey_t)(HANDLE, HANDLE, void *, void *, MY_IOSB *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);

struct reg_pb_ctx {
    HKEY hk;
    HANDLE ready_ev;
    MY_IOSB *io;
    NTSTATUS res;
};

static DWORD WINAPI reg_pb_worker(void *arg)
{
    struct reg_pb_ctx *c = (struct reg_pb_ctx *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtNotifyChangeKey_t pNotify = (pNtNotifyChangeKey_t)GetProcAddress(nt, "NtNotifyChangeKey");
    SetEvent(c->ready_ev);
    c->res = pNotify ? pNotify(c->hk, NULL, NULL, NULL, c->io, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, FALSE) : -1;
    return 0;
}

static void test_reg_notify_postblock(void)
{
    HKEY hk = NULL;
    const WCHAR *sub = L"Software\\TitaniaTest_H15IocpHdr";
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW");
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!hk || !page) return;

    struct reg_pb_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hk = hk;
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.io = (MY_IOSB *)page;

    HANDLE th = CreateThread(NULL, 0, reg_pb_worker, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 2000);
    Sleep(25);
    DWORD oldp = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO reg iosb");
    DWORD val = 1234;
    CHECK(RegSetValueExW(hk, L"ping", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS, "RegSetValueExW");
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "reg notify worker finished");
    CHECK(ctx.res == (NTSTATUS)0xC0000005, "NtNotifyChangeKey post-block expected 0xC0000005 got 0x%08lx", (unsigned long)ctx.res);

    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    VirtualFree(page, 0, MEM_RELEASE);
    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

/* ---- 4. SIB-H15P6-9: DequeueUmsCompletionListItems post-block *item_out write ---- */
typedef BOOL (WINAPI *pCreateUmsCL_t)(void **);
typedef BOOL (WINAPI *pDeleteUmsCL_t)(void *);
typedef BOOL (WINAPI *pGetUmsCLEv_t)(void *, HANDLE *);
typedef BOOL (WINAPI *pDequeueUms_t)(void *, DWORD, void **);

struct ums_pb_ctx {
    pDequeueUms_t fn;
    void *list;
    HANDLE ready_ev;
    void **item_out;
    BOOL res;
    DWORD gle;
};

static DWORD WINAPI ums_pb_worker(void *arg)
{
    struct ums_pb_ctx *c = (struct ums_pb_ctx *)arg;
    SetEvent(c->ready_ev);
    SetLastError(0);
    c->res = c->fn(c->list, 2000, c->item_out);
    c->gle = GetLastError();
    return 0;
}

static void test_ums_postblock(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pCreateUmsCL_t pCreate = (pCreateUmsCL_t)GetProcAddress(k32, "CreateUmsCompletionList");
    pDeleteUmsCL_t pDelete = (pDeleteUmsCL_t)GetProcAddress(k32, "DeleteUmsCompletionList");
    pGetUmsCLEv_t pGetEv = (pGetUmsCLEv_t)GetProcAddress(k32, "GetUmsCompletionListEvent");
    pDequeueUms_t pDeq = (pDequeueUms_t)GetProcAddress(k32, "DequeueUmsCompletionListItems");
    if (!pCreate || !pDelete || !pGetEv || !pDeq) return;

    void *list = NULL;
    HANDLE ev = NULL;
    CHECK(pCreate(&list) && list != NULL, "CreateUmsCompletionList");
    CHECK(pGetEv(list, &ev) && ev != NULL, "GetUmsCompletionListEvent");
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!list || !ev || !page) return;

    struct ums_pb_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = pDeq;
    ctx.list = list;
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.item_out = (void **)page;

    HANDLE th = CreateThread(NULL, 0, ums_pb_worker, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 2000);
    Sleep(20);
    DWORD oldp = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO ums item_out");
    SetEvent(ev);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ums worker finished");
    CHECK(ctx.res == FALSE && ctx.gle == ERROR_NOACCESS,
          "DequeueUmsCompletionListItems expected FALSE/ERROR_NOACCESS got res=%d gle=%lu", (int)ctx.res, (unsigned long)ctx.gle);

    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    VirtualFree(page, 0, MEM_RELEASE);
    pDelete(list);
}

/* ---- 5. SIB-H15P6-15: tt::com_outer_slot_ok rejects readable non-exec vtable slots ---- */
static const GUID MY_CLSID_SystemClock = { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MY_IID_IReferenceClock = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MY_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    void *vtbl[3];
} FakeUnkVtbl;

typedef struct {
    FakeUnkVtbl *lpVtbl;
} FakeUnk;

static ULONG WINAPI fake_outer_addref(IUnknown *self) { (void)self; return 2; }

static void test_com_outer_nx(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc NX page");
    if (!nx_page) { CoUninitialize(); return; }
    nx_page[0] = 0xC3; /* ret in non-executable PAGE_READWRITE memory */

    FakeUnkVtbl vtbl;
    vtbl.vtbl[0] = nx_page;
    vtbl.vtbl[1] = nx_page;
    vtbl.vtbl[2] = nx_page;
    FakeUnk outer;
    outer.lpVtbl = &vtbl;

    IUnknown *inner = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_SystemClock, (IUnknown *)&outer, CLSCTX_INPROC_SERVER, &MY_IID_IUnknown, (void **)&inner);
    CHECK(SUCCEEDED(hr) && inner != NULL, "CoCreateInstance aggregated SystemClock hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && inner) {
        /* 1. AggCom::qi checks com_outer_slot_ok(outer_, 1) before delegating AddRef: NX slot must fail with E_FAIL */
        IUnknown *clk = (IUnknown *)(ULONG_PTR)0xDEADBEEF;
        hr = inner->lpVtbl->QueryInterface(inner, &MY_IID_IReferenceClock, (void **)&clk);
        CHECK(hr == E_FAIL && clk == NULL, "inner->QI with NX outer AddRef expected E_FAIL got hr=0x%08lx clk=%p", (unsigned long)hr, clk);

        /* 2. With valid AddRef slot, acquire clk, then swap all 3 slots to NX and verify delegated QI/AddRef/Release reject NX */
        vtbl.vtbl[1] = (void *)fake_outer_addref;
        hr = inner->lpVtbl->QueryInterface(inner, &MY_IID_IReferenceClock, (void **)&clk);
        CHECK(SUCCEEDED(hr) && clk != NULL, "inner->QI(IReferenceClock) with valid AddRef hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && clk) {
            vtbl.vtbl[0] = nx_page;
            vtbl.vtbl[1] = nx_page;
            vtbl.vtbl[2] = nx_page;
            ULONG r1 = clk->lpVtbl->AddRef(clk);
            ULONG r2 = clk->lpVtbl->Release(clk);
            void *qout = (void *)(ULONG_PTR)0xDEADBEEF;
            HRESULT qhr = clk->lpVtbl->QueryInterface(clk, &MY_IID_IUnknown, &qout);
            CHECK(r1 == 0 && r2 == 0, "outer AddRef/Release rejected NX (got %lu/%lu)", (unsigned long)r1, (unsigned long)r2);
            CHECK(qhr == E_FAIL && qout == NULL, "outer QI rejected NX (hr=0x%08lx out=%p)", (unsigned long)qhr, qout);
        }
        inner->lpVtbl->Release(inner);
    }
    VirtualFree(nx_page, 0, MEM_RELEASE);
    CoUninitialize();
}

/* ---- 6. SIB-H15-17: DestroyIcon / DestroyCursor prunes win32u w32_icon_meta & w32_icon_param ---- */
typedef ULONG_PTR (WINAPI *pNtUserCallOneParam_t)(ULONG_PTR, ULONG);
typedef ULONG_PTR (WINAPI *pNtUserCallTwoParam_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef BOOL (WINAPI *pNtUserSetCursorIconData_t)(HANDLE, MY_UNICODE_STRING *, MY_UNICODE_STRING *, void *);
typedef HANDLE (WINAPI *pNtUserFindExistingCursorIcon_t)(MY_UNICODE_STRING *, MY_UNICODE_STRING *, void *);

struct my_free_icon_params {
    uint64_t callback;
    uint64_t param;
};
struct my_cursoricon_desc {
    UINT flags, num_steps, num_frames, delay;
    void *frames;
    DWORD *frame_seq;
    DWORD *frame_rates;
    HANDLE rsrc;
};

static HICON make_dummy_icon(void)
{
    BYTE and_bits[32], xor_bits[32];
    memset(and_bits, 0, sizeof(and_bits));
    memset(xor_bits, 0xFF, sizeof(xor_bits));
    return CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
}

static void test_icon_aba(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL, "LoadLibrary(win32u.dll)");
    if (!w32u) return;
    pNtUserCallOneParam_t pOne = (pNtUserCallOneParam_t)GetProcAddress(w32u, "NtUserCallOneParam");
    pNtUserCallTwoParam_t pTwo = (pNtUserCallTwoParam_t)GetProcAddress(w32u, "NtUserCallTwoParam");
    pNtUserSetCursorIconData_t pSetData = (pNtUserSetCursorIconData_t)GetProcAddress(w32u, "NtUserSetCursorIconData");
    pNtUserFindExistingCursorIcon_t pFind = (pNtUserFindExistingCursorIcon_t)GetProcAddress(w32u, "NtUserFindExistingCursorIcon");
    CHECK(pOne && pTwo && pSetData && pFind, "win32u icon exports");
    if (!pOne || !pTwo || !pSetData || !pFind) return;

    HICON h1 = make_dummy_icon();
    CHECK(h1 != NULL, "CreateIcon h1");
    if (!h1) return;

    struct my_free_icon_params fp = { 0, 0xCAFE1234u };
    pTwo((ULONG_PTR)h1, (ULONG_PTR)&fp, 5 /* SetIconParam */);
    CHECK(pOne((ULONG_PTR)h1, 3 /* GetIconParam */) == (ULONG_PTR)0xCAFE1234u, "GetIconParam set on h1");

    WCHAR mod_buf[] = L"h15_aba_mod";
    WCHAR res_buf[] = L"h15_aba_res";
    MY_UNICODE_STRING mod_us = { (USHORT)(wcslen(mod_buf) * 2), (USHORT)((wcslen(mod_buf) + 1) * 2), mod_buf };
    MY_UNICODE_STRING res_us = { (USHORT)(wcslen(res_buf) * 2), (USHORT)((wcslen(res_buf) + 1) * 2), res_buf };
    HANDLE sentinel = (HANDLE)(ULONG_PTR)0x13572468u;
    struct my_cursoricon_desc desc;
    memset(&desc, 0, sizeof(desc));
    desc.rsrc = sentinel;
    CHECK(pSetData(h1, &mod_us, &res_us, &desc), "NtUserSetCursorIconData on h1");
    CHECK(pFind(&mod_us, &res_us, sentinel) == h1, "NtUserFindExistingCursorIcon finds h1");

    CHECK(DestroyIcon(h1), "DestroyIcon h1");

    HICON h2 = make_dummy_icon();
    CHECK(h2 != NULL, "CreateIcon h2");
    /* LIFO slot reuse returns the same HICON value; win32u maps must have been pruned on DestroyIcon */
    CHECK(pOne((ULONG_PTR)h2, 3 /* GetIconParam */) == 0,
          "stale w32_icon_param leaked across DestroyIcon (h1=%p h2=%p got=0x%lx)",
          h1, h2, (unsigned long)pOne((ULONG_PTR)h2, 3));
    CHECK(pFind(&mod_us, &res_us, sentinel) == NULL,
          "stale w32_icon_meta leaked across DestroyIcon (h1=%p h2=%p)", h1, h2);
    if (h2) DestroyIcon(h2);
}

/* ---- 7. SIB-H15P4-11: WM_DEVICECHANGE volume notifications on non-LAA i386 ---- */
struct dev_log {
    int arrivals;
    DWORD mask;
    int lparam_bad;
};

static LRESULT CALLBACK dev_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    struct dev_log *l = (struct dev_log *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_DEVICECHANGE && l && wp == DBT_DEVICEARRIVAL && lp) {
        const DEV_BROADCAST_HDR *hdr = (const DEV_BROADCAST_HDR *)lp;
        if (hdr->dbch_devicetype == DBT_DEVTYP_VOLUME) {
            const DEV_BROADCAST_VOLUME *v = (const DEV_BROADCAST_VOLUME *)lp;
            l->arrivals++;
            l->mask = v->dbcv_unitmask;
#ifndef _WIN64
            if ((uintptr_t)lp > 0x7FFEFFFFu) l->lparam_bad++;
#endif
        }
        return TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static BOOL write_ascii_file(const WCHAR *path, const char *txt)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(txt);
    BOOL ok = WriteFile(f, txt, len, &wr, NULL) && wr == len;
    CloseHandle(f);
    return ok;
}

static void test_devenum_nonlaa(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *pTestMount_t)(const char *);
    pTestMount_t pTestMount = u32 ? (pTestMount_t)GetProcAddress(u32, "TitaniaDevNotifyTestMount") : NULL;
    CHECK(pTestMount != NULL, "TitaniaDevNotifyTestMount available under TITANIA_TEST_HOOKS=1");
    if (!pTestMount) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dev_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15DevChangeCls";
    RegisterClassW(&wc);

    struct dev_log log;
    memset(&log, 0, sizeof(log));
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H15Dev", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (!hw) return;
    SetWindowLongPtrW(hw, GWLP_USERDATA, (LONG_PTR)&log);

    WCHAR mi_w[MAX_PATH];
    char mi_unix[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    snprintf(mi_unix, sizeof(mi_unix), "/tmp/h15_mi_%lu.txt", (unsigned long)pid);
    swprintf(mi_w, MAX_PATH, L"Z:\\tmp\\h15_mi_%lu.txt", (unsigned long)pid);

    CHECK(pTestMount(NULL), "reset mount baseline");
    CHECK(write_ascii_file(mi_w, "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"), "write baseline");
    CHECK(pTestMount(mi_unix), "load baseline");

    CHECK(write_ascii_file(mi_w,
        "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
        "99 20 8:17 / /tmp/tt_h15_usb rw,relatime - vfat /dev/sdb1 rw\n"), "write arrival");
    CHECK(pTestMount(mi_unix), "trigger arrival");

    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);

    CHECK(log.arrivals >= 1 && log.mask != 0,
          "WM_DEVICECHANGE DBT_DEVICEARRIVAL delivered (arrivals=%d mask=0x%lx)", log.arrivals, (unsigned long)log.mask);
    CHECK(log.lparam_bad == 0, "WM_DEVICECHANGE lParam <= 0x7FFEFFFF on non-LAA i386 (bad=%d)", log.lparam_bad);

    pTestMount(NULL);
    DeleteFileW(mi_w);
    DestroyWindow(hw);
}

/* ---- 8. H15O-28: RtlTraceDatabaseAdd / Find post-callback *out_block fault safety ---- */
typedef ULONG (WINAPI *pTraceHash_t)(ULONG, void **);
typedef void *(WINAPI *pRtlTraceDbCreate_t)(ULONG, SIZE_T, ULONG, ULONG, pTraceHash_t);
typedef BOOLEAN (WINAPI *pRtlTraceDbDestroy_t)(void *);
typedef BOOLEAN (WINAPI *pRtlTraceDbAdd_t)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *pRtlTraceDbFind_t)(void *, ULONG, void **, void **);

static void *g_trace_out_page = NULL;
static volatile int g_trace_protect_in_cb = 0;

static ULONG WINAPI test_trace_hash_cb(ULONG count, void **trace)
{
    if (g_trace_protect_in_cb && g_trace_out_page) {
        DWORD oldp = 0;
        VirtualProtect(g_trace_out_page, 4096, PAGE_READONLY, &oldp);
    }
    ULONG h = count;
    for (ULONG i = 0; i < count; i++) h = h * 31u + (ULONG)(ULONG_PTR)trace[i];
    return h;
}

static void test_trace_cb_postwrite(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlTraceDbCreate_t pCreate = (pRtlTraceDbCreate_t)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    pRtlTraceDbDestroy_t pDestroy = (pRtlTraceDbDestroy_t)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    pRtlTraceDbAdd_t pAdd = (pRtlTraceDbAdd_t)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    pRtlTraceDbFind_t pFind = (pRtlTraceDbFind_t)GetProcAddress(nt, "RtlTraceDatabaseFind");
    CHECK(pCreate && pDestroy && pAdd && pFind, "RtlTraceDatabase* exports");
    if (!pCreate || !pDestroy || !pAdd || !pFind) return;

    g_trace_out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *db = pCreate(16, 0, 0, 0, test_trace_hash_cb);
    CHECK(g_trace_out_page != NULL && db != NULL, "RtlTraceDatabaseCreate");
    if (!g_trace_out_page || !db) return;

    void *tr[2] = { (void *)(ULONG_PTR)0x1001, (void *)(ULONG_PTR)0x2002 };
    void **out_blk = (void **)g_trace_out_page;
    DWORD oldp = 0;

    /* New block path: callback marks out_block PAGE_READONLY before *out_block write */
    g_trace_protect_in_cb = 1;
    BOOLEAN r1 = pAdd(db, 2, tr, out_blk);
    CHECK(r1 == FALSE, "RtlTraceDatabaseAdd (new) returns FALSE when callback makes out_block RO");

    /* Existing block hit path */
    VirtualProtect(g_trace_out_page, 4096, PAGE_READWRITE, &oldp);
    g_trace_protect_in_cb = 1;
    BOOLEAN r2 = pAdd(db, 2, tr, out_blk);
    CHECK(r2 == FALSE, "RtlTraceDatabaseAdd (existing) returns FALSE when callback makes out_block RO");

    /* Find path */
    VirtualProtect(g_trace_out_page, 4096, PAGE_READWRITE, &oldp);
    g_trace_protect_in_cb = 1;
    BOOLEAN r3 = pFind(db, 2, tr, out_blk);
    CHECK(r3 == FALSE, "RtlTraceDatabaseFind returns FALSE when callback makes out_block RO");

    /* Normal Find succeeds */
    VirtualProtect(g_trace_out_page, 4096, PAGE_READWRITE, &oldp);
    g_trace_protect_in_cb = 0;
    *out_blk = NULL;
    BOOLEAN r4 = pFind(db, 2, tr, out_blk);
    CHECK(r4 == TRUE && *out_blk != NULL, "RtlTraceDatabaseFind succeeds normally");

    pDestroy(db);
    VirtualFree(g_trace_out_page, 0, MEM_RELEASE);
    g_trace_out_page = NULL;
}

/* ---- 9. H15N-13: CredEncryptAndMarshalBinaryBlob DPAPI + CredUnmarshalCredentialW ---- */
typedef BOOL (WINAPI *pCredEncMarshal_t)(const BYTE *, DWORD, WCHAR **);
typedef BOOL (WINAPI *pCredIsMarshaledW_t)(LPCWSTR);
typedef BOOL (WINAPI *pCredUnmarshalW_t)(LPCWSTR, CRED_MARSHAL_TYPE *, PVOID *);
typedef void (WINAPI *pCredFree_t)(PVOID);

static void test_cred_marshal_blob(void)
{
    HMODULE sh = LoadLibraryA("sechost.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE cr = LoadLibraryA("crypt32.dll");
    pCredEncMarshal_t pEnc = sh ? (pCredEncMarshal_t)GetProcAddress(sh, "CredEncryptAndMarshalBinaryBlob") : NULL;
    if (!pEnc && adv) pEnc = (pCredEncMarshal_t)GetProcAddress(adv, "CredEncryptAndMarshalBinaryBlob");
    pCredIsMarshaledW_t pIsM = adv ? (pCredIsMarshaledW_t)GetProcAddress(adv, "CredIsMarshaledCredentialW") : NULL;
    pCredUnmarshalW_t pUnm = adv ? (pCredUnmarshalW_t)GetProcAddress(adv, "CredUnmarshalCredentialW") : NULL;
    pCredFree_t pFree = adv ? (pCredFree_t)GetProcAddress(adv, "CredFree") : NULL;
    typedef BOOL (WINAPI *pUnprot_t)(DATA_BLOB *, LPWSTR *, DATA_BLOB *, PVOID, void *, DWORD, DATA_BLOB *);
    pUnprot_t pUnprot = cr ? (pUnprot_t)GetProcAddress(cr, "CryptUnprotectData") : NULL;
    CHECK(pEnc && pIsM && pUnm && pFree && pUnprot, "cred/dpapi exports");
    if (!pEnc || !pIsM || !pUnm || !pFree || !pUnprot) return;

    const BYTE secret[] = "H15N-13-DPAPI-Binary-Blob-Secret!";
    WCHAR *marshaled = NULL;
    CHECK(pEnc(secret, (DWORD)sizeof(secret), &marshaled) && marshaled != NULL, "CredEncryptAndMarshalBinaryBlob");
    if (!marshaled) return;

    CHECK(pIsM(marshaled) == TRUE, "CredIsMarshaledCredentialW recognizes CredEncryptAndMarshalBinaryBlob output");

    CRED_MARSHAL_TYPE mtype = 0;
    void *unm_ptr = NULL;
    CHECK(pUnm(marshaled, &mtype, &unm_ptr) && unm_ptr != NULL && mtype == 3 /* BinaryBlobCredential */,
          "CredUnmarshalCredentialW succeeds with BinaryBlobCredential (type=%d)", (int)mtype);
    if (unm_ptr && mtype == 3) {
        struct { DWORD cbBlob; BYTE *pbBlob; } *bi = (void *)unm_ptr;
        CHECK(bi->cbBlob > sizeof(secret) && bi->pbBlob != NULL, "sealed blob larger than plaintext (%lu)", (unsigned long)bi->cbBlob);
        /* Decrypt via CryptUnprotectData and verify exact round-trip */
        DATA_BLOB in_b = { bi->cbBlob, bi->pbBlob };
        DATA_BLOB out_b = { 0, NULL };
        CHECK(pUnprot(&in_b, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_b),
              "CryptUnprotectData decrypts unmarshaled blob");
        CHECK(out_b.cbData == sizeof(secret) && out_b.pbData && memcmp(out_b.pbData, secret, sizeof(secret)) == 0,
              "decrypted blob matches original secret (len=%lu)", (unsigned long)out_b.cbData);
        if (out_b.pbData) LocalFree(out_b.pbData);
        pFree(unm_ptr);
    }
    pFree(marshaled);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "iocp_race") == 0) test_iocp_race();
    if (!only || strcmp(only, "iocp_postblock") == 0) test_iocp_postblock();
    if (!only || strcmp(only, "reg_notify_postblock") == 0) test_reg_notify_postblock();
    if (!only || strcmp(only, "ums_postblock") == 0) test_ums_postblock();
    if (!only || strcmp(only, "com_outer_nx") == 0) test_com_outer_nx();
    if (!only || strcmp(only, "icon_aba") == 0) test_icon_aba();
    if (!only || strcmp(only, "devenum_nonlaa") == 0) test_devenum_nonlaa();
    if (!only || strcmp(only, "trace_cb_postwrite") == 0) test_trace_cb_postwrite();
    if (!only || strcmp(only, "cred_marshal_blob") == 0) test_cred_marshal_blob();

    if (g_fails == 0) {
        printf("TEST_H15_IOCP_HDR_1440 OK\n");
        return 0;
    }
    printf("TEST_H15_IOCP_HDR_1440 FAILED (%d)\n", g_fails);
    return 1;
}
