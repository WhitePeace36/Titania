/*
 * Regression test for Bug Hunt 37 P1 DosDevices + LoaderAPI + NDR batch:
 *   1. H37-CONT-02: DefineDosDevice seqlock stat snapshot + pthread_rwlock_t + off-lock
 *      persistence under concurrent multi-threaded readers & writer (zero deadlocks,
 *      zero stale-read corruption, zero CRT errno clobber).
 *   2. H37-CIO-02: O_NONBLOCK + fstat S_ISREG on <prefix>/.tt_dosdevices{,.lock} (FIFO
 *      planted at both paths must never deadlock DefineDosDevice/QueryDosDevice/path lookup)
 *      and clean unlink + parent-dir fsync on last-device removal.
 *   3. H37-AV-04: QueryFullProcessImageNameW/A probes raw *size (PAGE_NOACCESS -> ERROR_NOACCESS),
 *      rejects read-only size without clobbering buf (while preserving ERROR_INSUFFICIENT_BUFFER
 *      when cap is too small), and rejects RW->RO/NOACCESS page-straddling buf without partial clobber.
 *   4. H37-AV-05: NDR client_call (FreeBuffer unwind with populated c.checks) and server_call
 *      (GetBuffer unwind with populated c.full) unwind cleanly via longjmp with zero leaked
 *      channel refs or UnwindUndo corruption across repeated iterations.
 */
#define COBJMACROS
#define USE_STUBLESS_PROXY
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <rpcproxy.h>
#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ============================================================================
 * 1 & 2. H37-CONT-02 + H37-CIO-02: DosDevices concurrency & FIFO resilience
 * ============================================================================ */

typedef struct {
    WCHAR dev[4];
    WCHAR probe[32];
    DWORD bit;
    volatile LONG *stop;
    volatile LONG ok_iters;
    volatile LONG err_count;
} DosReaderCtx;

static DWORD WINAPI dos_reader_thread(LPVOID arg)
{
    DosReaderCtx *ctx = (DosReaderCtx *)arg;
    WCHAR qbuf[512];
    for (int i = 0; i < 1500; i++) {
        DWORD attrs = GetFileAttributesW(ctx->probe);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            InterlockedIncrement(&ctx->err_count);
            break;
        }
        DWORD qn = QueryDosDeviceW(ctx->dev, qbuf, 512);
        if (qn == 0) {
            InterlockedIncrement(&ctx->err_count);
            break;
        }
        if ((GetLogicalDrives() & ctx->bit) == 0) {
            InterlockedIncrement(&ctx->err_count);
            break;
        }
        InterlockedIncrement(&ctx->ok_iters);
    }
    return 0;
}

static DWORD WINAPI dos_writer_thread(LPVOID arg)
{
    volatile LONG *err = (volatile LONG *)arg;
    for (int i = 0; i < 40; i++) {
        if (!DefineDosDeviceW(0, L"TITANIA_H37_CONC_DEV", L"C:\\Windows")) {
            InterlockedIncrement(err);
            break;
        }
        if (!DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"TITANIA_H37_CONC_DEV", NULL)) {
            InterlockedIncrement(err);
            break;
        }
    }
    return 0;
}

static void test_h37_cont02_dosdev(void)
{
    WCHAR letter = 0;
    DWORD initial_mask = GetLogicalDrives();
    for (WCHAR c = L'W'; c >= L'M'; c--) {
        if (initial_mask & (1u << (c - L'A'))) continue;
        WCHAR d[4] = { c, L':', 0 }, qb[64];
        if (!QueryDosDeviceW(d, qb, 64)) { letter = c; break; }
    }
    CHECK(letter != 0, "no free drive letter");
    if (!letter) return;

    WCHAR tmp_root[MAX_PATH] = { 0 }, dir[MAX_PATH], probe[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(tn > 0 && tn < MAX_PATH - 40, "GetTempPathW");
    if (!tn) return;
    if (tmp_root[tn - 1] == L'\\') _snwprintf(dir, MAX_PATH, L"%lstt_h37_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    else _snwprintf(dir, MAX_PATH, L"%ls\\tt_h37_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW gle=%lu", (unsigned long)GetLastError());

    _snwprintf(probe, MAX_PATH, L"%ls\\h37_probe.txt", dir);
    HANDLE hf = CreateFileW(probe, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW probe gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "H37-OK", 6, &nw, NULL);
        CloseHandle(hf);
    }

    WCHAR dev[4] = { letter, L':', 0 };
    WCHAR drive_probe[32];
    _snwprintf(drive_probe, 32, L"%lc:\\h37_probe.txt", letter);
    DWORD bit = 1u << (letter - L'A');

    errno = 0;
    CHECK(DefineDosDeviceW(0, dev, dir) && errno == 0, "DefineDosDeviceW(%ls) gle=%lu errno=%d", dev, (unsigned long)GetLastError(), errno);
    CHECK((GetLogicalDrives() & bit) != 0, "GetLogicalDrives missing %lc:", letter);
    CHECK(GetFileAttributesW(drive_probe) != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW(%ls) gle=%lu", drive_probe, (unsigned long)GetLastError());

    /* Concurrent readers + writer exercising rwlock, seqlock snap, and off-lock atomic save */
    volatile LONG stop = 0, werr = 0;
    DosReaderCtx rctx[6];
    HANDLE th[7];
    memset(th, 0, sizeof th);
    for (int i = 0; i < 6; i++) {
        memset(&rctx[i], 0, sizeof rctx[i]);
        wcscpy(rctx[i].dev, dev);
        wcscpy(rctx[i].probe, drive_probe);
        rctx[i].bit = bit;
        rctx[i].stop = &stop;
        th[i] = CreateThread(NULL, 0, dos_reader_thread, &rctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread reader %d", i);
    }
    th[6] = CreateThread(NULL, 0, dos_writer_thread, (LPVOID)&werr, 0, NULL);
    CHECK(th[6] != NULL, "CreateThread writer");

    DWORD wr = WaitForMultipleObjects(7, th, TRUE, 20000);
    CHECK(wr == WAIT_OBJECT_0, "concurrent dosdev threads wait=%lu", (unsigned long)wr);
    for (int i = 0; i < 7; i++) if (th[i]) CloseHandle(th[i]);

    CHECK(werr == 0, "writer errors=%ld", (long)werr);
    for (int i = 0; i < 6; i++) {
        CHECK(rctx[i].err_count == 0 && rctx[i].ok_iters == 1500,
              "reader %d ok=%ld err=%ld", i, (long)rctx[i].ok_iters, (long)rctx[i].err_count);
    }

    /* Remove last device -> unlinks .tt_dosdevices + syncs parent dir */
    errno = 0;
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL) && errno == 0,
          "DefineDosDeviceW remove %ls gle=%lu errno=%d", dev, (unsigned long)GetLastError(), errno);
    CHECK((GetLogicalDrives() & bit) == 0, "GetLogicalDrives still has %lc: after remove", letter);
    WCHAR qbuf[128];
    SetLastError(0);
    CHECK(QueryDosDeviceW(dev, qbuf, 128) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "QueryDosDeviceW after remove gle=%lu", (unsigned long)GetLastError());

    DeleteFileW(probe);
    RemoveDirectoryW(dir);
}

static void test_h37_cio02_fifo(void)
{
    /* Prefix has FIFOs pre-planted at .tt_dosdevices and .tt_dosdevices.lock: none of these may block. */
    DWORD mask = GetLogicalDrives();
    CHECK((mask & (1u << ('C' - 'A'))) != 0, "fifo: GetLogicalDrives missing C: 0x%lx", (unsigned long)mask);
    WCHAR qbuf[256] = { 0 };
    (void)QueryDosDeviceW(L"W:", qbuf, 256);
    CHECK(GetFileAttributesW(L"C:\\Windows") != INVALID_FILE_ATTRIBUTES, "fifo: C:\\Windows lookup failed");
    CHECK(DefineDosDeviceW(0, L"TITANIA_H37_FIFO_DEV", L"C:\\Windows"),
          "fifo: DefineDosDeviceW add failed gle=%lu", (unsigned long)GetLastError());
    CHECK(QueryDosDeviceW(L"TITANIA_H37_FIFO_DEV", qbuf, 256) > 0 && _wcsicmp(qbuf, L"\\??\\C:\\Windows") == 0,
          "fifo: QueryDosDeviceW got '%ls'", qbuf);
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"TITANIA_H37_FIFO_DEV", NULL),
          "fifo: DefineDosDeviceW remove failed gle=%lu", (unsigned long)GetLastError());
}

/* ============================================================================
 * 3. H37-AV-04: QueryFullProcessImageNameW/A *size & page-straddling buf probes
 * ============================================================================ */

static void test_h37_av04_qfpn(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T page = si.dwPageSize ? si.dwPageSize : 4096;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 2 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages");
    if (!mem) return;

    BYTE *p0 = mem;
    BYTE *p1 = mem + page;
    DWORD oldp = 0;

    /* 3a. Normal W and A baseline */
    WCHAR wbuf[512];
    char abuf[512];
    DWORD wsz = 512, asz = 512;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &wsz) && wsz > 4 && wbuf[1] == L':',
          "QFPINW normal wsz=%lu gle=%lu", (unsigned long)wsz, (unsigned long)GetLastError());
    CHECK(QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, &asz) && asz > 4 && abuf[1] == ':',
          "QFPINA normal asz=%lu gle=%lu", (unsigned long)asz, (unsigned long)GetLastError());

    /* 3b. PAGE_NOACCESS size pointer -> ERROR_NOACCESS, no crash */
    CHECK(VirtualProtect(p1, page, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, (DWORD *)p1) && GetLastError() == ERROR_NOACCESS,
          "QFPINW NOACCESS size gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, (DWORD *)p1) && GetLastError() == ERROR_NOACCESS,
          "QFPINA NOACCESS size gle=%lu", (unsigned long)GetLastError());

    /* 3c. PAGE_READONLY size pointer with large cap -> ERROR_NOACCESS, buf NOT clobbered */
    CHECK(VirtualProtect(p1, page, PAGE_READWRITE, &oldp), "VirtualProtect RW");
    *(DWORD *)p1 = 512;
    CHECK(VirtualProtect(p1, page, PAGE_READONLY, &oldp), "VirtualProtect RO");

    memset(wbuf, 0x5A, sizeof wbuf);
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, (DWORD *)p1) && GetLastError() == ERROR_NOACCESS,
          "QFPINW RO size large gle=%lu", (unsigned long)GetLastError());
    {
        int clean = 1;
        for (size_t i = 0; i < sizeof wbuf; i++) if (((const BYTE *)wbuf)[i] != 0x5A) { clean = 0; break; }
        CHECK(clean, "QFPINW clobbered buf despite read-only size pointer");
    }

    memset(abuf, 0x5A, sizeof abuf);
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, (DWORD *)p1) && GetLastError() == ERROR_NOACCESS,
          "QFPINA RO size large gle=%lu", (unsigned long)GetLastError());
    {
        int clean = 1;
        for (size_t i = 0; i < sizeof abuf; i++) if (((const BYTE *)abuf)[i] != 0x5A) { clean = 0; break; }
        CHECK(clean, "QFPINA clobbered buf despite read-only size pointer");
    }

    /* 3d. PAGE_READONLY size pointer with tiny cap -> ERROR_INSUFFICIENT_BUFFER (no write needed) */
    CHECK(VirtualProtect(p1, page, PAGE_READWRITE, &oldp), "VirtualProtect RW 2");
    *(DWORD *)p1 = 4;
    CHECK(VirtualProtect(p1, page, PAGE_READONLY, &oldp), "VirtualProtect RO 2");
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, (DWORD *)p1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "QFPINW RO size tiny gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, (DWORD *)p1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "QFPINA RO size tiny gle=%lu", (unsigned long)GetLastError());

    /* 3e. Page-straddling buf (RW page 0 -> RO page 1, then RW -> NOACCESS) -> ERROR_NOACCESS, zero partial clobber */
    DWORD guard_prots[2] = { PAGE_READONLY, PAGE_NOACCESS };
    for (int k = 0; k < 2; k++) {
        CHECK(VirtualProtect(p1, page, guard_prots[k], &oldp), "VirtualProtect straddle %d", k);
        BYTE *straddle = p1 - 8;

        memset(straddle, 0xA5, 8);
        DWORD sz = 512;
        SetLastError(0);
        CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, (LPWSTR)straddle, &sz) &&
              GetLastError() == ERROR_NOACCESS && sz == 512,
              "QFPINW straddle(%d) gle=%lu sz=%lu", k, (unsigned long)GetLastError(), (unsigned long)sz);
        {
            int clean = 1;
            for (int i = 0; i < 8; i++) if (straddle[i] != 0xA5) { clean = 0; break; }
            CHECK(clean, "QFPINW partially clobbered RW page on straddle(%d)", k);
        }

        memset(straddle, 0xA5, 8);
        sz = 512;
        SetLastError(0);
        CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, (LPSTR)straddle, &sz) &&
              GetLastError() == ERROR_NOACCESS && sz == 512,
              "QFPINA straddle(%d) gle=%lu sz=%lu", k, (unsigned long)GetLastError(), (unsigned long)sz);
        {
            int clean = 1;
            for (int i = 0; i < 8; i++) if (straddle[i] != 0xA5) { clean = 0; break; }
            CHECK(clean, "QFPINA partially clobbered RW page on straddle(%d)", k);
        }
    }

    (void)p0;
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ============================================================================
 * 4. H37-AV-05: NDR client_call FreeBuffer & server_call GetBuffer longjmp unwind
 * ============================================================================ */

static const GUID IID_IH37Ndr = { 0x67371440, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
static const GUID CLSID_H37NdrPS = { 0x67371441, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };

typedef struct IH37Ndr IH37Ndr;
typedef struct IH37NdrVtbl {
    HRESULT (WINAPI *QueryInterface)(IH37Ndr *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IH37Ndr *);
    ULONG (WINAPI *Release)(IH37Ndr *);
    HRESULT (WINAPI *Fill)(IH37Ndr *, ULONG n, LONG *buf);
} IH37NdrVtbl;
struct IH37Ndr { const IH37NdrVtbl *lpVtbl; };

/* /Oicf TypeFormatString: offset 2 is FC_CARRAY of LONG with size_is(n) at frame offset sizeof(void*). */
static const unsigned char g_ndr_types[] = {
    0x00, 0x00,
    /* offset 2: FC_CARRAY, align 3, elem_size 4, corr (FC_TOP_LEVEL_CONFORMANCE|FC_ULONG, 0, sizeof(void*)), FC_LONG, FC_END */
    0x1b, 0x03, 0x04, 0x00,
    0x29, 0x00, (unsigned char)sizeof(void *), 0x00,
    0x08, 0x5b
};

/* /Oicf ProcFormatString for Fill(This, [in] ULONG n, [out, size_is(n)] LONG *buf) -> HRESULT.
 * OI_OBJECT | OI_FULL_PTR (0x05) exercises both c.checks (client unmarshal) and c.full (server dry-run). */
static const unsigned char g_ndr_proc[] = {
    0x33,                                       /* FC_AUTO_HANDLE */
    0x05,                                       /* OI_OBJECT | OI_FULL_PTR */
    0x03, 0x00,                                 /* procnum = 3 */
    (unsigned char)(3 * sizeof(void *)), 0x00,  /* stack size (This, n, buf) */
    0x00, 0x00, 0x00, 0x00,                     /* client/server buffer sizes */
    0x00,                                       /* oi2 */
    0x03,                                       /* nparams = 3 */
    /* Param 0: [in] ULONG n (P_IN | P_BASE = 0x0048) */
    0x48, 0x00, (unsigned char)(1 * sizeof(void *)), 0x00, 0x09, 0x00,
    /* Param 1: [out, size_is(n)] LONG *buf (P_OUT = 0x0010, type offset 2) */
    0x10, 0x00, (unsigned char)(2 * sizeof(void *)), 0x00, 0x02, 0x00,
    /* Param 2: [out, retval] HRESULT (P_OUT | P_RETURN | P_BASE = 0x0070, FC_LONG) */
    0x70, 0x00, (unsigned char)(3 * sizeof(void *)), 0x00, 0x08, 0x00,
};

static const unsigned short g_ndr_offsets[] = { 0, 0, 0, 0 };

static void *WINAPI h37_alloc(size_t n) { return CoTaskMemAlloc(n ? n : 1); }
static void WINAPI h37_free(void *p) { CoTaskMemFree(p); }

static MIDL_STUB_DESC g_ndr_stub_desc = {
    NULL, h37_alloc, h37_free, { NULL }, NULL, NULL, NULL, NULL,
    g_ndr_types, 1, 0x20000, 0, 0, NULL, 0, NULL, 0, 0, 0, 0
};

static MIDL_STUBLESS_PROXY_INFO g_ndr_proxy_info = {
    &g_ndr_stub_desc, g_ndr_proc, g_ndr_offsets, 0, 0, 0
};

static MIDL_SERVER_INFO g_ndr_server_info = {
    &g_ndr_stub_desc, NULL, g_ndr_proc, g_ndr_offsets, 0, 0, 0, 0
};

static CStdPSFactoryBuffer g_ndr_pfactory = { 0, 0, 0, 0 };
static ULONG (WINAPI *pNdrCStdStubBuffer_Release)(IRpcStubBuffer *, IPSFactoryBuffer *);
static ULONG WINAPI h37_stub_release(IRpcStubBuffer *This)
{
    return pNdrCStdStubBuffer_Release(This, (IPSFactoryBuffer *)&g_ndr_pfactory);
}

static PRPC_STUB_FUNCTION g_ndr_stub_table[1];
static CInterfaceStubVtbl g_ndr_stub_vtbl;
static struct {
    CInterfaceProxyHeader header;
    void *Vtbl[4];
} g_ndr_proxy_vtbl;
static const CInterfaceProxyVtbl *g_ndr_proxies[2];
static const CInterfaceStubVtbl *g_ndr_stubs[2];
static const PCInterfaceName g_ndr_names[] = { "IH37Ndr", NULL };

static int __stdcall h37_iid_lookup(const IID *iid, int *index)
{
    if (IsEqualIID(iid, &IID_IH37Ndr)) { *index = 0; return 1; }
    return 0;
}

static const ProxyFileInfo g_ndr_pfi = {
    (const PCInterfaceProxyVtblList *)g_ndr_proxies,
    (const PCInterfaceStubVtblList *)g_ndr_stubs,
    g_ndr_names,
    NULL,
    h37_iid_lookup,
    1,
    2,
    NULL,
    0,
    0,
    0
};
static const ProxyFileInfo *g_ndr_pfi_list[] = { &g_ndr_pfi, NULL };

/* Server object for server_call test */
typedef struct { IH37Ndr iface; LONG refs; } H37SrvObj;
static HRESULT WINAPI srv_qi(IH37Ndr *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IH37Ndr)) {
        *out = This; This->lpVtbl->AddRef(This); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI srv_addref(IH37Ndr *This) { return InterlockedIncrement(&((H37SrvObj *)This)->refs); }
static ULONG WINAPI srv_release(IH37Ndr *This) { return InterlockedDecrement(&((H37SrvObj *)This)->refs); }
static HRESULT WINAPI srv_fill(IH37Ndr *This, ULONG n, LONG *buf)
{
    (void)This;
    for (ULONG i = 0; i < n; i++) buf[i] = (LONG)(100 + i);
    return S_OK;
}
static const IH37NdrVtbl g_srv_vtbl = { srv_qi, srv_addref, srv_release, srv_fill };

/* Mock IRpcChannelBuffer that unwinds via longjmp on FreeBuffer (client) or GetBuffer (server) */
static jmp_buf g_ndr_jmp;
static volatile int g_ndr_free_calls;
static volatile int g_ndr_getbuf_calls;

typedef struct {
    IRpcChannelBuffer iface;
    LONG refs;
    int jump_on_free;
    int jump_on_getbuf;
} H37Chan;

static HRESULT WINAPI hch_qi(IRpcChannelBuffer *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRpcChannelBuffer)) {
        *out = This; IRpcChannelBuffer_AddRef(This); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hch_addref(IRpcChannelBuffer *This) { return InterlockedIncrement(&((H37Chan *)This)->refs); }
static ULONG WINAPI hch_release(IRpcChannelBuffer *This) { return InterlockedDecrement(&((H37Chan *)This)->refs); }
static HRESULT WINAPI hch_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, REFIID iid)
{
    H37Chan *c = (H37Chan *)This;
    (void)iid;
    if (c->jump_on_getbuf) {
        g_ndr_getbuf_calls++;
        longjmp(g_ndr_jmp, 2);
    }
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 16);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI hch_sendrecv(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *status)
{
    (void)This;
    *status = 0;
    /* Reply wire layout for Fill(4, buf): max_count=4, 4 LONGs (10,20,30,40), HRESULT S_OK (0) = 24 bytes */
    CoTaskMemFree(m->Buffer);
    DWORD *w = (DWORD *)CoTaskMemAlloc(24);
    if (!w) return E_OUTOFMEMORY;
    w[0] = 4;
    w[1] = 10; w[2] = 20; w[3] = 30; w[4] = 40;
    w[5] = 0; /* S_OK */
    m->Buffer = w;
    m->cbBuffer = 24;
    return S_OK;
}
static HRESULT WINAPI hch_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m)
{
    H37Chan *c = (H37Chan *)This;
    CoTaskMemFree(m->Buffer);
    m->Buffer = NULL;
    if (c->jump_on_free) {
        g_ndr_free_calls++;
        longjmp(g_ndr_jmp, 1);
    }
    return S_OK;
}
static HRESULT WINAPI hch_getdestctx(IRpcChannelBuffer *This, DWORD *ctx, void **pv)
{
    (void)This; *ctx = MSHCTX_LOCAL; if (pv) *pv = NULL; return S_OK;
}
static HRESULT WINAPI hch_isconnected(IRpcChannelBuffer *This) { (void)This; return S_OK; }

static IRpcChannelBufferVtbl g_hch_vtbl = {
    hch_qi, hch_addref, hch_release, hch_getbuf, hch_sendrecv, hch_freebuf, hch_getdestctx, hch_isconnected
};

static void test_h37_av05_ndr_unwind(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    typedef HRESULT (WINAPI *ndr_gco_fn)(REFCLSID, REFIID, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *);
    ndr_gco_fn pNdrDllGetClassObject = (ndr_gco_fn)(void *)GetProcAddress(rpc, "NdrDllGetClassObject");
    pNdrCStdStubBuffer_Release = (ULONG (WINAPI *)(IRpcStubBuffer *, IPSFactoryBuffer *))(void *)GetProcAddress(rpc, "NdrCStdStubBuffer_Release");
    void *pQI = (void *)GetProcAddress(rpc, "IUnknown_QueryInterface_Proxy");
    void *pAR = (void *)GetProcAddress(rpc, "IUnknown_AddRef_Proxy");
    void *pRel = (void *)GetProcAddress(rpc, "IUnknown_Release_Proxy");
    void *pStubCall2 = (void *)GetProcAddress(rpc, "NdrStubCall2");
    void *pStubQI = (void *)GetProcAddress(rpc, "CStdStubBuffer_QueryInterface");
    void *pStubAR = (void *)GetProcAddress(rpc, "CStdStubBuffer_AddRef");
    void *pStubConn = (void *)GetProcAddress(rpc, "CStdStubBuffer_Connect");
    void *pStubDisc = (void *)GetProcAddress(rpc, "CStdStubBuffer_Disconnect");
    void *pStubInv = (void *)GetProcAddress(rpc, "CStdStubBuffer_Invoke");
    void *pStubIsIID = (void *)GetProcAddress(rpc, "CStdStubBuffer_IsIIDSupported");
    void *pStubCnt = (void *)GetProcAddress(rpc, "CStdStubBuffer_CountRefs");
    void *pStubDbg = (void *)GetProcAddress(rpc, "CStdStubBuffer_DebugServerQueryInterface");
    void *pStubDbgRel = (void *)GetProcAddress(rpc, "CStdStubBuffer_DebugServerRelease");
    CHECK(pNdrDllGetClassObject && pNdrCStdStubBuffer_Release && pQI && pAR && pRel && pStubCall2 &&
          pStubQI && pStubAR && pStubConn && pStubDisc && pStubInv && pStubIsIID && pStubCnt,
          "rpcrt4 NDR exports missing");
    if (!pNdrDllGetClassObject || !pStubCall2) return;

    g_ndr_stub_table[0] = (PRPC_STUB_FUNCTION)pStubCall2;
    g_ndr_stub_vtbl.header.piid = &IID_IH37Ndr;
    g_ndr_stub_vtbl.header.pServerInfo = &g_ndr_server_info;
    g_ndr_stub_vtbl.header.DispatchTableCount = 4;
    g_ndr_stub_vtbl.header.pDispatchTable = &g_ndr_stub_table[-3];
    g_ndr_stub_vtbl.Vtbl.QueryInterface = (HRESULT (WINAPI *)(IRpcStubBuffer *, REFIID, void **))pStubQI;
    g_ndr_stub_vtbl.Vtbl.AddRef = (ULONG (WINAPI *)(IRpcStubBuffer *))pStubAR;
    g_ndr_stub_vtbl.Vtbl.Release = h37_stub_release;
    g_ndr_stub_vtbl.Vtbl.Connect = (HRESULT (WINAPI *)(IRpcStubBuffer *, IUnknown *))pStubConn;
    g_ndr_stub_vtbl.Vtbl.Disconnect = (void (WINAPI *)(IRpcStubBuffer *))pStubDisc;
    g_ndr_stub_vtbl.Vtbl.Invoke = (HRESULT (WINAPI *)(IRpcStubBuffer *, RPCOLEMESSAGE *, IRpcChannelBuffer *))pStubInv;
    g_ndr_stub_vtbl.Vtbl.IsIIDSupported = (IRpcStubBuffer *(WINAPI *)(IRpcStubBuffer *, REFIID))pStubIsIID;
    g_ndr_stub_vtbl.Vtbl.CountRefs = (ULONG (WINAPI *)(IRpcStubBuffer *))pStubCnt;
    g_ndr_stub_vtbl.Vtbl.DebugServerQueryInterface = (HRESULT (WINAPI *)(IRpcStubBuffer *, void **))pStubDbg;
    g_ndr_stub_vtbl.Vtbl.DebugServerRelease = (void (WINAPI *)(IRpcStubBuffer *, void *))pStubDbgRel;

    g_ndr_proxy_vtbl.header.pStublessProxyInfo = &g_ndr_proxy_info;
    g_ndr_proxy_vtbl.header.piid = &IID_IH37Ndr;
    g_ndr_proxy_vtbl.Vtbl[0] = pQI;
    g_ndr_proxy_vtbl.Vtbl[1] = pAR;
    g_ndr_proxy_vtbl.Vtbl[2] = pRel;
    g_ndr_proxy_vtbl.Vtbl[3] = (void *)(LONG_PTR)-1;

    g_ndr_proxies[0] = (const CInterfaceProxyVtbl *)&g_ndr_proxy_vtbl;
    g_ndr_proxies[1] = NULL;
    g_ndr_stubs[0] = &g_ndr_stub_vtbl;
    g_ndr_stubs[1] = NULL;

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = pNdrDllGetClassObject(&CLSID_H37NdrPS, &IID_IPSFactoryBuffer, (void **)&psf, g_ndr_pfi_list, &CLSID_H37NdrPS, &g_ndr_pfactory);
    CHECK(hr == S_OK && psf != NULL, "NdrDllGetClassObject hr=0x%lx", (unsigned long)hr);
    if (!psf) return;

    IRpcProxyBuffer *pb = NULL;
    IH37Ndr *proxy = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IH37Ndr, &pb, (void **)&proxy);
    CHECK(hr == S_OK && pb && proxy, "CreateProxy hr=0x%lx", (unsigned long)hr);
    if (!pb || !proxy) { IPSFactoryBuffer_Release(psf); return; }

    H37Chan chan = { { &g_hch_vtbl }, 1, 0, 0 };
    hr = IRpcProxyBuffer_Connect(pb, &chan.iface);
    CHECK(hr == S_OK, "Connect hr=0x%lx", (unsigned long)hr);
    LONG base_refs = chan.refs;

    /* 4a. Normal round-trip populates c.checks (FC_CARRAY conformance) and succeeds */
    LONG out[4] = { 0, 0, 0, 0 };
    hr = proxy->lpVtbl->Fill(proxy, 4, out);
    CHECK(hr == S_OK && out[0] == 10 && out[3] == 40 && chan.refs == base_refs,
          "NDR normal Fill hr=0x%lx out=[%ld,%ld] refs=%ld/%ld",
          (unsigned long)hr, (long)out[0], (long)out[3], (long)chan.refs, (long)base_refs);

    /* 4b. Unwind via longjmp inside chan->FreeBuffer (H37-AV-05: c.checks heap-boxed in Call) */
    chan.jump_on_free = 1;
    g_ndr_free_calls = 0;
    for (int iter = 0; iter < 100; iter++) {
        memset(out, 0, sizeof out);
        int jumped = setjmp(g_ndr_jmp);
        if (jumped == 0) {
            (void)proxy->lpVtbl->Fill(proxy, 4, out);
            CHECK(0, "iter %d: Fill unexpectedly returned without longjmp", iter);
            break;
        }
        CHECK(jumped == 1 && out[0] == 10 && out[3] == 40, "iter %d: jumped=%d out=%ld,%ld", iter, jumped, (long)out[0], (long)out[3]);
    }
    /* One normal call drains any i386 quiet-frame undo and verifies clean state */
    chan.jump_on_free = 0;
    memset(out, 0, sizeof out);
    hr = proxy->lpVtbl->Fill(proxy, 4, out);
    CHECK(hr == S_OK && out[0] == 10 && out[3] == 40 && g_ndr_free_calls == 100 && chan.refs == base_refs,
          "post-unwind client Fill hr=0x%lx free_calls=%d refs=%ld/%ld",
          (unsigned long)hr, g_ndr_free_calls, (long)chan.refs, (long)base_refs);

    /* 4c. Server-side unwind via longjmp inside chan->GetBuffer (sibling: c.full heap-boxed in Call) */
    H37SrvObj srv_obj = { { &g_srv_vtbl }, 1 };
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &IID_IH37Ndr, (IUnknown *)&srv_obj.iface, &stub);
    CHECK(hr == S_OK && stub != NULL, "CreateStub hr=0x%lx", (unsigned long)hr);
    if (stub) {
        H37Chan schan = { { &g_hch_vtbl }, 1, 0, 1 };
        DWORD *req_buf = (DWORD *)CoTaskMemAlloc(16);
        CHECK(req_buf != NULL && (((ULONG_PTR)req_buf) & 7) == 0, "aligned req_buf");
        g_ndr_getbuf_calls = 0;
        for (int iter = 0; iter < 50 && req_buf; iter++) {
            req_buf[0] = 4; /* [in] ULONG n = 4 (8-byte aligned for NDR) */
            req_buf[1] = 0;
            RPCOLEMESSAGE msg;
            memset(&msg, 0, sizeof msg);
            msg.dataRepresentation = 0x10;
            msg.iMethod = 3;
            msg.Buffer = req_buf;
            msg.cbBuffer = 4;
            int jumped = setjmp(g_ndr_jmp);
            if (jumped == 0) {
                (void)IRpcStubBuffer_Invoke(stub, &msg, &schan.iface);
                CHECK(0, "srv iter %d: Invoke unexpectedly returned without longjmp", iter);
                break;
            }
            CHECK(jumped == 2, "srv iter %d: jumped=%d", iter, jumped);
        }
        /* Normal server Invoke after unwinds */
        if (req_buf) {
            schan.jump_on_getbuf = 0;
            req_buf[0] = 4;
            req_buf[1] = 0;
            RPCOLEMESSAGE msg;
            memset(&msg, 0, sizeof msg);
            msg.dataRepresentation = 0x10;
            msg.iMethod = 3;
            msg.Buffer = req_buf;
            msg.cbBuffer = 4;
            hr = IRpcStubBuffer_Invoke(stub, &msg, &schan.iface);
            CHECK(hr == S_OK && msg.Buffer && msg.cbBuffer >= 24 && g_ndr_getbuf_calls == 50,
                  "post-unwind server Invoke hr=0x%lx cb=%lu calls=%d",
                  (unsigned long)hr, (unsigned long)msg.cbBuffer, g_ndr_getbuf_calls);
            if (msg.Buffer && msg.Buffer != req_buf) CoTaskMemFree(msg.Buffer);
            CoTaskMemFree(req_buf);
        }
        IRpcStubBuffer_Disconnect(stub);
        IRpcStubBuffer_Release(stub);
    }

    IRpcProxyBuffer_Disconnect(pb);
    proxy->lpVtbl->Release(proxy);
    IRpcProxyBuffer_Release(pb);
    IPSFactoryBuffer_Release(psf);
    CHECK(chan.refs == 1, "final chan refs=%ld (want 1)", (long)chan.refs);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "fifo")) {
        test_h37_cio02_fifo();
        if (fails) { printf("TEST_H37_P1_K32P3_LDAPI_1440 FIFO FAILED (%d)\n", fails); return 1; }
        printf("TEST_H37_P1_K32P3_LDAPI_1440 FIFO OK\n");
        return 0;
    }

    test_h37_cont02_dosdev();
    test_h37_av04_qfpn();
    test_h37_av05_ndr_unwind();

    if (fails) { printf("TEST_H37_P1_K32P3_LDAPI_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_H37_P1_K32P3_LDAPI_1440 OK\n");
    return 0;
}
