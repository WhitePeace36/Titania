/*
 * Focused regression tests for Bug Hunt 27 WSI/GFX/D3D/GDI/UI fixes (w1440-h27-wsi-gfx-ui):
 *   1. P1 #2: GdipCreateBitmapFromGdiDib copies pixels (no UAF after caller VirtualFrees bits).
 *   2. P0 + P1 #3: D3DKMT concurrent QueryResourceInfo/OpenResource2 vs CreateAllocation2 append
 *                  + post-commit tt_poke_copy rollback on fault.
 *   3. P1 #1 + P1 #4: tt::CtlRef<T> SEH unwind safety + dialog/edit/menu stack container unwinds.
 *   4. P2 #1 + P2 #2: ftsWordBreak 32-bit mul-overflow guard + removed caps in user32_xlate,
 *                     imm, user32_mag_desk_ime_ext, and DlgDirSelectExW.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H27_TEST 0xE0002701u

/* ---- Dual-arch real SEH unwind helper (RtlUnwindEx / RtlUnwind) ---- */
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

/* ============================================================================
 * 1. P1 #2: GdipCreateBitmapFromGdiDib copies pixels (no UAF after VirtualFree)
 * ============================================================================ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_START_IN;
typedef int (WINAPI *gp_startup_t)(ULONG_PTR *, const GP_START_IN *, void *);
typedef void (WINAPI *gp_shutdown_t)(ULONG_PTR);
typedef int (WINAPI *gp_from_dib_t)(const BITMAPINFO *, void *, void **);
typedef int (WINAPI *gp_get_px_t)(void *, INT, INT, DWORD *);
typedef int (WINAPI *gp_dispose_t)(void *);

static void test_gdip_from_gdi_dib_copy(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;
    gp_startup_t pStart = (gp_startup_t)GetProcAddress(gp, "GdiplusStartup");
    gp_shutdown_t pShut = (gp_shutdown_t)GetProcAddress(gp, "GdiplusShutdown");
    gp_from_dib_t pFromDib = (gp_from_dib_t)GetProcAddress(gp, "GdipCreateBitmapFromGdiDib");
    gp_get_px_t pGetPx = (gp_get_px_t)GetProcAddress(gp, "GdipBitmapGetPixel");
    gp_dispose_t pDispose = (gp_dispose_t)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(pStart && pShut && pFromDib && pGetPx && pDispose, "gdiplus exports missing");
    if (!pStart || !pShut || !pFromDib || !pGetPx || !pDispose) return;

    ULONG_PTR tok = 0;
    GP_START_IN si = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* 1a. Bottom-up 32bpp DIB: row 0 in memory is bottom row (y = 3), row 3 is top row (y = 0) */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 4;
    bi.bmiHeader.biHeight = 4; /* bottom-up */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    DWORD *bits = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bits != NULL, "VirtualAlloc DIB bits");
    if (bits) {
        for (int i = 0; i < 16; i++) bits[i] = 0x00112233u;
        bits[3 * 4 + 0] = 0x00AA5511u; /* top-left (y=0, x=0) in bottom-up DIB */
        bits[0 * 4 + 3] = 0x0022CC44u; /* bottom-right (y=3, x=3) in bottom-up DIB */

        void *bmp = NULL;
        int st = pFromDib(&bi, bits, &bmp);
        CHECK(st == 0 && bmp != NULL, "GdipCreateBitmapFromGdiDib bottom-up st=%d", st);
        /* Poison and unmap caller's DIB buffer immediately! */
        memset(bits, 0xEE, 4096);
        VirtualFree(bits, 0, MEM_RELEASE);
        if (bmp) {
            DWORD p00 = 0, p33 = 0;
            CHECK(pGetPx(bmp, 0, 0, &p00) == 0, "GetPixel(0,0)");
            CHECK(pGetPx(bmp, 3, 3, &p33) == 0, "GetPixel(3,3)");
            CHECK((p00 & 0x00FFFFFFu) == 0x00AA5511u, "top-left pixel 0x%08lx != 0x00AA5511", (unsigned long)p00);
            CHECK((p33 & 0x00FFFFFFu) == 0x0022CC44u, "bottom-right pixel 0x%08lx != 0x0022CC44", (unsigned long)p33);
            pDispose(bmp);
        }
    }

    /* 1b. Top-down 8bpp indexed DIB with custom palette, unmap bits before GetPixel */
    struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } bi8;
    memset(&bi8, 0, sizeof bi8);
    bi8.h.biSize = sizeof(BITMAPINFOHEADER);
    bi8.h.biWidth = 4;
    bi8.h.biHeight = -2; /* top-down */
    bi8.h.biPlanes = 1;
    bi8.h.biBitCount = 8;
    bi8.h.biClrUsed = 4;
    bi8.pal[1].rgbRed = 0x12; bi8.pal[1].rgbGreen = 0x34; bi8.pal[1].rgbBlue = 0x56;
    bi8.pal[2].rgbRed = 0xAB; bi8.pal[2].rgbGreen = 0xCD; bi8.pal[2].rgbBlue = 0xEF;

    BYTE *bits8 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (bits8) {
        bits8[0] = 1;
        bits8[4 + 2] = 2;
        void *bmp8 = NULL;
        int st = pFromDib((const BITMAPINFO *)&bi8, bits8, &bmp8);
        CHECK(st == 0 && bmp8 != NULL, "GdipCreateBitmapFromGdiDib 8bpp st=%d", st);
        memset(bits8, 0, 4096);
        VirtualFree(bits8, 0, MEM_RELEASE);
        if (bmp8) {
            DWORD c0 = 0, c1 = 0;
            CHECK(pGetPx(bmp8, 0, 0, &c0) == 0 && c0 == 0xFF123456u, "8bpp (0,0)=0x%08lx", (unsigned long)c0);
            CHECK(pGetPx(bmp8, 2, 1, &c1) == 0 && c1 == 0xFFABCDEFu, "8bpp (2,1)=0x%08lx", (unsigned long)c1);
            pDispose(bmp8);
        }
    }

    /* 1c. Unmapped bits pointer rejected cleanly */
    void *bad_bmp = (void *)(uintptr_t)0x1234;
    CHECK(pFromDib(&bi, (void *)(uintptr_t)0x10000, &bad_bmp) != 0 && bad_bmp == NULL,
          "unmapped bits rejected");

    pShut(tok);
}

/* ============================================================================
 * 2. P0 + P1 #3: D3DKMT concurrent alloc_driver_data append vs query/open + rollback
 * ============================================================================ */
typedef LONG (WINAPI *kmt_fn)(void *);
#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_ACCESS_VIOLATION  ((LONG)0xC0000005L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
    UINT64 GpuVirtualAddress; ULONG_PTR Priority; ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT NumAllocations;
    union { void *pAllocationInfo; KMT_ALLOCINFO2 *pAllocationInfo2; };
    UINT Flags; HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize; UINT ResourcePrivateDriverDataSize; UINT NumAllocations;
} KMT_QUERYRESINFO;
typedef struct {
    UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize;
    ULONG_PTR Reserved[6];
} KMT_OPENALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare, NumAllocations;
    union { void *pOpenAllocationInfo; KMT_OPENALLOC2 *pOpenAllocationInfo2; };
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData; UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer; UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRES;
typedef struct {
    UINT hDevice;
    UINT Priority;
    UINT hPagingQueue;
    UINT hSyncObject;
    void *FenceValueCPUVirtualAddress;
    UINT PhysicalAdapterIndex;
} KMT_CREATE_PQ;
typedef struct { UINT hPagingQueue; } KMT_DESTROY_PQ;

struct kmt_append_ctx {
    kmt_fn pCreateAlloc2;
    UINT hDevice;
    UINT hResource;
    volatile LONG done;
    volatile LONG appended;
};

static DWORD WINAPI kmt_append_thread(void *arg)
{
    struct kmt_append_ctx *ctx = (struct kmt_append_ctx *)arg;
    BYTE drv[32];
    memset(drv, 0x5A, sizeof drv);
    for (int i = 0; i < 160; i++) {
        KMT_ALLOCINFO2 ai;
        memset(&ai, 0, sizeof ai);
        ai.pPrivateDriverData = drv;
        ai.PrivateDriverDataSize = sizeof drv;
        KMT_CREATEALLOC ca;
        memset(&ca, 0, sizeof ca);
        ca.hDevice = ctx->hDevice;
        ca.hResource = ctx->hResource;
        ca.NumAllocations = 1;
        ca.pAllocationInfo2 = &ai;
        if (ctx->pCreateAlloc2(&ca) == ST_SUCCESS)
            InterlockedIncrement(&ctx->appended);
    }
    InterlockedExchange(&ctx->done, 1);
    return 0;
}

struct prot_race_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG in_call;
    volatile LONG busy;
};

static DWORD WINAPI prot_flip_thread(void *arg)
{
    struct prot_race_ctx *rc = (struct prot_race_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&rc->in_call, 0, 0)) {
            SwitchToThread();
            continue;
        }
        InterlockedExchange(&rc->busy, 1);
        if (InterlockedCompareExchange(&rc->in_call, 0, 0)) {
            VirtualProtect(rc->page, 4096, PAGE_READONLY, &old);
            SwitchToThread();
            VirtualProtect(rc->page, 4096, PAGE_READWRITE, &old);
        }
        InterlockedExchange(&rc->busy, 0);
    }
    return 0;
}

static void test_d3dkmt_p0_and_rollback(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibrary(gdi32)");
    if (!g) return;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pCreateAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pQueryRes = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn pOpenRes2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource2");
    kmt_fn pCreatePQ = (kmt_fn)GetProcAddress(g, "D3DKMTCreatePagingQueue");
    kmt_fn pDestroyPQ = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyPagingQueue");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pCreateAlloc2 && pDestroyAlloc2 && pQueryRes && pOpenRes2 && pCreatePQ && pDestroyPQ,
          "D3DKMT exports missing");
    if (!pEnum || !pCreateDev || !pCreateAlloc2 || !pDestroyAlloc2 || !pQueryRes || !pOpenRes2 || !pCreatePQ || !pDestroyPQ) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "D3DKMTEnumAdapters");
    if (ea.NumAdapters < 1) return;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) return;

    /* 2a. P0: concurrent QueryResourceInfo + OpenResource2 on shared resource & concurrent append on resource */
    BYTE rt[16] = { 1, 2, 3, 4 };
    BYTE rdrv[16] = { 9, 8, 7, 6 };
    BYTE adrv[32];
    memset(adrv, 0x3C, sizeof adrv);
    KMT_ALLOCINFO2 ai0;
    memset(&ai0, 0, sizeof ai0);
    ai0.pPrivateDriverData = adrv;
    ai0.PrivateDriverDataSize = sizeof adrv;
    KMT_CREATEALLOC ca_priv;
    memset(&ca_priv, 0, sizeof ca_priv);
    ca_priv.hDevice = cd.hDevice;
    ca_priv.NumAllocations = 1;
    ca_priv.pAllocationInfo2 = &ai0;
    ca_priv.Flags = 1; /* CreateResource (non-shared: allows append) */
    CHECK(pCreateAlloc2(&ca_priv) == ST_SUCCESS && ca_priv.hResource != 0, "private resource");

    KMT_CREATEALLOC ca0;
    memset(&ca0, 0, sizeof ca0);
    ca0.hDevice = cd.hDevice;
    ca0.pPrivateRuntimeData = rt;
    ca0.PrivateRuntimeDataSize = sizeof rt;
    ca0.pPrivateDriverData = rdrv;
    ca0.PrivateDriverDataSize = sizeof rdrv;
    ca0.NumAllocations = 1;
    ca0.pAllocationInfo2 = &ai0;
    ca0.Flags = 3; /* CreateResource | CreateShared */
    CHECK(pCreateAlloc2(&ca0) == ST_SUCCESS && ca0.hResource && ca0.hGlobalShare, "initial shared resource");

    if (ca_priv.hResource && ca0.hResource && ca0.hGlobalShare) {
        struct kmt_append_ctx actx = { pCreateAlloc2, cd.hDevice, ca_priv.hResource, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, kmt_append_thread, &actx, 0, NULL);
        CHECK(th != NULL, "CreateThread kmt_append_thread");

        KMT_OPENALLOC2 oa_buf[4];
        BYTE tot_buf[128];
        DWORD t0 = GetTickCount();
        int open_ok = 0;
        while (!InterlockedCompareExchange(&actx.done, 0, 0) && (GetTickCount() - t0) < 1500) {
            KMT_QUERYRESINFO qi;
            memset(&qi, 0, sizeof qi);
            qi.hDevice = cd.hDevice;
            qi.hGlobalShare = ca0.hGlobalShare;
            LONG qr = pQueryRes(&qi);
            CHECK(qr == ST_SUCCESS && qi.NumAllocations == 1 && qi.TotalPrivateDriverDataSize == 32u &&
                  qi.ResourcePrivateDriverDataSize == sizeof rdrv && qi.PrivateRuntimeDataSize == sizeof rt,
                  "QueryResourceInfo qr=0x%08lx n=%u tot=%u", (unsigned long)qr, qi.NumAllocations, qi.TotalPrivateDriverDataSize);
            if (qr == ST_SUCCESS) {
                BYTE rt_out[16], rdrv_out[16];
                KMT_OPENRES op;
                memset(&op, 0, sizeof op);
                op.hDevice = cd.hDevice;
                op.hGlobalShare = ca0.hGlobalShare;
                op.NumAllocations = 1;
                op.pOpenAllocationInfo2 = oa_buf;
                op.pPrivateRuntimeData = rt_out;
                op.PrivateRuntimeDataSize = sizeof rt_out;
                op.pResourcePrivateDriverData = rdrv_out;
                op.ResourcePrivateDriverDataSize = sizeof rdrv_out;
                op.pTotalPrivateDriverDataBuffer = tot_buf;
                op.TotalPrivateDriverDataBufferSize = sizeof tot_buf;
                LONG orr = pOpenRes2(&op);
                CHECK(orr == ST_SUCCESS && op.hResource != 0 && memcmp(rt_out, rt, sizeof rt) == 0 &&
                      memcmp(rdrv_out, rdrv, sizeof rdrv) == 0 && memcmp(tot_buf, adrv, sizeof adrv) == 0,
                      "OpenResource2 orr=0x%08lx", (unsigned long)orr);
                if (orr == ST_SUCCESS) {
                    open_ok++;
                    KMT_DESTROYALLOC2 da = { cd.hDevice, op.hResource, NULL, 0, 0 };
                    CHECK(pDestroyAlloc2(&da) == ST_SUCCESS, "destroy opened res");
                }
            }
        }
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(actx.appended == 160, "writer appended %ld/160 allocs", (long)actx.appended);
        CHECK(open_ok > 0, "OpenResource2 succeeded %d times", open_ok);

        /* 2b. P1 #3: VirtualProtect race on D3DKMTOpenResource2 & D3DKMTCreatePagingQueue */
        KMT_OPENRES *op_page = (KMT_OPENRES *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (op_page) {
            struct prot_race_ctx rc = { op_page, 0, 0, 0 };
            HANDLE ft = CreateThread(NULL, 0, prot_flip_thread, &rc, 0, NULL);
            DWORD old = 0;
            DWORD t1 = GetTickCount();
            for (int i = 0; i < 300 && (GetTickCount() - t1) < 200; i++) {
                BYTE rt_out[16], rdrv_out[16];
                VirtualProtect(op_page, 4096, PAGE_READWRITE, &old);
                memset(op_page, 0, sizeof *op_page);
                memset(oa_buf, 0, sizeof oa_buf);
                op_page->hDevice = cd.hDevice;
                op_page->hGlobalShare = ca0.hGlobalShare;
                op_page->NumAllocations = 1;
                op_page->pOpenAllocationInfo2 = oa_buf;
                op_page->pPrivateRuntimeData = rt_out;
                op_page->PrivateRuntimeDataSize = sizeof rt_out;
                op_page->pResourcePrivateDriverData = rdrv_out;
                op_page->ResourcePrivateDriverDataSize = sizeof rdrv_out;
                op_page->pTotalPrivateDriverDataBuffer = tot_buf;
                op_page->TotalPrivateDriverDataBufferSize = sizeof tot_buf;
                InterlockedExchange(&rc.in_call, 1);
                LONG r = pOpenRes2(op_page);
                InterlockedExchange(&rc.in_call, 0);
                while (InterlockedCompareExchange(&rc.busy, 0, 0)) SwitchToThread();
                if (r == ST_SUCCESS) {
                    VirtualProtect(op_page, 4096, PAGE_READWRITE, &old);
                    KMT_DESTROYALLOC2 da = { cd.hDevice, op_page->hResource, NULL, 0, 0 };
                    CHECK(pDestroyAlloc2(&da) == ST_SUCCESS, "destroy opened res in race");
                } else if (r == ST_ACCESS_VIOLATION) {
                    if (oa_buf[0].hAllocation != 0) {
                        /* Committed & wrote oa_buf[0], then failed tt_poke_copy(op_page): must be rolled back! */
                        UINT ha = oa_buf[0].hAllocation;
                        KMT_DESTROYALLOC2 da = { cd.hDevice, 0, &ha, 1, 0 };
                        CHECK(pDestroyAlloc2(&da) == ST_INVALID_PARAMETER,
                              "OpenResource2 rolled-back alloc 0x%x still live", ha);
                    }
                } else {
                    CHECK(r == ST_INVALID_PARAMETER, "OpenResource2 race unexpected 0x%08lx", (unsigned long)r);
                }
            }
            InterlockedExchange(&rc.stop, 1);
            if (ft) { WaitForSingleObject(ft, 5000); CloseHandle(ft); }
            VirtualProtect(op_page, 4096, PAGE_READWRITE, &old);
            VirtualFree(op_page, 0, MEM_RELEASE);
        }

        KMT_CREATE_PQ *pq_page = (KMT_CREATE_PQ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pq_page) {
            struct prot_race_ctx rc = { pq_page, 0, 0, 0 };
            HANDLE ft = CreateThread(NULL, 0, prot_flip_thread, &rc, 0, NULL);
            DWORD old = 0;
            DWORD t1 = GetTickCount();
            for (int i = 0; i < 300 && (GetTickCount() - t1) < 200; i++) {
                VirtualProtect(pq_page, 4096, PAGE_READWRITE, &old);
                memset(pq_page, 0, sizeof *pq_page);
                pq_page->hDevice = cd.hDevice;
                InterlockedExchange(&rc.in_call, 1);
                LONG r = pCreatePQ(pq_page);
                InterlockedExchange(&rc.in_call, 0);
                while (InterlockedCompareExchange(&rc.busy, 0, 0)) SwitchToThread();
                if (r == ST_SUCCESS) {
                    VirtualProtect(pq_page, 4096, PAGE_READWRITE, &old);
                    KMT_DESTROY_PQ dpq = { pq_page->hPagingQueue };
                    CHECK(pDestroyPQ(&dpq) == ST_SUCCESS, "DestroyPagingQueue");
                } else {
                    CHECK(r == ST_ACCESS_VIOLATION || r == ST_INVALID_PARAMETER,
                          "CreatePagingQueue race unexpected 0x%08lx", (unsigned long)r);
                }
            }
            InterlockedExchange(&rc.stop, 1);
            if (ft) { WaitForSingleObject(ft, 5000); CloseHandle(ft); }
            VirtualProtect(pq_page, 4096, PAGE_READWRITE, &old);
            VirtualFree(pq_page, 0, MEM_RELEASE);
        }

        KMT_DESTROYALLOC2 da_priv = { cd.hDevice, ca_priv.hResource, NULL, 0, 0 };
        pDestroyAlloc2(&da_priv);
        KMT_DESTROYALLOC2 da0 = { cd.hDevice, ca0.hResource, NULL, 0, 0 };
        pDestroyAlloc2(&da0);
    }

    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER cl = { ea.Adapters[0].hAdapter };
    pClose(&cl);
}

/* ============================================================================
 * 3. P1 #1 + P1 #4: CtlRef<T> + Edit/Dialog/Menu SEH unwind safety
 * ============================================================================ */
static volatile LONG g_throw_on_notify = 0;

static LRESULT CALLBACK h27_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (InterlockedCompareExchange(&g_throw_on_notify, 0, 0)) {
        if (m == WM_COMMAND || m == WM_NOTIFY || m == WM_MEASUREITEM) {
            RaiseException(EXC_H27_TEST, 0, 0, NULL);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct edit_unwind_arg { HWND edit; const WCHAR *text; };
static void call_edit_replacesel(void *arg)
{
    struct edit_unwind_arg *a = (struct edit_unwind_arg *)arg;
    SendMessageW(a->edit, EM_REPLACESEL, TRUE, (LPARAM)a->text);
}

struct btn_unwind_arg { HWND btn; };
static void call_btn_click(void *arg)
{
    struct btn_unwind_arg *a = (struct btn_unwind_arg *)arg;
    SendMessageW(a->btn, BM_CLICK, 0, 0);
}

static INT_PTR CALLBACK h27_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG && InterlockedCompareExchange(&g_throw_on_notify, 0, 0)) {
        RaiseException(EXC_H27_TEST, 0, 0, NULL);
    }
    return FALSE;
}

struct dlg_unwind_arg { const void *tpl; HWND owner; };
static void call_create_dlg(void *arg)
{
    struct dlg_unwind_arg *a = (struct dlg_unwind_arg *)arg;
    HWND d = CreateDialogIndirectParamW(GetModuleHandleW(NULL), (LPCDLGTEMPLATEW)a->tpl, a->owner, h27_dlg_proc, 0);
    if (d) DestroyWindow(d);
}

static void test_ctlref_and_ui_seh_unwinds(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h27_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H27ParentCls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H27ParentCls", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindow parent");
    if (!parent) return;

    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_MULTILINE, 0, 0, 100, 40, parent, (HMENU)(INT_PTR)101, wc.hInstance, NULL);
    HWND btn  = CreateWindowExW(0, L"BUTTON", L"B", WS_CHILD | BS_PUSHBUTTON, 0, 50, 80, 24, parent, (HMENU)(INT_PTR)102, wc.hInstance, NULL);
    CHECK(edit != NULL && btn != NULL, "create edit & button");

    WCHAR big_text[256];
    for (int i = 0; i < 200; i++) big_text[i] = L'A' + (i % 26);
    big_text[200] = 0;

    /* 3a. Repeated SEH unwinds out of Edit EM_REPLACESEL (CtlRef<edit> + replace_sel ins) & Button BM_CLICK (CtlRef<button>) */
    InterlockedExchange(&g_throw_on_notify, 1);
    for (int i = 0; i < 25; i++) {
        struct seh_node sn = { 0, 0 };
        struct edit_unwind_arg ea = { edit, big_text };
        int caught = seh_call(call_edit_replacesel, &ea, &sn);
        CHECK(caught == 1 && sn.code == EXC_H27_TEST, "edit unwind iter=%d caught=%d code=0x%lx", i, caught, (unsigned long)sn.code);

        struct seh_node sn2 = { 0, 0 };
        struct btn_unwind_arg ba = { btn };
        int caught2 = seh_call(call_btn_click, &ba, &sn2);
        CHECK(caught2 == 1 && sn2.code == EXC_H27_TEST, "btn unwind iter=%d caught=%d code=0x%lx", i, caught2, (unsigned long)sn2.code);
    }
    InterlockedExchange(&g_throw_on_notify, 0);

    /* Controls remain completely usable and destroy cleanly without refcount leak/double-free */
    SendMessageW(edit, WM_SETTEXT, 0, (LPARAM)L"ok");
    WCHAR check_buf[16] = { 0 };
    GetWindowTextW(edit, check_buf, 16);
    CHECK(wcscmp(check_buf, L"ok") == 0, "edit works after 25 SEH unwinds");

    /* 3b. Dialog create() SEH unwind in WM_INITDIALOG (CtlRef<dialog> + BoxVec<item_tpl>) */
    #pragma pack(push, 2)
    struct {
        DLGTEMPLATE dlg;
        WORD menu, cls, title;
        DLGITEMTEMPLATE item;
        WORD icls_ff, icls_ord;
        WORD ititle, idata;
    } tpl;
    #pragma pack(pop)
    memset(&tpl, 0, sizeof tpl);
    tpl.dlg.style = WS_POPUP | WS_CAPTION;
    tpl.dlg.cdit = 1;
    tpl.dlg.cx = 100; tpl.dlg.cy = 60;
    tpl.item.style = WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON;
    tpl.item.x = 5; tpl.item.y = 5; tpl.item.cx = 40; tpl.item.cy = 14;
    tpl.item.id = IDOK;
    tpl.icls_ff = 0xFFFF;
    tpl.icls_ord = 0x0080; /* Button */

    InterlockedExchange(&g_throw_on_notify, 1);
    for (int i = 0; i < 15; i++) {
        struct seh_node sn = { 0, 0 };
        struct dlg_unwind_arg da = { &tpl, parent };
        int caught = seh_call(call_create_dlg, &da, &sn);
        CHECK(caught == 1 && sn.code == EXC_H27_TEST, "dialog unwind iter=%d caught=%d", i, caught);
    }
    InterlockedExchange(&g_throw_on_notify, 0);

    /* Non-throwing dialog create still works cleanly */
    HWND ok_dlg = CreateDialogIndirectParamW(wc.hInstance, (LPCDLGTEMPLATEW)&tpl, parent, h27_dlg_proc, 0);
    CHECK(ok_dlg != NULL, "dialog create works after 15 SEH unwinds");
    if (ok_dlg) DestroyWindow(ok_dlg);

    DestroyWindow(edit);
    DestroyWindow(btn);
    DestroyWindow(parent);
    UnregisterClassW(L"H27ParentCls", wc.hInstance);
}

/* ============================================================================
 * 4. P2 #1 + P2 #2: ftsWordBreak overflow + removed caps
 * ============================================================================ */
typedef int (WINAPI *fts_wb_t)(const WCHAR *, int, int, int, DWORD);
typedef BOOL (WINAPI *imm_reg_cli_t)(void *, HINSTANCE);
typedef BOOL (WINAPI *imm_con_act_t)(HWND, BOOL);
typedef BOOL (WINAPI *imm_proc_key_t)(HWND, HKL, UINT, LPARAM, DWORD);
typedef BOOL (WINAPI *mag_set_t)(HWND, DWORD, const void *, SIZE_T);
typedef BOOL (WINAPI *mag_get_t)(HWND, DWORD, void *, SIZE_T);
typedef BOOL (WINAPI *rec_shut_t)(const void *);

static LRESULT CALLBACK sub_proc_gen(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    WNDPROC prev = (WNDPROC)GetPropW(h, L"H27Prev");
    return prev ? CallWindowProcW(prev, h, m, wp, lp) : DefWindowProcW(h, m, wp, lp);
}

static void test_overflow_and_removed_caps(void)
{
    /* 4a. P2 #1: ftsWordBreak 32-bit cch * sizeof(WCHAR) overflow must return 0 safely */
    HMODULE g32 = LoadLibraryA("gdi32.dll");
    if (g32) {
        fts_wb_t pFts = (fts_wb_t)GetProcAddress(g32, "ftsWordBreak");
        if (pFts) {
            WCHAR *pg = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                pg[0] = L'a'; pg[1] = L' '; pg[2] = L'b'; pg[3] = 0;
                int r = pFts(pg, 0, 0x40000001, 1 /* WB_RIGHT */, 0);
                CHECK(r == 0, "ftsWordBreak overflow cch=0x40000001 returned %d", r);
                CHECK(pFts(pg, 0, 3, 1, 0) == 2, "ftsWordBreak normal call");
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
    }

    /* 4b. P2 #2: user32_xlate >64 subclass procs recorded without cap */
    HWND hw = CreateWindowExW(0, L"STATIC", L"x", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "create static for caps test");
    if (hw) {
        WNDPROC orig = (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC);
        SetPropW(hw, L"H27Prev", (HANDLE)orig);
        for (int i = 0; i < 80; i++) {
            /* Alternate A/W subclassing across >64 distinct entries */
            SetWindowLongPtrW(hw, GWLP_WNDPROC, (LONG_PTR)sub_proc_gen);
            SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)orig);
        }
        CHECK(SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0) == 1, "subclass >64 still dispatches");

        /* 4c. P2 #2: user32_mag_desk_ime_ext >65536B blob and >32 info types and >64 shutdown reasons */
        HMODULE u32 = GetModuleHandleA("user32.dll");
        mag_set_t pMagSet = u32 ? (mag_set_t)GetProcAddress(u32, "SetMagnificationLensCtxInformation") : NULL;
        mag_get_t pMagGet = u32 ? (mag_get_t)GetProcAddress(u32, "GetMagnificationLensCtxInformation") : NULL;
        rec_shut_t pRecShut = u32 ? (rec_shut_t)GetProcAddress(u32, "RecordShutdownReason") : NULL;
        if (pMagSet && pMagGet) {
            const size_t big_sz = 80000;
            BYTE *big_in = (BYTE *)malloc(big_sz);
            BYTE *big_out = (BYTE *)calloc(1, big_sz);
            CHECK(big_in && big_out, "alloc 80KB mag blobs");
            if (big_in && big_out) {
                for (size_t i = 0; i < big_sz; i++) big_in[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
                CHECK(pMagSet(hw, 100u, big_in, big_sz) == TRUE, "SetMag >65536B blob");
                CHECK(pMagGet(hw, 100u, big_out, big_sz) == TRUE, "GetMag >65536B blob");
                CHECK(memcmp(big_in, big_out, big_sz) == 0, "80KB mag blob round-trip mismatch");
            }
            free(big_in);
            free(big_out);

            /* >32 distinct info types (old MAX_MAG_LENS_INFOTYPES_ = 32) */
            int ok_types = 0;
            for (DWORD t = 200u; t < 245u; t++) {
                DWORD v = t ^ 0x5A5A5A5Au, outv = 0;
                if (pMagSet(hw, t, &v, sizeof v) && pMagGet(hw, t, &outv, sizeof outv) && outv == v)
                    ok_types++;
            }
            CHECK(ok_types == 45, "Mag info types >32: got %d/45", ok_types);
        }
        if (pRecShut) {
            struct { DWORD cbSize, uFlags, dwReasonCode; } sr = { 12, 0, 0 };
            int ok_sr = 0;
            for (int i = 0; i < 80; i++) {
                sr.dwReasonCode = (DWORD)i;
                if (pRecShut(&sr)) ok_sr++;
            }
            CHECK(ok_sr == 80, "RecordShutdownReason >64: got %d/80", ok_sr);
        }
        DestroyWindow(hw);
    }

    /* 4d. P2 #2: imm.cpp ImmRegisterClient (>64) & ImmSetActiveContextConsoleIME (>128, no eviction!) */
    HMODULE imm = LoadLibraryA("imm32.dll");
    if (imm) {
        imm_reg_cli_t pReg = (imm_reg_cli_t)GetProcAddress(imm, "ImmRegisterClient");
        imm_con_act_t pConAct = (imm_con_act_t)GetProcAddress(imm, "ImmSetActiveContextConsoleIME");
        if (pReg) {
            void *dummy_shared = (void *)&imm;
            int ok_cli = 0;
            for (uintptr_t i = 1; i <= 80; i++) {
                if (pReg(dummy_shared, (HINSTANCE)(i * 0x1000u))) ok_cli++;
            }
            CHECK(ok_cli == 80, "ImmRegisterClient >64: got %d/80", ok_cli);
        }
        if (pConAct) {
            HWND first_h = CreateWindowExW(0, L"STATIC", L"c0", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(first_h != NULL, "create first console IME hwnd");
            if (first_h) {
                CHECK(pConAct(first_h, TRUE) == TRUE, "ImmSetActiveContextConsoleIME(first_h, TRUE)");
                /* Add 140 more entries (> old 128 eviction cap) */
                for (uintptr_t i = 1; i <= 140; i++) {
                    HWND fake_h = (HWND)(0x70000000u + i * 4u);
                    CHECK(pConAct(fake_h, TRUE) == TRUE, "ImmSetActiveContextConsoleIME(%u)", (unsigned)i);
                }
                /* Verify first_h was NOT evicted: toggle FALSE still succeeds and cleanup works */
                HIMC himc = ImmGetContext(first_h);
                if (himc) {
                    ImmSetOpenStatus(himc, TRUE);
                    ImmReleaseContext(first_h, himc);
                }
                CHECK(pConAct(first_h, FALSE) == TRUE, "ImmSetActiveContextConsoleIME(first_h, FALSE)");
                DestroyWindow(first_h);
            }
        }
    }

    /* 4e. P2 #2: user32_ui_ext DlgDirSelectExW >4096 char path no longer rejected */
    HWND dlg = CreateWindowExW(0, L"#32770", L"d", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND lb = dlg ? CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 80, 80, dlg, (HMENU)(INT_PTR)501, GetModuleHandleW(NULL), NULL) : NULL;
    CHECK(dlg && lb, "create dlg+lb for DlgDirSelectExW");
    if (dlg && lb) {
        const int long_len = 4300;
        WCHAR *long_item = (WCHAR *)malloc((size_t)(long_len + 4) * sizeof(WCHAR));
        WCHAR *out_path = (WCHAR *)calloc((size_t)(long_len + 8), sizeof(WCHAR));
        if (long_item && out_path) {
            long_item[0] = L'[';
            for (int i = 1; i <= long_len; i++) long_item[i] = L'x';
            long_item[long_len + 1] = L']';
            long_item[long_len + 2] = 0;
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)long_item);
            SendMessageW(lb, LB_SETCURSEL, 0, 0);
            BOOL is_dir = DlgDirSelectExW(dlg, out_path, long_len + 4, 501);
            CHECK(is_dir == TRUE, "DlgDirSelectExW >4096 chars failed");
            CHECK(wcslen(out_path) == (size_t)long_len + 1u && out_path[long_len] == L'\\',
                  "DlgDirSelectExW >4096 output len=%u", (unsigned)wcslen(out_path));
        }
        free(long_item);
        free(out_path);
        DestroyWindow(lb);
        DestroyWindow(dlg);
    }
}

int main(void)
{
    test_gdip_from_gdi_dib_copy();
    test_d3dkmt_p0_and_rollback();
    test_ctlref_and_ui_seh_unwinds();
    test_overflow_and_removed_caps();
    if (g_fails) {
        fprintf(stderr, "TEST_H27_WSI_GFX_UI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H27_WSI_GFX_UI_1440 OK\n");
    return 0;
}
