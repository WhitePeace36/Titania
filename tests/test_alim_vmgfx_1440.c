/*
 * Regression test for Wave 1440 artificial-limit removals (SIB-ALIM-4, SIB-ALIM-5, SIB-ALIM-8, SIB-FCAP-12):
 *  1. kernel32_vm: >128 hguard (PAGE_GUARD on host heap + middle-split), >256 hnoacc (PAGE_NOACCESS on host heap),
 *     >256 ws_evict (PAGE_NOACCESS->PAGE_READWRITE working-set eviction).
 *  2. kernel32_nls_cal_ext: CreateVirtualBuffer past 512 MiB (i386) / 16 GiB (x64) reserve cap + overflow guard.
 *  3. wic: IWICStream::InitializeFromFilename & CreateDecoderFromFileHandle on 600 MiB sparse file (streaming FILEFD).
 *  4. gdi: BI_RLE8 SetDIBits with >64M pixels (8193x8193).
 *  5. d3dcompiler_link: D3DAssemble with >16 MiB (17 MiB) shader source.
 *  6. d3d10: D3D10CreateEffectPoolFromMemory with >128 MiB (130 MiB) buffer.
 *  7. metafile: PlayEnhMetaFileRecord & PlayMetaFileRecord with >256 MiB (260 MiB) records.
 *  8. d2d1: ID2D1Ink::AddSegments past old MAX_ITEMS (1M i386 / 4M x64) & ComputeArea past 256K i386 MAX_CLIP_POINTS.
 */
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <psapi.h>
#include <winioctl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#define IS_X64 1
#else
#define IS_X64 0
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. SIB-ALIM-4: hguard > 128, hnoacc > 256, ws_evict > 256 ---- */
static volatile LONG g_guard_hits = 0;
static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        InterlockedIncrement(&g_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    HANDLE ready;
    HANDLE done;
    BYTE *base;
} HOST_STACK_CTX;

static void hold_host_stack(HOST_STACK_CTX *ctx)
{
    /* 320 pages (1.25 MiB) inside a 2+ MiB host pthread stack (not in regions[]) */
    volatile BYTE buf[320 * 0x1000];
    for (int i = 319; i >= 0; i--) buf[(SIZE_T)i * 0x1000u] = 0x5A;
    ctx->base = (BYTE *)(((ULONG_PTR)&buf[0] + 0x1FFFu) & ~(ULONG_PTR)0xFFFu);
    SetEvent(ctx->ready);
    WaitForSingleObject(ctx->done, INFINITE);
}

static void CALLBACK mm_host_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)dw1; (void)dw2;
    hold_host_stack((HOST_STACK_CTX *)user);
}

static void CALLBACK wait_host_cb(PVOID param, BOOLEAN timed_out)
{
    (void)timed_out;
    hold_host_stack((HOST_STACK_CTX *)param);
}

static void test_vm_tables(void)
{
    /* Use two internal runtime host threads (winmm timer + threadpool waiter) whose pthread stacks are
     * committed host memory outside regions[] (and not main's own stack, so PAGE_GUARD raises VEH).
     * 150 non-adjacent pages on each stack = 300 total (> hguard[128] and > hnoacc[256]) within i386 2 MiB stack. */
    HOST_STACK_CTX h1 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    HOST_STACK_CTX h2 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE trig = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE wait_h = NULL;
    MMRESULT tid = timeSetEvent(1, 1, mm_host_cb, (DWORD_PTR)&h1, TIME_ONESHOT);
    BOOL reg_ok = RegisterWaitForSingleObject(&wait_h, trig, wait_host_cb, &h2, INFINITE, WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD);
    CHECK(tid != 0 && reg_ok, "start host stack callbacks tid=%u reg=%d", (unsigned)tid, (int)reg_ok);
    if (tid && reg_ok) {
        CHECK(WaitForSingleObject(h1.ready, 5000) == WAIT_OBJECT_0 && h1.base != NULL, "host stack 1 ready");
        CHECK(WaitForSingleObject(h2.ready, 5000) == WAIT_OBJECT_0 && h2.base != NULL, "host stack 2 ready");
        BYTE *pages[300];
        if (h1.base && h2.base) {
            for (int i = 0; i < 150; i++) pages[i]       = h1.base + (SIZE_T)(i * 2) * 0x1000u;
            for (int i = 0; i < 150; i++) pages[150 + i] = h2.base + (SIZE_T)(i * 2) * 0x1000u;

            /* 1a. >128 PAGE_GUARD ranges on host memory + middle-split past 128 */
            enum { HG_N = 200 };
            void *veh = AddVectoredExceptionHandler(1, guard_veh);
            DWORD old = 0;
            int prot_ok = 0, q_ok = 0;
            for (int i = 0; i < HG_N; i++) {
                if (VirtualProtect(pages[i], 0x1000u, PAGE_READWRITE | PAGE_GUARD, &old) && old == PAGE_READWRITE)
                    prot_ok++;
            }
            CHECK(prot_ok == HG_N, "hguard VirtualProtect %d/%d", prot_ok, HG_N);
            for (int i = 0; i < HG_N; i++) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(pages[i], &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD))
                    q_ok++;
            }
            CHECK(q_ok == HG_N, "hguard VirtualQuery %d/%d", q_ok, HG_N);

            /* Contiguous 3-page guard range on stack 1 while nhguard == 200 (>128), split middle page */
            volatile BYTE *tri = (volatile BYTE *)(h1.base + (SIZE_T)302 * 0x1000u);
            CHECK(VirtualProtect((void *)tri, 0x3000u, PAGE_READWRITE | PAGE_GUARD, &old), "hguard 3-page protect");
            g_guard_hits = 0;
            volatile BYTE v = tri[0x1000];
            (void)v;
            CHECK(g_guard_hits == 1, "hguard middle split hit=%ld", (long)g_guard_hits);
            v = tri[0x2000];
            (void)v;
            CHECK(g_guard_hits == 2, "hguard split tail hit=%ld", (long)g_guard_hits);
            v = tri[0];
            (void)v;
            CHECK(g_guard_hits == 3, "hguard split head hit=%ld", (long)g_guard_hits);

            /* Touch all 200 non-adjacent guard pages */
            g_guard_hits = 0;
            for (int i = 0; i < HG_N; i++) {
                volatile BYTE *pg = (volatile BYTE *)pages[i];
                pg[0] = (BYTE)i;
            }
            CHECK(g_guard_hits == HG_N, "hguard fault hits %ld/%d", (long)g_guard_hits, HG_N);
            RemoveVectoredExceptionHandler(veh);

            /* 1b. >256 PAGE_NOACCESS ranges on host memory */
            enum { HN_N = 300 };
            int set_ok = 0, rest_ok = 0;
            q_ok = 0;
            for (int i = 0; i < HN_N; i++) {
                if (VirtualProtect(pages[i], 0x1000u, PAGE_NOACCESS, &old) && old == PAGE_READWRITE)
                    set_ok++;
            }
            CHECK(set_ok == HN_N, "hnoacc set %d/%d", set_ok, HN_N);
            for (int i = 0; i < HN_N; i++) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(pages[i], &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_COMMIT && mbi.Protect == PAGE_NOACCESS)
                    q_ok++;
            }
            CHECK(q_ok == HN_N, "hnoacc VirtualQuery %d/%d", q_ok, HN_N);
            for (int i = 0; i < HN_N; i++) {
                old = 0;
                if (VirtualProtect(pages[i], 0x1000u, PAGE_READWRITE, &old) && old == PAGE_NOACCESS)
                    rest_ok++;
            }
            CHECK(rest_ok == HN_N, "hnoacc restore %d/%d", rest_ok, HN_N);
        }
        SetEvent(h1.done);
        SetEvent(h2.done);
        UnregisterWaitEx(wait_h, INVALID_HANDLE_VALUE);
        timeKillEvent(tid);
    }
    if (trig) CloseHandle(trig);
    if (h1.ready) CloseHandle(h1.ready);
    if (h1.done) CloseHandle(h1.done);
    if (h2.ready) CloseHandle(h2.ready);
    if (h2.done) CloseHandle(h2.done);

    /* 1c. >256 ws_evict ranges via VirtualProtect(PAGE_NOACCESS -> PAGE_READWRITE) + concurrent VirtualQuery */
    {
        enum { N = 300, PAGES = N * 2 };
        BYTE *va = (BYTE *)VirtualAlloc(NULL, PAGES * 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(va != NULL, "VirtualAlloc ws_evict");
        if (va) {
            for (int i = 0; i < PAGES; i++) va[(SIZE_T)i * 0x1000u] = (BYTE)i;
            DWORD old = 0;
            for (int i = 0; i < N; i++) {
                BYTE *pg = va + (SIZE_T)(i * 2) * 0x1000u;
                CHECK(VirtualProtect(pg, 0x1000u, PAGE_NOACCESS, &old), "ws_evict noacc %d", i);
                CHECK(VirtualProtect(pg, 0x1000u, PAGE_READWRITE, &old), "ws_evict rw %d", i);
            }
            /* R1 #1/#2: Force middle-split inside SIGSEGV fault handler while nws_evict == 300 (>256)
             * on a 3-page evicted range so ws_evict_remove_locked grows/splits from SIGSEGV cleanly */
            BYTE *tri = (BYTE *)VirtualAlloc(NULL, 0x3000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (tri) {
                tri[0] = 1; tri[0x1000] = 2; tri[0x2000] = 3;
                CHECK(VirtualProtect(tri, 0x3000u, PAGE_NOACCESS, &old), "ws_evict tri noacc");
                CHECK(VirtualProtect(tri, 0x3000u, PAGE_READWRITE, &old), "ws_evict tri rw");
                volatile BYTE mid = tri[0x1000]; /* fault handler middle-split */
                (void)mid;
                CHECK(mid == 2 && tri[0] == 1 && tri[0x2000] == 3, "ws_evict tri fault split");
                VirtualFree(tri, 0, MEM_RELEASE);
            }
            PSAPI_WORKING_SET_EX_INFORMATION ws[N];
            memset(ws, 0, sizeof(ws));
            for (int i = 0; i < N; i++) ws[i].VirtualAddress = va + (SIZE_T)(i * 2) * 0x1000u;
            BOOL q = QueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws));
            CHECK(q, "QueryWorkingSetEx");
            int evicted = 0;
            for (int i = 0; i < N; i++) if (!ws[i].VirtualAttributes.Valid) evicted++;
            CHECK(evicted == N, "ws_evict valid==0 count %d/%d", evicted, N);
            /* Touch last evicted page (index 299 > 256) and verify it becomes valid */
            volatile BYTE b = va[(SIZE_T)((N - 1) * 2) * 0x1000u];
            (void)b;
            PSAPI_WORKING_SET_EX_INFORMATION one;
            memset(&one, 0, sizeof(one));
            one.VirtualAddress = va + (SIZE_T)((N - 1) * 2) * 0x1000u;
            CHECK(QueryWorkingSetEx(GetCurrentProcess(), &one, sizeof(one)) && one.VirtualAttributes.Valid,
                  "ws_evict tail materialized");
            VirtualFree(va, 0, MEM_RELEASE);
        }
    }
}

/* ---- 2. SIB-ALIM-5: CreateVirtualBuffer past 512 MiB (i386) / 16 GiB (x64) ---- */
typedef struct {
    PVOID Base;
    ULONG PageSize;
    PVOID CommitLimit;
    PVOID ReserveLimit;
} VB_TEST;

static void test_create_virtual_buffer(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    typedef BOOL (WINAPI *pCVB)(VB_TEST *, SIZE_T, SIZE_T);
    typedef BOOL (WINAPI *pFVB)(VB_TEST *);
    pCVB fn_create = kb ? (pCVB)(void *)GetProcAddress(kb, "CreateVirtualBuffer") : NULL;
    pFVB fn_free = kb ? (pFVB)(void *)GetProcAddress(kb, "FreeVirtualBuffer") : NULL;
    CHECK(fn_create != NULL && fn_free != NULL, "resolve Create/FreeVirtualBuffer");
    if (!fn_create || !fn_free) return;

    SIZE_T reserve = IS_X64 ? ((SIZE_T)17ULL << 30) : ((SIZE_T)600u << 20);
    VB_TEST vb;
    memset(&vb, 0, sizeof(vb));
    SetLastError(0);
    BOOL ok = fn_create(&vb, 4096u, reserve);
    CHECK(ok && vb.Base != NULL, "CreateVirtualBuffer reserve=%llu err=%lu", (unsigned long long)reserve, GetLastError());
    if (ok && vb.Base) {
        SIZE_T got_res = (SIZE_T)((BYTE *)vb.ReserveLimit - (BYTE *)vb.Base);
        CHECK(got_res >= reserve, "ReserveLimit delta %llu < %llu", (unsigned long long)got_res, (unsigned long long)reserve);
        ((volatile BYTE *)vb.Base)[0] = 0x77;
        CHECK(((volatile BYTE *)vb.Base)[0] == 0x77, "VB commit page rw");
        CHECK(fn_free(&vb), "FreeVirtualBuffer");
    }

    /* Overflow guard must still fail cleanly */
    memset(&vb, 0, sizeof(vb));
    SetLastError(0);
    CHECK(!fn_create(&vb, 4096u, ~(SIZE_T)0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "CreateVirtualBuffer overflow guard err=%lu", GetLastError());
}

/* ---- 3. SIB-FCAP-12 & SIB-ALIM-8: WIC streaming FILEFD (>512 MiB x64 / >256 MiB i386) ---- */
static void test_wic_streaming(void)
{
    typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    HMODULE ole = LoadLibraryA("ole32.dll");
    pCoInit co_init = ole ? (pCoInit)(void *)GetProcAddress(ole, "CoInitializeEx") : NULL;
    pCoCreate co_create = ole ? (pCoCreate)(void *)GetProcAddress(ole, "CoCreateInstance") : NULL;
    CHECK(co_init && co_create, "ole32 loaded");
    if (!co_init || !co_create) return;
    co_init(NULL, 0);

    static const GUID CLSID_WIC = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID IID_WIC   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
    void *fac = NULL;
    HRESULT hr = co_create(&CLSID_WIC, NULL, 1, &IID_WIC, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WIC hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"wic", 0, path);
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sparse");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD br = 0;
        DeviceIoControl(hf, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
        LARGE_INTEGER total = { .QuadPart = 600LL << 20 };
        LARGE_INTEGER tail_off = { .QuadPart = 550LL << 20 };
        CHECK(SetFilePointerEx(hf, total, NULL, FILE_BEGIN) && SetEndOfFile(hf), "SetEndOfFile 600 MiB");
        LARGE_INTEGER zero = { .QuadPart = 0 };
        DWORD bw = 0;
        CHECK(SetFilePointerEx(hf, zero, NULL, FILE_BEGIN) && WriteFile(hf, "NOTIMG01", 8, &bw, NULL), "write head");
        CHECK(SetFilePointerEx(hf, tail_off, NULL, FILE_BEGIN) && WriteFile(hf, "WIC_TAIL", 8, &bw, NULL), "write tail");

        void **fvt = *(void ***)fac;
        /* IWICImagingFactory: slot 5=CreateDecoderFromFileHandle, slot 14=CreateStream */
        typedef HRESULT (WINAPI *pCreateStream)(void *, void **);
        typedef HRESULT (WINAPI *pCreateDecFH)(void *, ULONG_PTR, const GUID *, DWORD, void **);
        typedef ULONG (WINAPI *pRel)(void *);

        void *strm = NULL;
        hr = ((pCreateStream)fvt[14])(fac, &strm);
        CHECK(SUCCEEDED(hr) && strm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && strm) {
            void **svt = *(void ***)strm;
            /* IWICStream: 3=Read, 4=Write, 5=Seek, 12=Stat, 15=InitializeFromFilename */
            typedef HRESULT (WINAPI *pRead)(void *, void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *pWrite)(void *, const void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *pSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            typedef HRESULT (WINAPI *pStat)(void *, STATSTG *, DWORD);
            typedef HRESULT (WINAPI *pInitFile)(void *, const WCHAR *, DWORD);

            hr = ((pInitFile)svt[15])(strm, path, GENERIC_READ);
            CHECK(hr == S_OK, "IWICStream::InitializeFromFilename(600MiB) hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                CHECK(((pStat)svt[12])(strm, &st, 1) == S_OK && st.cbSize.QuadPart == total.QuadPart,
                      "IWICStream::Stat cbSize=%lld", (long long)st.cbSize.QuadPart);
                ULARGE_INTEGER np = { .QuadPart = 0 };
                hr = ((pSeek)svt[5])(strm, tail_off, 0 /* STREAM_SEEK_SET */, &np);
                CHECK(hr == S_OK && np.QuadPart == (ULONGLONG)tail_off.QuadPart, "IWICStream::Seek 550MiB hr=0x%lx", (unsigned long)hr);
                char buf[9] = { 0 };
                ULONG got = 0;
                hr = ((pRead)svt[3])(strm, buf, 8, &got);
                CHECK(hr == S_OK && got == 8 && memcmp(buf, "WIC_TAIL", 8) == 0,
                      "IWICStream::Read 550MiB hr=0x%lx got=%lu buf=%.8s", (unsigned long)hr, (unsigned long)got, buf);
                ULONG wr = 0;
                hr = ((pWrite)svt[4])(strm, "X", 1, &wr);
                CHECK(FAILED(hr), "IWICStream::Write on RO file fails hr=0x%lx", (unsigned long)hr);

                /* R1 #5: WicStream::Read(FILEFD) into a WS-evicted buffer must materialize and succeed (not EFAULT) */
                BYTE *ws_buf = (BYTE *)VirtualAlloc(NULL, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(ws_buf != NULL, "VirtualAlloc ws_buf");
                if (ws_buf) {
                    ws_buf[0] = 0x11;
                    DWORD wold = 0;
                    CHECK(VirtualProtect(ws_buf, 0x1000u, PAGE_NOACCESS, &wold), "ws_buf noacc");
                    CHECK(VirtualProtect(ws_buf, 0x1000u, PAGE_READWRITE, &wold), "ws_buf rw (evicted)");
                    hr = ((pSeek)svt[5])(strm, tail_off, 0, &np);
                    ULONG got2 = 0;
                    hr = ((pRead)svt[3])(strm, ws_buf, 8, &got2);
                    CHECK(hr == S_OK && got2 == 8 && memcmp(ws_buf, "WIC_TAIL", 8) == 0,
                          "IWICStream::Read(FILEFD) into ws_evict buf hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got2);
                    VirtualFree(ws_buf, 0, MEM_RELEASE);
                }
            }
            ((pRel)svt[2])(strm);
        }

        /* CreateDecoderFromFileHandle on 600 MiB non-image file: must sniff head -> WINCODEC_ERR_COMPONENTNOTFOUND (not E_OUTOFMEMORY!) */
        void *dec = NULL;
        hr = ((pCreateDecFH)fvt[5])(fac, (ULONG_PTR)hf, NULL, 0, &dec);
        CHECK(hr == (HRESULT)0x88982f50u && dec == NULL,
              "CreateDecoderFromFileHandle(600MiB) hr=0x%lx (want 0x88982f50)", (unsigned long)hr);
        if (dec) ((pRel)(*(void ***)dec)[2])(dec);

        /* R1 #4: CreateDecoderFromFileHandle on a FILE_READ_ATTRIBUTES-only handle must fail with ACCESS_DENIED */
        HANDLE h_no_read = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h_no_read != INVALID_HANDLE_VALUE, "CreateFileW FILE_READ_ATTRIBUTES");
        if (h_no_read != INVALID_HANDLE_VALUE) {
            void *dec2 = NULL;
            hr = ((pCreateDecFH)fvt[5])(fac, (ULONG_PTR)h_no_read, NULL, 0, &dec2);
            CHECK(hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && dec2 == NULL,
                  "CreateDecoderFromFileHandle(no FILE_READ_DATA) hr=0x%lx (want 0x%lx)",
                  (unsigned long)hr, (unsigned long)HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));
            if (dec2) ((pRel)(*(void ***)dec2)[2])(dec2);
            CloseHandle(h_no_read);
        }

        /* R1 #3: Decode a valid 1x1 BMP via CreateDecoderFromFilename on a fresh thread (default small committed stack
         * so a 64 KiB stack array in wic_stream_bytes would jump past STACK_GUARD and crash with AV) */
        {
            WCHAR bpath[MAX_PATH];
            GetTempFileNameW(dir, L"bmp", 0, bpath);
            HANDLE hb = CreateFileW(bpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hb != INVALID_HANDLE_VALUE) {
                BYTE bmp[58];
                memset(bmp, 0, sizeof(bmp));
                bmp[0] = 'B'; bmp[1] = 'M';
                *(uint32_t *)(bmp + 2) = sizeof(bmp);
                *(uint32_t *)(bmp + 10) = 54u;
                *(uint32_t *)(bmp + 14) = 40u;
                *(int32_t *)(bmp + 18) = 1;
                *(int32_t *)(bmp + 22) = 1;
                *(uint16_t *)(bmp + 26) = 1;
                *(uint16_t *)(bmp + 28) = 32;
                bmp[54] = 0x11; bmp[55] = 0x22; bmp[56] = 0x33; bmp[57] = 0xFF;
                WriteFile(hb, bmp, sizeof(bmp), &bw, NULL);
                CloseHandle(hb);
                /* IWICImagingFactory::CreateDecoderFromFilename is slot 3 */
                typedef HRESULT (WINAPI *pCreateDecFn)(void *, const WCHAR *, const GUID *, DWORD, DWORD, void **);
                void *bdec = NULL;
                hr = ((pCreateDecFn)fvt[3])(fac, bpath, NULL, GENERIC_READ, 1 /* WICDecodeMetadataCacheOnLoad */, &bdec);
                CHECK(hr == S_OK && bdec != NULL, "CreateDecoderFromFilename(1x1 BMP via FILEFD) hr=0x%lx", (unsigned long)hr);
                if (bdec) ((pRel)(*(void ***)bdec)[2])(bdec);
                DeleteFileW(bpath);
            }
        }

        CloseHandle(hf);
        DeleteFileW(path);
    }
    ((ULONG (WINAPI *)(void *))(*(void ***)fac)[2])(fac);
}

/* ---- 4. SIB-ALIM-8 GDI: BI_RLE8 > 64M pixels ---- */
static void test_gdi_rle(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 1, 1);
    CHECK(dc && bm, "GDI dc/bm");
    if (dc && bm) {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi;
        memset(&bi, 0, sizeof(bi));
        bi.h.biSize = sizeof(BITMAPINFOHEADER);
        bi.h.biWidth = 8193;
        bi.h.biHeight = 8193; /* 67,125,249 > 64M pixels */
        bi.h.biPlanes = 1;
        bi.h.biBitCount = 8;
        bi.h.biCompression = BI_RLE8;
        bi.h.biSizeImage = 2;
        BYTE rle[2] = { 0x00, 0x01 }; /* EOF */
        int lines = SetDIBits(dc, bm, 0, 8193, rle, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
        CHECK(lines == 8193, "SetDIBits BI_RLE8 8193x8193 returned %d", lines);
    }
    if (bm) DeleteObject(bm);
    if (dc) DeleteDC(dc);
}

/* ---- 5. SIB-ALIM-8 D3DCompiler: D3DAssemble > 16 MiB ---- */
static void test_d3dcompiler_pp(void)
{
    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    typedef HRESULT (WINAPI *pD3DAssemble)(const void *, SIZE_T, const char *, const void *, void *, UINT, void **, void **);
    pD3DAssemble fn = mod ? (pD3DAssemble)(void *)GetProcAddress(mod, "D3DAssemble") : NULL;
    CHECK(fn != NULL, "resolve D3DAssemble");
    if (!fn) return;

    const SIZE_T sz = (17u << 20);
    char *src = (char *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(src != NULL, "VirtualAlloc 17 MiB asm");
    if (src) {
        const char tail[] = "\nvs_2_0\ndcl_position v0\nmov oPos, v0\n";
        SIZE_T pad = sz - (sizeof(tail) - 1);
        memset(src, ' ', pad);
        memcpy(src + pad, tail, sizeof(tail) - 1);
        void *blob = NULL, *errs = NULL;
        HRESULT hr = fn(src, sz, "big.asm", NULL, NULL, 0, &blob, &errs);
        CHECK(hr == S_OK && blob != NULL, "D3DAssemble(17MiB) hr=0x%lx", (unsigned long)hr);
        typedef ULONG (WINAPI *pRel)(void *);
        if (blob) ((pRel)(*(void ***)blob)[2])(blob);
        if (errs) ((pRel)(*(void ***)errs)[2])(errs);
        VirtualFree(src, 0, MEM_RELEASE);
    }
}

/* ---- 6. SIB-ALIM-8 D3D10: D3D10CreateEffectPoolFromMemory > 128 MiB ---- */
static void test_d3d10_effect(void)
{
    HMODULE mod = LoadLibraryA("d3d10.dll");
    typedef HRESULT (WINAPI *pCreatePool)(void *, SIZE_T, UINT, void *, void **);
    pCreatePool fn = mod ? (pCreatePool)(void *)GetProcAddress(mod, "D3D10CreateEffectPoolFromMemory") : NULL;
    CHECK(fn != NULL, "resolve D3D10CreateEffectPoolFromMemory");
    if (!fn) return;

    const SIZE_T sz = (130u << 20);
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 130 MiB");
    if (buf) {
        memcpy(buf, "NOPE", 4);
        void *dummy_vtbl[4] = { 0 };
        void *dummy_dev = &dummy_vtbl;
        void *pool = NULL;
        HRESULT hr = fn(buf, sz, 0, &dummy_dev, &pool);
        /* Must pass the old 128 MiB E_OUTOFMEMORY wall and fail DXBC parsing with E_FAIL */
        CHECK(hr == E_FAIL && pool == NULL, "D3D10CreateEffectPoolFromMemory(130MiB) hr=0x%lx (want E_FAIL)", (unsigned long)hr);
        VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* ---- 7. SIB-ALIM-8 Metafile: >256 MiB EMF & WMF record playback ---- */
static void test_metafile_records(void)
{
    const SIZE_T sz = (260u << 20);
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 260 MiB metafile");
    if (!buf) return;

    /* EMR_GDICOMMENT (type=70, nSize=260MiB, cbData=260MiB-12) */
    uint32_t *u32 = (uint32_t *)buf;
    u32[0] = 70u;
    u32[1] = (uint32_t)sz;
    u32[2] = (uint32_t)(sz - 12u);
    BOOL ok = PlayEnhMetaFileRecord(NULL, NULL, (const ENHMETARECORD *)buf, 0);
    CHECK(ok, "PlayEnhMetaFileRecord(260MiB EMR_GDICOMMENT)");

    /* META_EOF (rdSize=130M words = 260MiB, rdFunction=0x0000) */
    HDC dc = CreateCompatibleDC(NULL);
    u32[0] = (uint32_t)(sz / 2u);
    *(uint16_t *)(buf + 4) = 0x0000u;
    ok = PlayMetaFileRecord(dc, NULL, (LPMETARECORD)buf, 0);
    CHECK(ok, "PlayMetaFileRecord(260MiB META_EOF)");
    DeleteDC(dc);
    VirtualFree(buf, 0, MEM_RELEASE);

    /* R1 #7: SetWinMetaFileBits with crafted WMFC rdsize >= 0x80000000 (i386 *2 overflow) must fail cleanly */
    {
        BYTE bad[64];
        memset(bad, 0, sizeof(bad));
        *(uint16_t *)(bad + 0) = 1;       /* mtType */
        *(uint16_t *)(bad + 2) = 9;       /* mtHeaderSize */
        *(uint16_t *)(bad + 4) = 0x0300;  /* mtVersion */
        *(uint32_t *)(bad + 6) = 32;      /* mtSize (words) */
        *(uint32_t *)(bad + 18) = 0x80000016u; /* rdsize: *2 wraps to 44 on i386 */
        *(uint16_t *)(bad + 22) = 0x0626; /* META_ESCAPE */
        *(uint16_t *)(bad + 24) = 0x000F; /* MFCOMMENT */
        *(uint16_t *)(bad + 28) = 0x4d57; /* "WM" */
        *(uint16_t *)(bad + 30) = 0x4346; /* "FC" */
        *(uint16_t *)(bad + 46) = 1;      /* nchunks */
        *(uint16_t *)(bad + 50) = 4;      /* csz */
        *(uint32_t *)(bad + 58) = 4;      /* total */
        uint16_t sum = 0;
        for (int i = 0; i < 62; i += 2) sum = (uint16_t)(sum + *(uint16_t *)(bad + i));
        *(uint16_t *)(bad + 62) = (uint16_t)(0u - sum);
        HENHMETAFILE hemf = SetWinMetaFileBits(sizeof(bad), bad, NULL, NULL);
        if (hemf) DeleteEnhMetaFile(hemf); /* either fails or falls back to WMF conversion; must never crash/OOB */
    }
}

/* ---- 8. SIB-ALIM-8 D2D1: ID2D1Ink past MAX_ITEMS & ComputeArea past 256K i386 MAX_CLIP_POINTS ---- */
typedef struct { float x, y, radius; } INK_PT;
typedef struct { INK_PT p1, p2, p3; } INK_SEG;
typedef struct { float x, y; } PT2F;

static void test_d2d1_caps(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pD2DCreate)(DWORD, const GUID *, const void *, void **);
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef ULONG (WINAPI *pRel)(void *);
    typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);

    pD2DCreate fn_d2d = d2d ? (pD2DCreate)(void *)GetProcAddress(d2d, "D2D1CreateFactory") : NULL;
    pCoCreate fn_co = ole ? (pCoCreate)(void *)GetProcAddress(ole, "CoCreateInstance") : NULL;
    CHECK(fn_d2d && fn_co, "d2d1/ole32 loaded");
    if (!fn_d2d || !fn_co) return;

    static const GUID IID_F1   = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
    static const GUID CLSID_WIC = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID IID_WIC  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
    static const GUID PF_PBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
    static const GUID IID_DC2  = { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } };

    void *fac = NULL;
    HRESULT hr = fn_d2d(0, &IID_F1, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;
    void **fvt = *(void ***)fac;

    /* 8a. PathGeometry::ComputeArea with 300,000 vertices (> old 262,144 i386 MAX_CLIP_POINTS) */
    {
        typedef HRESULT (WINAPI *pCreatePath)(void *, void **);
        void *pg = NULL;
        hr = ((pCreatePath)fvt[10])(fac, &pg);
        CHECK(SUCCEEDED(hr) && pg, "CreatePathGeometry hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && pg) {
            void **pvt = *(void ***)pg;
            typedef HRESULT (WINAPI *pOpen)(void *, void **);
            typedef HRESULT (WINAPI *pArea)(void *, const void *, float, float *);
            void *sink = NULL;
            hr = ((pOpen)pvt[17])(pg, &sink);
            CHECK(SUCCEEDED(hr) && sink, "PathGeometry::Open hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && sink) {
                void **skvt = *(void ***)sink;
                typedef void (WINAPI *pBegin)(void *, PT2F, UINT32);
                typedef void (WINAPI *pAddLines)(void *, const PT2F *, UINT32);
                typedef void (WINAPI *pEnd)(void *, UINT32);
                typedef HRESULT (WINAPI *pClose)(void *);
                enum { NPTS = 300000 };
                PT2F *pts = (PT2F *)malloc(NPTS * sizeof(PT2F));
                CHECK(pts != NULL, "malloc 300k pts");
                if (pts) {
                    const double two_pi = 6.28318530717958647692;
                    for (int i = 0; i < NPTS; i++) {
                        double a = two_pi * (double)i / (double)NPTS;
                        pts[i].x = (float)(100.0 * cos(a));
                        pts[i].y = (float)(100.0 * sin(a));
                    }
                    ((pBegin)skvt[5])(sink, pts[0], 0 /* FILLED */);
                    ((pAddLines)skvt[6])(sink, pts + 1, NPTS - 1);
                    ((pEnd)skvt[8])(sink, 1 /* CLOSED */);
                    CHECK(((pClose)skvt[9])(sink) == S_OK, "sink Close");
                    free(pts);
                }
                ((pRel)skvt[2])(sink);
                float area = 0.0f;
                hr = ((pArea)pvt[13])(pg, NULL, 0.25f, &area);
                CHECK(hr == S_OK && fabsf(area - 31415.926f) < 5.0f,
                      "ComputeArea(300k verts) hr=0x%lx area=%.2f", (unsigned long)hr, area);
            }
            ((pRel)pvt[2])(pg);
        }
    }

    /* 8b. ID2D1Ink::AddSegments past old MAX_ITEMS (1M i386 / 4M x64) */
    {
        void *wf = NULL, *wb = NULL, *rt = NULL, *dc2 = NULL, *ink = NULL;
        if (SUCCEEDED(fn_co(&CLSID_WIC, NULL, 1, &IID_WIC, &wf)) && wf) {
            typedef HRESULT (WINAPI *pCreateBmp)(void *, UINT, UINT, const GUID *, UINT, void **);
            typedef HRESULT (WINAPI *pCreateWicRT)(void *, void *, const void *, void **);
            if (SUCCEEDED(((pCreateBmp)(*(void ***)wf)[17])(wf, 16, 16, &PF_PBGRA, 2, &wb)) && wb) {
                struct { UINT32 type; UINT32 fmt; UINT32 alpha; float dx, dy; UINT32 usage; UINT32 fl; } rp = { 0, 87, 1, 96, 96, 0, 0 };
                if (SUCCEEDED(((pCreateWicRT)fvt[13])(fac, wb, &rp, &rt)) && rt) {
                    if (SUCCEEDED(((pQI)(*(void ***)rt)[0])(rt, &IID_DC2, &dc2)) && dc2) {
                        /* ID2D1DeviceContext2::CreateInk is slot 92 (58 RT + 34 DC + 0 DC1 + 0 DC2: verify via vtable!)
                         * Wait: ID2D1RenderTarget has 58 methods (0..57), ID2D1DeviceContext adds 34 (58..91),
                         * ID2D1DeviceContext1 adds 3 (92..94), ID2D1DeviceContext2::CreateInk is slot 95. */
                        typedef HRESULT (WINAPI *pCreateInk)(void *, const INK_PT *, void **);
                        INK_PT start = { 0.0f, 0.0f, 1.0f };
                        hr = ((pCreateInk)(*(void ***)dc2)[95])(dc2, &start, &ink);
                        CHECK(SUCCEEDED(hr) && ink, "CreateInk hr=0x%lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && ink) {
                            void **ivt = *(void ***)ink;
                            /* ID2D1Ink: 6=AddSegments, 10=GetSegmentCount */
                            typedef HRESULT (WINAPI *pAddSegs)(void *, const INK_SEG *, UINT32);
                            typedef UINT32 (WINAPI *pGetCnt)(void *);
                            enum { CHUNK = 65536 };
                            const UINT32 want = IS_X64 ? ((1u << 22) + CHUNK) : ((1u << 20) + CHUNK);
                            INK_SEG *chunk = (INK_SEG *)calloc(CHUNK, sizeof(INK_SEG));
                            CHECK(chunk != NULL, "calloc ink chunk");
                            if (chunk) {
                                UINT32 added = 0;
                                HRESULT ahr = S_OK;
                                while (added < want) {
                                    ahr = ((pAddSegs)ivt[6])(ink, chunk, CHUNK);
                                    if (FAILED(ahr)) break;
                                    added += CHUNK;
                                }
                                UINT32 cnt = ((pGetCnt)ivt[10])(ink);
                                CHECK(ahr == S_OK && cnt == want,
                                      "ID2D1Ink::AddSegments(%u) hr=0x%lx cnt=%u", want, (unsigned long)ahr, cnt);
                                free(chunk);
                            }
                            ((pRel)ivt[2])(ink);
                        }
                        ((pRel)(*(void ***)dc2)[2])(dc2);
                    }
                    ((pRel)(*(void ***)rt)[2])(rt);
                }
                ((pRel)(*(void ***)wb)[2])(wb);
            }
            ((pRel)(*(void ***)wf)[2])(wf);
        }
    }

    ((pRel)fvt[2])(fac);
}

int main(void)
{
    test_vm_tables();
    test_create_virtual_buffer();
    test_wic_streaming();
    test_gdi_rle();
    test_d3dcompiler_pp();
    test_d3d10_effect();
    test_metafile_records();
    test_d2d1_caps();
    if (g_fails) {
        printf("TEST_ALIM_VMGFX_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_ALIM_VMGFX_1440 OK\n");
    return 0;
}
