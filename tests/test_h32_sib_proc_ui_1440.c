/*
 * Focused dual-arch regression tests for w1440-h32-sib-proc-ui:
 *   1. H32-ABI-03 (src/process.cpp): WoW64 TEB64.SameTebFlags mirrored when NtCreateThreadEx sets teb_bits.
 *   2. H32-PERF-15 (src/process.cpp): 32-bit TEB arena slot commit/decommit reuse yields clean zeroed TEB32/TEB64.
 *   3. H32-SC-09 (src/win32u_ext.cpp):
 *      - w32_read_sfnt_names handles SFNT 'name' tables > 4 MiB (5 MiB) without falling back to filename.
 *      - NtGdiPolyPolyDraw handles count > (1 << 22) without artificial cap.
 *   4. H32-CONT-14 (src/orpc.cpp): concurrent cross-STA COM calls (ScopedRdLock + unordered_map) under STA churn (ScopedWrLock)
 *      and clean RPC_E_DISCONNECTED after STA teardown.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void wr32_be(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24);
    p[1] = (BYTE)(v >> 16);
    p[2] = (BYTE)(v >> 8);
    p[3] = (BYTE)(v);
}

static void wr16_be(BYTE *p, uint16_t v)
{
    p[0] = (BYTE)(v >> 8);
    p[1] = (BYTE)(v);
}

static uint32_t rd32_be(const BYTE *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t rd16_be(const BYTE *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* ---------------- 1. H32-ABI-03: WoW64 TEB64.SameTebFlags mirror ---------------- */

typedef LONG (NTAPI *pNtCreateThreadEx_t)(
    HANDLE *ThreadHandle, ACCESS_MASK DesiredAccess, void *ObjectAttributes,
    HANDLE ProcessHandle, void *StartRoutine, void *Argument,
    ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize,
    void *AttributeList);

struct abi03_res {
    uint16_t stf_cur;
    uint16_t stf64;
    uint32_t lcid_cur;
    uint32_t lcid64;
};

static DWORD WINAPI abi03_thread(void *p)
{
    struct abi03_res *r = (struct abi03_res *)p;
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
#ifdef __x86_64__
    r->stf_cur = *(const volatile uint16_t *)(teb + 0x17EE);
    r->stf64 = r->stf_cur;
    r->lcid_cur = *(const volatile uint32_t *)(teb + 0x108);
    r->lcid64 = r->lcid_cur;
#else
    uint8_t *teb64 = teb - 0x2000;
    r->stf_cur = *(const volatile uint16_t *)(teb + 0x0FCA);
    r->stf64 = *(const volatile uint16_t *)(teb64 + 0x17EE);
    r->lcid_cur = *(const volatile uint32_t *)(teb + 0x0C4);
    r->lcid64 = *(const volatile uint32_t *)(teb64 + 0x108);
#endif
    return 0;
}

static void test_h32_abi03(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;
    pNtCreateThreadEx_t pCreate = (pNtCreateThreadEx_t)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    CHECK(pCreate != NULL, "GetProcAddress(NtCreateThreadEx)");
    if (!pCreate) return;

    struct abi03_res r;
    memset(&r, 0, sizeof r);
    HANDLE h = NULL;
    /* THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH (0x02) | THREAD_CREATE_FLAGS_LOADER_WORKER (0x10) | SKIP_LOADER_INIT (0x20) */
    ULONG flags = 0x02u | 0x10u | 0x20u;
    LONG st = pCreate(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)abi03_thread, &r, flags, 0, 0, 0, NULL);
    CHECK(st == 0 && h != NULL, "NtCreateThreadEx failed st=0x%08lx", (unsigned long)st);
    if (h) {
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "abi03_thread wait failed");
        CloseHandle(h);
        const uint16_t want = 0x0008u /* SKIP_THREAD_ATTACH */ | 0x2000u /* LOADER_WORKER */ | 0x4000u /* SKIP_LOADER_INIT */;
        CHECK((r.stf_cur & want) == want, "TEB.SameTebFlags missing bits: got=0x%04x want=0x%04x", r.stf_cur, want);
        CHECK((r.stf64 & want) == want, "H32-ABI-03: TEB64.SameTebFlags missing bits: got=0x%04x want=0x%04x (teb32=0x%04x)",
              r.stf64, want, r.stf_cur);
        CHECK(r.lcid_cur == r.lcid64, "TEB/TEB64 CurrentLocale mismatch: 0x%08lx vs 0x%08lx",
              (unsigned long)r.lcid_cur, (unsigned long)r.lcid64);
    }
}

/* ---------------- 2. H32-PERF-15: TEB slot reuse zero-page parity ---------------- */

struct perf15_ctx {
    int dirty_mode;
    uintptr_t teb_addr;
    uintptr_t arb_ptr;
    DWORD last_err;
    uint16_t stf;
    uint16_t stf64;
    uint64_t tls64_probe;
};

static DWORD WINAPI perf15_worker(void *p)
{
    struct perf15_ctx *c = (struct perf15_ctx *)p;
    uint8_t *teb = (uint8_t *)NtCurrentTeb();
    c->teb_addr = (uintptr_t)teb;
    c->last_err = GetLastError();
#ifdef __x86_64__
    c->arb_ptr = *(const volatile uintptr_t *)(teb + 0x28);
    c->stf = *(const volatile uint16_t *)(teb + 0x17EE);
    c->stf64 = c->stf;
    c->tls64_probe = *(const volatile uint64_t *)(teb + 0x1480 + 60 * 8);
    if (c->dirty_mode) {
        SetLastError(0x13572468u);
        *(volatile uintptr_t *)(teb + 0x28) = (uintptr_t)0xDEADBEEF;
        *(volatile uint64_t *)(teb + 0x1480 + 60 * 8) = 0xCAFEBABE12345678ULL;
    }
#else
    uint8_t *teb64 = teb - 0x2000;
    c->arb_ptr = *(const volatile uintptr_t *)(teb + 0x14);
    c->stf = *(const volatile uint16_t *)(teb + 0x0FCA);
    c->stf64 = *(const volatile uint16_t *)(teb64 + 0x17EE);
    c->tls64_probe = *(const volatile uint64_t *)(teb64 + 0x1480 + 60 * 8);
    if (c->dirty_mode) {
        SetLastError(0x13572468u);
        *(volatile uintptr_t *)(teb + 0x14) = (uintptr_t)0xDEADBEEF;
        *(volatile uint64_t *)(teb64 + 0x1480 + 60 * 8) = 0xCAFEBABE12345678ULL;
    }
#endif
    return 0;
}

static void test_h32_perf15(void)
{
    /* Wave 1: dirty TEB32 + TEB64 pages across 32 threads, let them exit and be reaped */
    for (int round = 0; round < 4; round++) {
        HANDLE hs[8];
        struct perf15_ctx ctx[8];
        for (int i = 0; i < 8; i++) {
            memset(&ctx[i], 0, sizeof ctx[i]);
            ctx[i].dirty_mode = (round < 2) ? 1 : 0;
            hs[i] = CreateThread(NULL, 0, perf15_worker, &ctx[i], 0, NULL);
            CHECK(hs[i] != NULL, "perf15 CreateThread failed round=%d i=%d", round, i);
        }
        WaitForMultipleObjects(8, hs, TRUE, 10000);
        for (int i = 0; i < 8; i++) {
            if (hs[i]) CloseHandle(hs[i]);
            if (round >= 2) {
                CHECK(ctx[i].last_err == 0, "perf15 stale LastError=%lu round=%d i=%d",
                      (unsigned long)ctx[i].last_err, round, i);
                CHECK(ctx[i].arb_ptr == 0, "perf15 stale ArbitraryUserPointer=%p round=%d i=%d",
                      (void *)ctx[i].arb_ptr, round, i);
                CHECK(ctx[i].tls64_probe == 0, "perf15 stale TEB64 TLS slot=0x%llx round=%d i=%d",
                      (unsigned long long)ctx[i].tls64_probe, round, i);
                CHECK((ctx[i].stf & 0x0008u) == 0 && (ctx[i].stf64 & 0x0008u) == 0,
                      "perf15 stale SameTebFlags stf=0x%04x stf64=0x%04x", ctx[i].stf, ctx[i].stf64);
            }
        }
        Sleep(15);
    }
}

/* ---------------- 3. H32-SC-09: win32u_ext.cpp (>4 MiB SFNT name table & >4M PolyPolyDraw) ---------------- */

static int bytes_contain(const BYTE *hay, size_t hlen, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void write_utf16be(BYTE *dst, const char *ascii)
{
    for (size_t i = 0; ascii[i]; i++) {
        dst[i * 2] = 0;
        dst[i * 2 + 1] = (BYTE)ascii[i];
    }
}

static void test_h32_sc09(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryA(win32u.dll)");
    if (!w32) return;

    /* 3a: w32_read_sfnt_names via NtGdiMakeFontDir on a TTF with a 5 MiB (>4 MiB) 'name' table */
    typedef ULONG (WINAPI *pMfd_t)(DWORD, BYTE *, UINT, const WCHAR *, UINT);
    pMfd_t fnMfd = (pMfd_t)(void *)GetProcAddress(w32, "NtGdiMakeFontDir");
    CHECK(fnMfd != NULL, "GetProcAddress(NtGdiMakeFontDir)");
    if (fnMfd) {
        WCHAR src_font[MAX_PATH] = { 0 };
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(L"C:\\windows\\fonts\\*.ttf", &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            swprintf(src_font, MAX_PATH, L"C:\\windows\\fonts\\%ls", fd.cFileName);
            FindClose(hf);
        }
        CHECK(src_font[0] != 0, "found baseline TTF in C:\\windows\\fonts");
        if (src_font[0]) {
            WCHAR tmp[MAX_PATH] = { 0 };
            GetTempPathW(MAX_PATH, tmp);
            WCHAR big_font[MAX_PATH];
            swprintf(big_font, MAX_PATH, L"%lszzz_h32_sc09_5m_%lu.ttf", tmp, (unsigned long)GetCurrentProcessId());
            CHECK(CopyFileW(src_font, big_font, FALSE), "CopyFileW baseline font");
            HANDLE h = CreateFileW(big_font, GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open copied TTF");
            if (h != INVALID_HANDLE_VALUE) {
                BYTE hdr[12];
                DWORD got = 0;
                CHECK(ReadFile(h, hdr, 12, &got, NULL) && got == 12, "read SFNT header");
                uint16_t ntables = rd16_be(hdr + 4);
                DWORD name_rec_off = 0;
                for (uint16_t i = 0; i < ntables; i++) {
                    BYTE rec[16];
                    if (!ReadFile(h, rec, 16, &got, NULL) || got != 16) break;
                    if (rd32_be(rec) == 0x6E616D65u /* 'name' */) {
                        name_rec_off = 12u + (DWORD)i * 16u;
                        break;
                    }
                }
                CHECK(name_rec_off != 0, "found 'name' table in baseline TTF");
                if (name_rec_off) {
                    LARGE_INTEGER fsz = {};
                    GetFileSizeEx(h, &fsz);
                    uint32_t new_off = (uint32_t)((fsz.QuadPart + 3LL) & ~3LL);
                    const uint32_t big_len = 5u * 1024u * 1024u; /* 5 MiB > old 4 MiB cap */

                    const char *fam = "BigNameTab5M";
                    const char *sty = "Regular";
                    const char *ful = "BigNameTab5M Regular";
                    uint16_t fam_b = (uint16_t)(strlen(fam) * 2u);
                    uint16_t sty_b = (uint16_t)(strlen(sty) * 2u);
                    uint16_t ful_b = (uint16_t)(strlen(ful) * 2u);
                    uint16_t str_off = 6u + 3u * 12u;
                    BYTE ntab[256];
                    memset(ntab, 0, sizeof ntab);
                    wr16_be(ntab + 0, 0); /* format 0 */
                    wr16_be(ntab + 2, 3); /* count = 3 */
                    wr16_be(ntab + 4, str_off);
                    /* rec 0: nid 1 (family) */
                    wr16_be(ntab + 6 + 0, 3); wr16_be(ntab + 6 + 2, 1); wr16_be(ntab + 6 + 4, 0x0409);
                    wr16_be(ntab + 6 + 6, 1); wr16_be(ntab + 6 + 8, fam_b); wr16_be(ntab + 6 + 10, 0);
                    /* rec 1: nid 2 (style) */
                    wr16_be(ntab + 18 + 0, 3); wr16_be(ntab + 18 + 2, 1); wr16_be(ntab + 18 + 4, 0x0409);
                    wr16_be(ntab + 18 + 6, 2); wr16_be(ntab + 18 + 8, sty_b); wr16_be(ntab + 18 + 10, fam_b);
                    /* rec 2: nid 4 (full) */
                    wr16_be(ntab + 30 + 0, 3); wr16_be(ntab + 30 + 2, 1); wr16_be(ntab + 30 + 4, 0x0409);
                    wr16_be(ntab + 30 + 6, 4); wr16_be(ntab + 30 + 8, ful_b); wr16_be(ntab + 30 + 10, (uint16_t)(fam_b + sty_b));
                    write_utf16be(ntab + str_off, fam);
                    write_utf16be(ntab + str_off + fam_b, sty);
                    write_utf16be(ntab + str_off + fam_b + sty_b, ful);
                    DWORD ntab_hdr_len = (DWORD)(str_off + fam_b + sty_b + ful_b);

                    LARGE_INTEGER pos = {};
                    pos.QuadPart = (LONGLONG)new_off;
                    SetFilePointerEx(h, pos, NULL, FILE_BEGIN);
                    DWORD wr = 0;
                    CHECK(WriteFile(h, ntab, ntab_hdr_len, &wr, NULL) && wr == ntab_hdr_len, "write 5M name header");
                    pos.QuadPart = (LONGLONG)new_off + (LONGLONG)big_len;
                    SetFilePointerEx(h, pos, NULL, FILE_BEGIN);
                    CHECK(SetEndOfFile(h), "extend TTF with 5 MiB name table");

                    /* Patch 'name' table offset & length in directory */
                    BYTE patch[8];
                    wr32_be(patch + 0, new_off);
                    wr32_be(patch + 4, big_len);
                    pos.QuadPart = (LONGLONG)(name_rec_off + 8u);
                    SetFilePointerEx(h, pos, NULL, FILE_BEGIN);
                    CHECK(WriteFile(h, patch, 8, &wr, NULL) && wr == 8, "patch 'name' dir record");
                }
                CloseHandle(h);

                BYTE out_dir[512];
                memset(out_dir, 0, sizeof out_dir);
                ULONG r = fnMfd(0, out_dir, sizeof out_dir, big_font, (UINT)((wcslen(big_font) + 1) * sizeof(WCHAR)));
                CHECK(r > 0x71u, "NtGdiMakeFontDir 5 MiB name table failed r=%lu", (unsigned long)r);
                CHECK(bytes_contain(out_dir, r, "BigNameTab5M"),
                      "H32-SC-09: NtGdiMakeFontDir fell back to filename on 5 MiB 'name' table (r=%lu)", (unsigned long)r);
            }
            DeleteFileW(big_font);
        }
    }

    /* 3b: NtGdiPolyPolyDraw with count = (1 << 22) + 16 (> old 1 << 22 cap) */
    typedef ULONG (WINAPI *pPpd_t)(HDC, const POINT *, const ULONG *, DWORD, UINT);
    pPpd_t fnPpd = (pPpd_t)(void *)GetProcAddress(w32, "NtGdiPolyPolyDraw");
    CHECK(fnPpd != NULL, "GetProcAddress(NtGdiPolyPolyDraw)");
    if (fnPpd) {
        const DWORD big_cnt = (1u << 22) + 16u;
        ULONG *counts = (ULONG *)VirtualAlloc(NULL, (SIZE_T)big_cnt * sizeof(ULONG), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(counts != NULL, "VirtualAlloc big counts[%lu]", (unsigned long)big_cnt);
        if (counts) {
            POINT tri[3] = { { 0, 0 }, { 20, 0 }, { 0, 20 } };
            counts[0] = 3;
            SetLastError(0);
            HRGN rgn = (HRGN)(uintptr_t)fnPpd((HDC)(uintptr_t)ALTERNATE, tri, counts, big_cnt, 6 /* PolyPolygonRgn */);
            CHECK(rgn != NULL, "H32-SC-09: NtGdiPolyPolyDraw count=%lu failed (err=%lu)",
                  (unsigned long)big_cnt, (unsigned long)GetLastError());
            if (rgn) {
                HMODULE gdi = LoadLibraryA("gdi32.dll");
                if (gdi) {
                    typedef BOOL (WINAPI *pPtInRgn_t)(HRGN, int, int);
                    typedef BOOL (WINAPI *pDelObj_t)(HGDIOBJ);
                    pPtInRgn_t pPt = (pPtInRgn_t)(void *)GetProcAddress(gdi, "PtInRegion");
                    pDelObj_t pDel = (pDelObj_t)(void *)GetProcAddress(gdi, "DeleteObject");
                    if (pPt) CHECK(pPt(rgn, 3, 3) != 0 && pPt(rgn, 18, 18) == 0, "PolyPolygonRgn >4M geometry mismatch");
                    if (pDel) pDel(rgn);
                }
            }
            /* Edge case: signed negative count must still fail cleanly */
            CHECK(fnPpd((HDC)(uintptr_t)ALTERNATE, tri, counts, 0x80000001u, 6) == 0,
                  "NtGdiPolyPolyDraw negative signed count must fail");
            VirtualFree(counts, 0, MEM_RELEASE);
        }
    }
}

/* ---------------- 4. H32-CONT-14: orpc.cpp rwlock + unordered_map concurrent STA calls ---------------- */

static const GUID kIID_IUnknown      = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MiniCF MiniCF;
typedef struct MiniCFVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MiniCF *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MiniCF *);
    ULONG   (STDMETHODCALLTYPE *Release)(MiniCF *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(MiniCF *, void *, const GUID *, void **);
    HRESULT (STDMETHODCALLTYPE *LockServer)(MiniCF *, BOOL);
} MiniCFVtbl;

struct MiniCF {
    const MiniCFVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG calls;
    DWORD owner_tid;
};

static HRESULT STDMETHODCALLTYPE cf_qi(MiniCF *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &kIID_IClassFactory, sizeof(GUID)) == 0) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_addref(MiniCF *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG STDMETHODCALLTYPE cf_release(MiniCF *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT STDMETHODCALLTYPE cf_create(MiniCF *self, void *outer, const GUID *riid, void **out)
{
    (void)self; (void)outer; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE cf_lock(MiniCF *self, BOOL fLock)
{
    (void)fLock;
    if (GetCurrentThreadId() != self->owner_tid) return E_UNEXPECTED;
    InterlockedIncrement(&self->calls);
    return S_OK;
}
static const MiniCFVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };

typedef HRESULT (WINAPI *pCoInitEx_t)(void *, DWORD);
typedef void    (WINAPI *pCoUninit_t)(void);
typedef HRESULT (WINAPI *pCoMarshal_t)(const GUID *, void *, void **);
typedef HRESULT (WINAPI *pCoUnmarshal_t)(void *, const GUID *, void **);

static pCoInitEx_t    g_co_init;
static pCoUninit_t    g_co_uninit;
static pCoMarshal_t   g_co_marshal;
static pCoUnmarshal_t g_co_unmarshal;

#define NUM_STAS    4
#define NUM_CLIENTS 4

struct sta_srv {
    MiniCF cf;
    HANDLE ready_ev;
    HANDLE stop_ev;
    void *streams[NUM_CLIENTS];
    int ok;
};

static DWORD WINAPI sta_server_thread(void *p)
{
    struct sta_srv *s = (struct sta_srv *)p;
    if (FAILED(g_co_init(NULL, 0x2u /* COINIT_APARTMENTTHREADED */))) {
        SetEvent(s->ready_ev);
        return 1;
    }
    s->cf.lpVtbl = &g_cf_vtbl;
    s->cf.refs = 1;
    s->cf.calls = 0;
    s->cf.owner_tid = GetCurrentThreadId();
    s->ok = 1;
    for (int i = 0; i < NUM_CLIENTS; i++) {
        if (FAILED(g_co_marshal(&kIID_IClassFactory, &s->cf, &s->streams[i]))) s->ok = 0;
    }
    SetEvent(s->ready_ev);

    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &s->stop_ev, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    g_co_uninit();
    return 0;
}

struct mta_cli {
    int idx;
    struct sta_srv *srvs;
    int iters;
    int fails;
    MiniCF *proxies[NUM_STAS];
};

static DWORD WINAPI mta_client_thread(void *p)
{
    struct mta_cli *c = (struct mta_cli *)p;
    if (FAILED(g_co_init(NULL, 0x0u /* COINIT_MULTITHREADED */))) {
        c->fails++;
        return 1;
    }
    for (int s = 0; s < NUM_STAS; s++) {
        void *px = NULL;
        if (FAILED(g_co_unmarshal(c->srvs[s].streams[c->idx], &kIID_IClassFactory, &px)) || !px) {
            c->fails++;
        } else {
            c->proxies[s] = (MiniCF *)px;
        }
    }
    for (int it = 0; it < c->iters; it++) {
        int s = (it + c->idx) % NUM_STAS;
        if (c->proxies[s]) {
            HRESULT hr = c->proxies[s]->lpVtbl->LockServer(c->proxies[s], TRUE);
            if (hr != S_OK) c->fails++;
        }
    }
    /* Keep proxy[0] alive for idx == 0 to verify RPC_E_DISCONNECTED after STA 0 stops */
    for (int s = 0; s < NUM_STAS; s++) {
        if (c->idx == 0 && s == 0) continue;
        if (c->proxies[s]) {
            c->proxies[s]->lpVtbl->Release(c->proxies[s]);
            c->proxies[s] = NULL;
        }
    }
    g_co_uninit();
    return 0;
}

static volatile LONG g_churn_stop = 0;

static DWORD WINAPI sta_churn_thread(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        if (SUCCEEDED(g_co_init(NULL, 0x2u /* COINIT_APARTMENTTHREADED */))) {
            MiniCF tmp = { &g_cf_vtbl, 1, 0, GetCurrentThreadId() };
            void *stm = NULL;
            if (SUCCEEDED(g_co_marshal(&kIID_IClassFactory, &tmp, &stm)) && stm) {
                /* Release stream so CoUninitialize cleans up cleanly */
                typedef ULONG (STDMETHODCALLTYPE *rel_t)(void *);
                rel_t rel = ((rel_t *)(*(void ***)stm))[2];
                rel(stm);
            }
            g_co_uninit();
        }
        Sleep(1);
    }
    return 0;
}

static void test_h32_cont14(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole) return;
    g_co_init = (pCoInitEx_t)(void *)GetProcAddress(ole, "CoInitializeEx");
    g_co_uninit = (pCoUninit_t)(void *)GetProcAddress(ole, "CoUninitialize");
    g_co_marshal = (pCoMarshal_t)(void *)GetProcAddress(ole, "CoMarshalInterThreadInterfaceInStream");
    g_co_unmarshal = (pCoUnmarshal_t)(void *)GetProcAddress(ole, "CoGetInterfaceAndReleaseStream");
    CHECK(g_co_init && g_co_uninit && g_co_marshal && g_co_unmarshal, "ole32 exports");
    if (!g_co_init || !g_co_uninit || !g_co_marshal || !g_co_unmarshal) return;
    CHECK(SUCCEEDED(g_co_init(NULL, 0x0u /* COINIT_MULTITHREADED */)), "main MTA init");

    struct sta_srv srvs[NUM_STAS];
    HANDLE srv_hs[NUM_STAS];
    memset(srvs, 0, sizeof srvs);
    for (int s = 0; s < NUM_STAS; s++) {
        srvs[s].ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        srvs[s].stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        srv_hs[s] = CreateThread(NULL, 0, sta_server_thread, &srvs[s], 0, NULL);
        CHECK(srv_hs[s] != NULL, "create STA %d", s);
    }
    for (int s = 0; s < NUM_STAS; s++) {
        CHECK(WaitForSingleObject(srvs[s].ready_ev, 5000) == WAIT_OBJECT_0 && srvs[s].ok, "STA %d ready", s);
    }

    HANDLE churn_h = CreateThread(NULL, 0, sta_churn_thread, NULL, 0, NULL);
    struct mta_cli clis[NUM_CLIENTS];
    HANDLE cli_hs[NUM_CLIENTS];
    memset(clis, 0, sizeof clis);
    for (int c = 0; c < NUM_CLIENTS; c++) {
        clis[c].idx = c;
        clis[c].srvs = srvs;
        clis[c].iters = 80;
        cli_hs[c] = CreateThread(NULL, 0, mta_client_thread, &clis[c], 0, NULL);
        CHECK(cli_hs[c] != NULL, "create MTA client %d", c);
    }
    CHECK(WaitForMultipleObjects(NUM_CLIENTS, cli_hs, TRUE, 15000) == WAIT_OBJECT_0, "MTA clients finished");
    InterlockedExchange(&g_churn_stop, 1);
    if (churn_h) { WaitForSingleObject(churn_h, 5000); CloseHandle(churn_h); }

    LONG total_calls = 0;
    for (int c = 0; c < NUM_CLIENTS; c++) {
        CHECK(clis[c].fails == 0, "MTA client %d had %d failures", c, clis[c].fails);
        CloseHandle(cli_hs[c]);
    }
    for (int s = 0; s < NUM_STAS; s++) total_calls += srvs[s].cf.calls;
    CHECK(total_calls == NUM_CLIENTS * 80, "expected %d cross-STA calls, got %ld", NUM_CLIENTS * 80, (long)total_calls);

    /* Tear down STA 0 and verify proxy call fails with RPC_E_DISCONNECTED (0x80010108) */
    SetEvent(srvs[0].stop_ev);
    CHECK(WaitForSingleObject(srv_hs[0], 5000) == WAIT_OBJECT_0, "STA 0 exit");
    CloseHandle(srv_hs[0]);
    if (clis[0].proxies[0]) {
        HRESULT hr = clis[0].proxies[0]->lpVtbl->LockServer(clis[0].proxies[0], TRUE);
        CHECK(hr == (HRESULT)0x80010108u /* RPC_E_DISCONNECTED */ || hr == (HRESULT)0x800401FDu /* CO_E_OBJNOTCONNECTED */,
              "dead STA expected RPC_E_DISCONNECTED or CO_E_OBJNOTCONNECTED, got 0x%08lx", (unsigned long)hr);
        clis[0].proxies[0]->lpVtbl->Release(clis[0].proxies[0]);
    }
    g_co_uninit();

    for (int s = 1; s < NUM_STAS; s++) {
        SetEvent(srvs[s].stop_ev);
        CHECK(WaitForSingleObject(srv_hs[s], 5000) == WAIT_OBJECT_0, "STA %d exit", s);
        CloseHandle(srv_hs[s]);
    }
    for (int s = 0; s < NUM_STAS; s++) {
        CloseHandle(srvs[s].ready_ev);
        CloseHandle(srvs[s].stop_ev);
    }
}

int main(void)
{
    test_h32_abi03();
    test_h32_perf15();
    test_h32_sc09();
    test_h32_cont14();
    if (g_fails) {
        fprintf(stderr, "TEST_H32_SIB_PROC_UI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_SIB_PROC_UI_1440 OK\n");
    return 0;
}
