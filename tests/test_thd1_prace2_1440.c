/*
 * Regression test for PRACE-2 (src/kernel32.cpp, src/util/random.h) and
 * THD-1 (src/cmd_exe.cpp, src/regedit.cpp, src/xps.cpp, src/process_env.cpp, src/prefix_tools.cpp):
 *
 *  1. PRACE-2:
 *     - Concurrent threads racing SystemFunction036 (advapi32 -> cryptbase -> kernel32),
 *       kernel32!ProcessPrng, bcrypt!BCryptGenRandom, and bcryptprimitives!ProcessPrng
 *       into distinct slices of the SAME freshly mapped FILE_MAP_COPY (PAGE_WRITECOPY) page.
 *       Previously, the slower thread saw tt_vm_cow_materialize() == false and failed.
 *     - Underlying file isolation preserved (CoW did not dirty the backing file).
 *     - Genuinely unwritable buffers (PAGE_READONLY, PAGE_NOACCESS, NULL, RW->RO span)
 *       fail cleanly without infinite retry and preserve LastError; zero-length parity.
 *  2. THD-1:
 *     - XpsPrintJobStreamObj::Write on a small-stack fiber with 96 KiB stack poison/highwater
 *       writing 20,000 bytes (multi-chunk > 2 x 8 KiB) + 0-byte write: stack_used < 28 KiB
 *       (previously ~65.7 KiB) and written file matches payload byte-for-byte.
 *     - cmd.exe /c type (read_all) and cmd.exe /c for /f (for_f command capture) on > 20 KiB data.
 *     - regedit.exe /s (read_text_file) importing a > 20 KiB .reg file with value past byte 16384.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); } \
} while (0)

/* =========================================================================
 * 1. PRACE-2: Concurrent CoW EFAULT RNG race + unwritable buffer parity
 * ========================================================================= */
typedef BOOLEAN (WINAPI *fn_SystemFunction036_t)(void *, ULONG);
typedef BOOL    (WINAPI *fn_ProcessPrng_t)(BYTE *, SIZE_T);
typedef LONG    (WINAPI *fn_BCryptGenRandom_t)(void *, BYTE *, ULONG, ULONG);

enum { RNG_SF036 = 0, RNG_CB_SF036 = 1, RNG_BCRYPT = 2, RNG_BCRYPT_PRNG = 3 };
#define RACE_THREADS 4

struct rng_race_state {
    fn_SystemFunction036_t sf036;
    fn_SystemFunction036_t cb_sf036;
    fn_BCryptGenRandom_t   bcrypt_rng;
    fn_ProcessPrng_t       bc_prng;
    BYTE                  *page_base;
    int                    mode;
    volatile LONG          round;
    volatile LONG          ready;
    volatile LONG          go;
    volatile LONG          done;
    volatile LONG          stop;
    LONG                   fail_count[RACE_THREADS];
    DWORD                  first_fail_err[RACE_THREADS];
    LONG                   first_fail_round[RACE_THREADS];
};

struct rng_worker_arg {
    struct rng_race_state *st;
    int tid;
};

static DWORD WINAPI rng_race_worker(void *arg)
{
    struct rng_worker_arg *wa = (struct rng_worker_arg *)arg;
    struct rng_race_state *st = wa->st;
    int tid = wa->tid;
    LONG seen_round = 0;

    for (;;) {
        while (__atomic_load_n(&st->round, __ATOMIC_ACQUIRE) == seen_round) {
            if (__atomic_load_n(&st->stop, __ATOMIC_ACQUIRE)) return 0;
            SwitchToThread();
        }
        seen_round = __atomic_load_n(&st->round, __ATOMIC_ACQUIRE);
        BYTE *dst = st->page_base + (size_t)tid * 512;
        int mode = st->mode;

        __atomic_add_fetch(&st->ready, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&st->go, __ATOMIC_ACQUIRE) != seen_round) {
            YieldProcessor();
        }

        int ok = 0;
        DWORD err = 0;
        if (mode == RNG_SF036) {
            ok = st->sf036(dst, 256) ? 1 : 0;
            if (!ok) err = GetLastError();
        } else if (mode == RNG_CB_SF036) {
            ok = st->cb_sf036(dst, 256) ? 1 : 0;
            if (!ok) err = GetLastError();
        } else if (mode == RNG_BCRYPT) {
            LONG status = st->bcrypt_rng(NULL, dst, 256, 2u /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
            ok = (status == 0);
            if (!ok) err = (DWORD)status;
        } else if (mode == RNG_BCRYPT_PRNG) {
            ok = st->bc_prng(dst, 256) ? 1 : 0;
            if (!ok) err = GetLastError();
        }

        if (!ok) {
            if (st->fail_count[tid] == 0) {
                st->first_fail_err[tid] = err;
                st->first_fail_round[tid] = seen_round;
            }
            st->fail_count[tid]++;
        }
        __atomic_add_fetch(&st->done, 1, __ATOMIC_RELEASE);
    }
}

static void run_rng_cow_race(struct rng_race_state *st, BYTE *view, int page_start,
                             int num_pages, int mode, const char *label)
{
    for (int t = 0; t < RACE_THREADS; t++) {
        st->fail_count[t] = 0;
        st->first_fail_err[t] = 0;
        st->first_fail_round[t] = 0;
    }
    st->mode = mode;

    int unchanged_slices = 0;
    for (int i = 0; i < num_pages; i++) {
        BYTE *pg = view + (size_t)(page_start + i) * 4096;
        st->page_base = pg;
        __atomic_store_n(&st->ready, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&st->done, 0, __ATOMIC_RELEASE);
        LONG next_r = st->round + 1;
        __atomic_store_n(&st->round, next_r, __ATOMIC_RELEASE);

        while (__atomic_load_n(&st->ready, __ATOMIC_ACQUIRE) < RACE_THREADS)
            YieldProcessor();
        __atomic_store_n(&st->go, next_r, __ATOMIC_RELEASE);
        while (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) < RACE_THREADS)
            SwitchToThread();

        for (int t = 0; t < RACE_THREADS; t++) {
            const BYTE *s = pg + (size_t)t * 512;
            int diff = 0;
            for (int k = 0; k < 256; k++) {
                if (s[k] != 0x55) { diff = 1; break; }
            }
            if (!diff) unchanged_slices++;
        }
    }

    LONG total_fails = 0;
    for (int t = 0; t < RACE_THREADS; t++) total_fails += st->fail_count[t];
    CHECK(total_fails == 0,
          "PRACE-2 %s: %ld/%d thread calls failed (t0=%ld r=%ld e=0x%lx, t1=%ld r=%ld e=0x%lx)",
          label, (long)total_fails, num_pages * RACE_THREADS,
          (long)st->fail_count[0], (long)st->first_fail_round[0], (unsigned long)st->first_fail_err[0],
          (long)st->fail_count[1], (long)st->first_fail_round[1], (unsigned long)st->first_fail_err[1]);
    CHECK(unchanged_slices == 0, "PRACE-2 %s: %d slices stayed 0x55", label, unchanged_slices);
}

static void test_prace2(void)
{
    HMODULE h_adv = LoadLibraryW(L"advapi32.dll");
    HMODULE h_cb  = LoadLibraryW(L"cryptbase.dll");
    HMODULE h_bcr = LoadLibraryW(L"bcrypt.dll");
    HMODULE h_bcp = LoadLibraryW(L"bcryptprimitives.dll");

    fn_SystemFunction036_t pSF036 = h_adv ? (fn_SystemFunction036_t)(void *)GetProcAddress(h_adv, "SystemFunction036") : NULL;
    fn_SystemFunction036_t pCbSF036 = h_cb ? (fn_SystemFunction036_t)(void *)GetProcAddress(h_cb, "SystemFunction036") : NULL;
    fn_BCryptGenRandom_t pBCryptRng = h_bcr ? (fn_BCryptGenRandom_t)(void *)GetProcAddress(h_bcr, "BCryptGenRandom") : NULL;
    fn_ProcessPrng_t pBcpPrng = h_bcp ? (fn_ProcessPrng_t)(void *)GetProcAddress(h_bcp, "ProcessPrng") : NULL;

    CHECK(pSF036 != NULL, "resolved advapi32!SystemFunction036");
    CHECK(pCbSF036 != NULL, "resolved cryptbase!SystemFunction036");
    CHECK(pBCryptRng != NULL, "resolved bcrypt!BCryptGenRandom");
    CHECK(pBcpPrng != NULL, "resolved bcryptprimitives!ProcessPrng");
    if (!pSF036 || !pCbSF036 || !pBCryptRng || !pBcpPrng) return;

    /* 256 pages (1 MiB) filled with 0x55 for FILE_MAP_COPY races */
    const int total_pages = 256;
    WCHAR tmp[MAX_PATH], fp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(fp, MAX_PATH, L"%lsprace2_rng_1440_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW cow backing gle=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE fill[4096];
    memset(fill, 0x55, sizeof fill);
    DWORD wn = 0;
    for (int i = 0; i < total_pages; i++) WriteFile(hf, fill, sizeof fill, &wn, NULL);

    HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    CHECK(hm != NULL, "CreateFileMappingW PAGE_WRITECOPY gle=%lu", (unsigned long)GetLastError());
    BYTE *view = hm ? (BYTE *)MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 0) : NULL;
    CHECK(view != NULL, "MapViewOfFile FILE_MAP_COPY gle=%lu", (unsigned long)GetLastError());

    if (view) {
        struct rng_race_state st;
        memset(&st, 0, sizeof st);
        st.sf036 = pSF036;
        st.cb_sf036 = pCbSF036;
        st.bcrypt_rng = pBCryptRng;
        st.bc_prng = pBcpPrng;

        struct rng_worker_arg wa[RACE_THREADS];
        HANDLE th[RACE_THREADS];
        for (int t = 0; t < RACE_THREADS; t++) {
            wa[t].st = &st;
            wa[t].tid = t;
            th[t] = CreateThread(NULL, 0, rng_race_worker, &wa[t], 0, NULL);
            CHECK(th[t] != NULL, "CreateThread race worker %d", t);
        }

        run_rng_cow_race(&st, view,   0, 128, RNG_SF036,       "advapi32!SystemFunction036");
        run_rng_cow_race(&st, view, 128,  64, RNG_CB_SF036,    "cryptbase!SystemFunction036");
        run_rng_cow_race(&st, view, 192,  32, RNG_BCRYPT,      "BCryptGenRandom");
        run_rng_cow_race(&st, view, 224,  32, RNG_BCRYPT_PRNG, "bcryptprimitives!ProcessPrng");

        __atomic_store_n(&st.stop, 1, __ATOMIC_RELEASE);
        for (int t = 0; t < RACE_THREADS; t++) {
            if (th[t]) {
                WaitForSingleObject(th[t], 5000);
                CloseHandle(th[t]);
            }
        }
        UnmapViewOfFile(view);

        /* Verify CoW isolation: backing file bytes must still be 0x55 */
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        BYTE check_buf[4096];
        DWORD rn = 0;
        int clean = ReadFile(hf, check_buf, sizeof check_buf, &rn, NULL) && rn == sizeof check_buf;
        for (size_t k = 0; clean && k < sizeof check_buf; k++) {
            if (check_buf[k] != 0x55) clean = 0;
        }
        CHECK(clean, "PRACE-2 FILE_MAP_COPY did not dirty backing file");
    }
    if (hm) CloseHandle(hm);
    CloseHandle(hf);

    /* Unwritable buffer error parity + LastError preservation + no infinite retry */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (pages) {
        DWORD oldp = 0;
        memset(pages, 0xAA, 3 * 4096);
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
        CHECK(VirtualProtect(pages + 2 * 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

        SetLastError(0x12345678u);
        CHECK(pSF036(pages + 4096, 64) == FALSE && GetLastError() == 0x12345678u,
              "SystemFunction036(PAGE_READONLY) -> FALSE & preserves LastError (gle=0x%lx)", (unsigned long)GetLastError());

        SetLastError(0x23456789u);
        CHECK(pSF036(pages + 2 * 4096, 64) == FALSE && GetLastError() == 0x23456789u,
              "SystemFunction036(PAGE_NOACCESS) -> FALSE & preserves LastError (gle=0x%lx)", (unsigned long)GetLastError());

        SetLastError(0x3456789Au);
        CHECK(pSF036(NULL, 16) == FALSE && GetLastError() == 0x3456789Au,
              "SystemFunction036(NULL, 16) -> FALSE & preserves LastError");

        CHECK(pSF036(NULL, 0) == TRUE, "SystemFunction036(NULL, 0) -> TRUE");
        CHECK(pSF036(pages + 4096 - 16, 32) == FALSE, "SystemFunction036(RW->RO span) -> FALSE");

        SetLastError(0x456789ABu);
        CHECK(pCbSF036(pages + 4096, 64) == FALSE && GetLastError() == 0x456789ABu,
              "cryptbase!SystemFunction036(PAGE_READONLY) -> FALSE & preserves LastError");
        CHECK(pCbSF036(NULL, 0) == TRUE, "cryptbase!SystemFunction036(NULL, 0) -> TRUE");

        CHECK(pBCryptRng(NULL, pages + 4096, 64, 2u) == (LONG)0xC000000Du,
              "BCryptGenRandom(PAGE_READONLY) -> STATUS_INVALID_PARAMETER");
        CHECK(pBCryptRng(NULL, NULL, 0, 2u) == (LONG)0xC000000Du,
              "BCryptGenRandom(NULL, 0) -> STATUS_INVALID_PARAMETER");
        CHECK(pBcpPrng(pages + 4096, 64) == FALSE,
              "bcryptprimitives!ProcessPrng(PAGE_READONLY) -> FALSE");

        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 2a. THD-1: XpsPrintJobStreamObj::Write small-stack fiber highwater check
 * ========================================================================= */
typedef struct {
    UINT32  jobId;
    INT32   currentDocument;
    INT32   currentPage;
    INT32   currentPageTotal;
    int     completion;
    HRESULT jobStatus;
} XPS_JOB_STATUS_t;

typedef struct IXpsPrintJob_t IXpsPrintJob_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsPrintJob_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXpsPrintJob_t *);
    ULONG   (WINAPI *Release)(IXpsPrintJob_t *);
    HRESULT (WINAPI *Cancel)(IXpsPrintJob_t *);
    HRESULT (WINAPI *GetJobStatus)(IXpsPrintJob_t *, XPS_JOB_STATUS_t *);
} IXpsPrintJob_vtbl;
struct IXpsPrintJob_t { const IXpsPrintJob_vtbl *lpVtbl; };

typedef struct IXpsPrintJobStream_t IXpsPrintJobStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXpsPrintJobStream_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXpsPrintJobStream_t *);
    ULONG   (WINAPI *Release)(IXpsPrintJobStream_t *);
    HRESULT (WINAPI *Read)(IXpsPrintJobStream_t *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(IXpsPrintJobStream_t *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Close)(IXpsPrintJobStream_t *);
} IXpsPrintJobStream_vtbl;
struct IXpsPrintJobStream_t { const IXpsPrintJobStream_vtbl *lpVtbl; };

typedef HRESULT (WINAPI *fn_StartXpsPrintJob_t)(LPCWSTR, LPCWSTR, LPCWSTR, HANDLE, HANDLE,
                                                BYTE *, UINT32, IXpsPrintJob_t **,
                                                IXpsPrintJobStream_t **, IXpsPrintJobStream_t **);

#define STACK_PROBE_BYTES (96 * 1024)

static __attribute__((noinline)) void stack_poison(void)
{
    volatile unsigned char pad[STACK_PROBE_BYTES];
    for (size_t i = 0; i < sizeof pad; i++) pad[i] = 0x5A;
}

static __attribute__((noinline)) size_t stack_highwater(void)
{
    volatile unsigned char pad[STACK_PROBE_BYTES];
    size_t i = 0;
    while (i < sizeof pad && pad[i] == 0x5A) i++;
    return sizeof pad - i;
}

struct xps_fiber_ctx {
    void                 *main_fiber;
    IXpsPrintJobStream_t *doc;
    const BYTE           *payload;
    ULONG                 len;
    HRESULT               hr;
    ULONG                 written;
    HRESULT               hr_zero;
    ULONG                 written_zero;
    size_t                stack_used;
};

static __attribute__((noinline)) void xps_do_write(struct xps_fiber_ctx *c)
{
    c->hr = c->doc->lpVtbl->Write(c->doc, c->payload, c->len, &c->written);
    c->written_zero = 99;
    c->hr_zero = c->doc->lpVtbl->Write(c->doc, c->payload, 0, &c->written_zero);
}

static VOID WINAPI xps_fiber_entry(void *arg)
{
    struct xps_fiber_ctx *c = (struct xps_fiber_ctx *)arg;
    stack_poison();
    xps_do_write(c);
    c->stack_used = stack_highwater();
    SwitchToFiber(c->main_fiber);
}

static void test_thd1_xps(void)
{
    HMODULE m = LoadLibraryW(L"xpsprint.dll");
    CHECK(m != NULL, "LoadLibraryW(xpsprint.dll)");
    if (!m) return;

    fn_StartXpsPrintJob_t pStart = (fn_StartXpsPrintJob_t)(void *)GetProcAddress(m, "StartXpsPrintJob");
    CHECK(pStart != NULL, "resolved StartXpsPrintJob");
    if (!pStart) return;

    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber");
    if (!main_fib) return;

    WCHAR tmp[MAX_PATH], xpspath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(xpspath, MAX_PATH, L"%lsthd1_xps_1440_%lu.xps", tmp, (unsigned long)GetCurrentProcessId());

    HANDLE ev_prog = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    IXpsPrintJob_t *job = NULL;
    IXpsPrintJobStream_t *doc = NULL;
    HRESULT hr = pStart(L"XPS Writer", L"THD1Doc", xpspath, ev_prog, ev_done, NULL, 0, &job, &doc, NULL);
    CHECK(hr == S_OK && job && doc, "StartXpsPrintJob hr=0x%lx", (unsigned long)hr);

    if (hr == S_OK && job && doc) {
        const ULONG payload_len = 20000; /* > 2 x 8192 B chunk */
        BYTE *payload = (BYTE *)malloc(payload_len);
        for (ULONG i = 0; i < payload_len; i++) payload[i] = (BYTE)((i * 73u + 19u) & 0xFFu);

        struct xps_fiber_ctx fc;
        memset(&fc, 0, sizeof fc);
        fc.main_fiber = main_fib;
        fc.doc = doc;
        fc.payload = payload;
        fc.len = payload_len;

        void *fib = CreateFiberEx(16 * 1024, 256 * 1024, 0, xps_fiber_entry, &fc);
        CHECK(fib != NULL, "CreateFiberEx for XpsPrintJobStreamObj::Write");
        if (fib) {
            SwitchToFiber(fib);
            DeleteFiber(fib);
            CHECK(fc.hr == S_OK && fc.written == payload_len,
                  "XpsPrintJobStreamObj::Write(20000) hr=0x%lx wr=%lu",
                  (unsigned long)fc.hr, (unsigned long)fc.written);
            CHECK(fc.hr_zero == S_OK && fc.written_zero == 0,
                  "XpsPrintJobStreamObj::Write(0) hr=0x%lx wr=%lu",
                  (unsigned long)fc.hr_zero, (unsigned long)fc.written_zero);
            CHECK(fc.stack_used < 28 * 1024,
                  "THD-1 XpsPrintJobStreamObj::Write stack highwater=%lu B (want < 28672 B)",
                  (unsigned long)fc.stack_used);
        }

        CHECK(doc->lpVtbl->Close(doc) == S_OK, "doc->Close");
        CHECK(WaitForSingleObject(ev_done, 2000) == WAIT_OBJECT_0, "xps completionEvent");
        doc->lpVtbl->Release(doc);
        job->lpVtbl->Release(job);

        /* Verify written file bytes match payload exactly */
        HANDLE hf = CreateFileW(xpspath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open xps output file");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE *rd_buf = (BYTE *)malloc(payload_len + 16);
            DWORD got = 0;
            BOOL ok = ReadFile(hf, rd_buf, payload_len + 16, &got, NULL);
            CHECK(ok && got == payload_len && memcmp(rd_buf, payload, payload_len) == 0,
                  "xps multi-chunk output byte-for-byte match (got=%lu)", (unsigned long)got);
            free(rd_buf);
            CloseHandle(hf);
        }
        free(payload);
        DeleteFileW(xpspath);
    }

    CloseHandle(ev_prog);
    CloseHandle(ev_done);
    ConvertFiberToThread();
}

/* =========================================================================
 * 2b & 2c. THD-1: cmd.exe (read_all, for_f) & regedit.exe (read_text_file)
 *                 multi-chunk (> 20 KiB) functional sanity checks
 * ========================================================================= */
static int run_capture(WCHAR *cmdline, char **out_buf, size_t *out_len, DWORD *exit_code)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 65536)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wr;
    si.hStdError = wr;

    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return 0;
    }

    size_t cap = 32768, len = 0;
    char *buf = (char *)malloc(cap);
    DWORD got = 0;
    while (ReadFile(rd, buf + len, (DWORD)(cap - len - 1), &got, NULL) && got > 0) {
        len += got;
        if (cap - len < 4096) {
            cap *= 2;
            buf = (char *)realloc(buf, cap);
        }
    }
    buf[len] = '\0';
    CloseHandle(rd);

    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (out_buf) *out_buf = buf; else free(buf);
    if (out_len) *out_len = len;
    if (exit_code) *exit_code = ec;
    return 1;
}

static void test_thd1_cmd_and_regedit(void)
{
    WCHAR tmp[MAX_PATH], txtpath[MAX_PATH], regpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(txtpath, MAX_PATH, L"%lsthd1_cmd_1440_%lu.txt", tmp, (unsigned long)pid);
    swprintf(regpath, MAX_PATH, L"%lsthd1_reg_1440_%lu.reg", tmp, (unsigned long)pid);

    /* Build > 20 KiB text file (200 lines x ~105 bytes = ~21 KiB, spanning > 2 x 8 KiB chunks) */
    size_t expected_len = 0;
    char *expected = (char *)malloc(32768);
    for (int i = 0; i < 200; i++) {
        int n = sprintf(expected + expected_len,
                        "LINE%03d=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_abcdefghijklmnopqrstuvwxyz0123456789_END%03d\r\n",
                        i, i);
        expected_len += (size_t)n;
    }
    HANDLE hf = CreateFileW(txtpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create cmd test file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wn = 0;
        WriteFile(hf, expected, (DWORD)expected_len, &wn, NULL);
        CloseHandle(hf);

        /* cmd.exe /c type (hits cmd_exe.cpp::read_all across 8 KiB chunks) */
        WCHAR cmd1[MAX_PATH + 64];
        swprintf(cmd1, MAX_PATH + 64, L"cmd.exe /c type \"%ls\"", txtpath);
        char *out1 = NULL;
        size_t len1 = 0;
        DWORD ec1 = 99;
        CHECK(run_capture(cmd1, &out1, &len1, &ec1) && ec1 == 0,
              "cmd.exe /c type ec=%lu", (unsigned long)ec1);
        CHECK(out1 && len1 == expected_len && memcmp(out1, expected, expected_len) == 0,
              "cmd.exe read_all multi-chunk match (len=%lu want=%lu)",
              (unsigned long)len1, (unsigned long)expected_len);
        free(out1);

        /* cmd.exe /c for /f (hits cmd_exe.cpp::for_f command capture across 8 KiB chunks) */
        WCHAR cmd2[MAX_PATH + 128];
        swprintf(cmd2, MAX_PATH + 128,
                 L"cmd.exe /c for /f \"usebackq delims=\" %%i in (`type \"%ls\"`) do @echo %%i",
                 txtpath);
        char *out2 = NULL;
        size_t len2 = 0;
        DWORD ec2 = 99;
        CHECK(run_capture(cmd2, &out2, &len2, &ec2) && ec2 == 0,
              "cmd.exe /c for /f ec=%lu", (unsigned long)ec2);
        CHECK(out2 && len2 == expected_len && memcmp(out2, expected, expected_len) == 0,
              "cmd.exe for_f multi-chunk match (len=%lu want=%lu)",
              (unsigned long)len2, (unsigned long)expected_len);
        free(out2);
        DeleteFileW(txtpath);
    }
    free(expected);

    /* regedit.exe /s on > 20 KiB .reg file (hits regedit.cpp::read_text_file across 8 KiB chunks) */
    WCHAR subkey[128];
    swprintf(subkey, 128, L"Software\\TitaniaThd1RegTest_%lu", (unsigned long)pid);
    char subkey_a[128];
    sprintf(subkey_a, "Software\\TitaniaThd1RegTest_%lu", (unsigned long)pid);

    HANDLE hr_f = CreateFileW(regpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hr_f != INVALID_HANDLE_VALUE, "create reg test file");
    if (hr_f != INVALID_HANDLE_VALUE) {
        char *regbuf = (char *)malloc(32768);
        size_t rlen = (size_t)sprintf(regbuf, "REGEDIT4\r\n\r\n");
        for (int i = 0; i < 240; i++) {
            rlen += (size_t)sprintf(regbuf + rlen,
                "; padding comment line %03d 0123456789abcdef0123456789abcdef0123456789abcdef\r\n", i);
        }
        rlen += (size_t)sprintf(regbuf + rlen,
            "\r\n[HKEY_CURRENT_USER\\%s]\r\n\"Marker\"=\"THD1_CHUNK_OK\"\r\n", subkey_a);
        DWORD wn = 0;
        WriteFile(hr_f, regbuf, (DWORD)rlen, &wn, NULL);
        CloseHandle(hr_f);
        free(regbuf);

        WCHAR cmd3[MAX_PATH + 64];
        swprintf(cmd3, MAX_PATH + 64, L"C:\\windows\\regedit.exe /S \"%ls\"", regpath);
        DWORD ec3 = 99;
        CHECK(run_capture(cmd3, NULL, NULL, &ec3) && ec3 == 0,
              "regedit.exe /s ec=%lu", (unsigned long)ec3);

        HKEY hk = NULL;
        LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &hk);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExW imported key rc=%ld", (long)rc);
        if (rc == ERROR_SUCCESS && hk) {
            WCHAR val[64] = {0};
            DWORD cb = sizeof val, type = 0;
            LONG qrc = RegQueryValueExW(hk, L"Marker", NULL, &type, (BYTE *)val, &cb);
            CHECK(qrc == ERROR_SUCCESS && type == REG_SZ && wcscmp(val, L"THD1_CHUNK_OK") == 0,
                  "regedit read_text_file multi-chunk imported Marker (qrc=%ld)", (long)qrc);
            RegCloseKey(hk);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
        DeleteFileW(regpath);
    }
}

int main(void)
{
    test_prace2();
    test_thd1_xps();
    test_thd1_cmd_and_regedit();
    if (g_fail == 0) {
        printf("TEST_THD1_PRACE2_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_THD1_PRACE2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
