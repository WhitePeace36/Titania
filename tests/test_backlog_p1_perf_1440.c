/* Regression tests for RSL2-9, REGSP-7, STREAM-6, PRACE-2 (src/uring.cpp):
 *   rsl2_9              : RSL2-9 (chm_read_object stack frame fits well inside SCRIPT_STACK_KEEP = 32 KiB)
 *   rsl2_9_lowstack PATH: child helper binding a .chm moniker with ~38 KiB of stack remaining
 *   stream6 FILE        : STREAM-6 (large uncached read with last page or first+last pages cached still uses IOSQE_ASYNC)
 *   prace2              : PRACE-2 (concurrent overlapped ReadFile into shared PAGE_WRITECOPY page + PAGE_READONLY rejection)
 *   regsp7_serve        : REGSP-7 observer process (stdin commands: gu <val> / rchar / quit)
 *   regsp7_write VAL N  : REGSP-7 writer process (writes HKCU\Software\TTRegsp7\VAL = N and exits, compacting user.reg)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MB (1u << 20)
static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

/* ================================================================ RSL2-9 */

static const GUID kCLSID_MSITStore = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } };
static const char kChmPayload[] = "hello-chm-1440";

static void wr32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void wr64(BYTE *p, ULONGLONG v) { memcpy(p, &v, 8); }

static BOOL write_minimal_chm(const WCHAR *path)
{
    const DWORD hdr_len = 96;
    const DWORD dir_hdr_len = 84;
    const DWORD chunk_sz = 4096;
    const DWORD sec1_len = dir_hdr_len + chunk_sz;
    const DWORD content_off = hdr_len + sec1_len;
    const DWORD payload_len = (DWORD)(sizeof(kChmPayload) - 1);
    const DWORD total = content_off + payload_len;
    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return FALSE;

    memcpy(buf + 0, "ITSF", 4);
    wr32(buf + 4, 3);
    wr32(buf + 8, hdr_len);
    wr64(buf + 72, hdr_len);
    wr64(buf + 80, sec1_len);
    wr64(buf + 88, content_off);

    BYTE *dir = buf + hdr_len;
    memcpy(dir + 0, "ITSP", 4);
    wr32(dir + 8, dir_hdr_len);
    wr32(dir + 16, chunk_sz);

    BYTE *pmgl = dir + dir_hdr_len;
    memcpy(pmgl + 0, "PMGL", 4);
    const char *name = "/hello.txt";
    BYTE nlen = (BYTE)strlen(name);
    BYTE *e = pmgl + 20;
    *e++ = nlen;
    memcpy(e, name, nlen);
    e += nlen;
    *e++ = 0;               /* sec = 0 */
    *e++ = 0;               /* off = 0 */
    *e++ = (BYTE)payload_len;
    wr32(pmgl + 4, chunk_sz - (DWORD)(e - pmgl));

    memcpy(buf + content_off, kChmPayload, payload_len);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wn = 0;
    BOOL ok = WriteFile(hf, buf, total, &wn, NULL) && wn == total;
    CloseHandle(hf);
    free(buf);
    return ok;
}

static BOOL bind_and_verify_chm(IMoniker *mk, IBindCtx *bc)
{
    IStream *stm = NULL;
    HRESULT hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&stm);
    if (FAILED(hr) || !stm) {
        printf("BindToStorage failed: hr=0x%08lx\n", (unsigned long)hr);
        fflush(stdout);
        return FALSE;
    }
    char got[64] = { 0 };
    ULONG n = 0;
    hr = IStream_Read(stm, got, sizeof(got) - 1, &n);
    IStream_Release(stm);
    if (FAILED(hr) || n != sizeof(kChmPayload) - 1 || memcmp(got, kChmPayload, n) != 0) {
        printf("IStream_Read mismatch: hr=0x%08lx n=%lu got='%s'\n", (unsigned long)hr, (unsigned long)n, got);
        fflush(stdout);
        return FALSE;
    }
    return TRUE;
}

typedef struct {
    IMoniker *mk;
    IBindCtx *bc;
    BOOL ok;
    ULONG_PTR min_avail;
    ULONG_PTR stack_delta;
} LowStackCtx;

__attribute__((noinline))
static void burn_and_bind(ULONG_PTR low, ULONG_PTR target_avail, LowStackCtx *ctx, int depth)
{
    volatile BYTE pad[1024];
    pad[0] = (BYTE)depth;
    pad[1023] = (BYTE)(depth ^ 0x5A);
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR avail = (sp > low) ? (sp - low) : 0;
    if (avail > target_avail && depth < 4096) {
        burn_and_bind(low, target_avail, ctx, depth + 1);
        return;
    }
    ctx->min_avail = avail;
    ULONG_PTR lim_before = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
    ctx->ok = bind_and_verify_chm(ctx->mk, ctx->bc);
    ULONG_PTR lim_after = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
    ctx->stack_delta = (lim_before > lim_after) ? (lim_before - lim_after) : 0;
    (void)pad[0];
}

static DWORD WINAPI lowstack_worker(void *arg)
{
    const WCHAR *chm_path = (const WCHAR *)arg;
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 10;
    IBindCtx *bc = NULL;
    IParseDisplayName *pdn = NULL;
    IMoniker *mk = NULL;
    DWORD rc = 11;
    if (SUCCEEDED(CreateBindCtx(0, &bc)) &&
        SUCCEEDED(CoCreateInstance(&kCLSID_MSITStore, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn))) {
        WCHAR disp[MAX_PATH + 64];
        swprintf(disp, MAX_PATH + 64, L"@MSITStore:%ls::/hello.txt", chm_path);
        ULONG eaten = 0;
        if (SUCCEEDED(IParseDisplayName_ParseDisplayName(pdn, bc, disp, &eaten, &mk)) && mk) {
            /* Warm up COM/CreateStreamOnHGlobal on normal stack first. */
            if (!bind_and_verify_chm(mk, bc)) {
                rc = 12;
            } else {
                ULONG_PTR low = 0, high = 0;
                GetCurrentThreadStackLimits(&low, &high);
                /* Sweep remaining stack from 54 KiB down to 38 KiB (above Titania's lo+0x9000 quiet-reset
                 * floor, strictly below chm_read_object's old 49.4 KiB frame) and verify TEB.StackLimit
                 * growth during bind_and_verify_chm stays <= 16 KiB on fresh uncommitted pages. */
                BOOL all_ok = TRUE;
                for (ULONG_PTR want = 54 * 1024; want >= 38 * 1024 && all_ok; want -= 4096) {
                    LowStackCtx ctx = { mk, bc, FALSE, 0, 0 };
                    burn_and_bind(low, want, &ctx, 0);
                    if (!ctx.ok || ctx.min_avail > want + 2048 || ctx.stack_delta > 16 * 1024) {
                        printf("lowstack want=%lu failed: ok=%d avail=%lu delta=%lu\n",
                               (unsigned long)want, ctx.ok, (unsigned long)ctx.min_avail,
                               (unsigned long)ctx.stack_delta);
                        fflush(stdout);
                        all_ok = FALSE;
                    }
                }
                rc = all_ok ? 0 : 13;
            }
            IMoniker_Release(mk);
        }
        IParseDisplayName_Release(pdn);
    }
    if (bc) IBindCtx_Release(bc);
    CoUninitialize();
    return rc;
}

static int run_rsl2_9_lowstack(const char *chm_a)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    WCHAR chm_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, chm_a, -1, chm_w, MAX_PATH);
    /* 128 KiB reserved stack so ~38 KiB remaining is strictly below chm_read_object's old 49.4 KiB frame. */
    HANDLE th = CreateThread(NULL, 128 * 1024, lowstack_worker, chm_w, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!th) return 20;
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD code = 21;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    CloseHandle(th);
    return (int)code;
}

static void test_rsl2_9(void)
{
    WCHAR tmp[MAX_PATH], chm_w[MAX_PATH];
    char chm_a[MAX_PATH], self[MAX_PATH], cmd[MAX_PATH * 2 + 64];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(chm_w, MAX_PATH, L"%lsrsl2_9_%lu.chm", tmp, GetCurrentProcessId());
    CHECK(write_minimal_chm(chm_w), "write minimal .chm");
    WideCharToMultiByte(CP_ACP, 0, chm_w, -1, chm_a, sizeof(chm_a), NULL, NULL);
    GetModuleFileNameA(NULL, self, sizeof(self));
    snprintf(cmd, sizeof(cmd), "\"%s\" rsl2_9_lowstack \"%s\"", self, chm_a);

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn rsl2_9_lowstack");
    if (pi.hProcess) {
        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
        DWORD code = 999;
        if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
        else TerminateProcess(pi.hProcess, 998);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "RSL2-9 low-stack CHM bind: wait=%lu exit=0x%lx", w, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileW(chm_w);
    if (!fails) printf("TEST_BACKLOG_P1_PERF_1440 RSL2_9 OK\n");
}

/* ================================================================ STREAM-6 */

static ULONGLONG io_count(const char *field, int all)
{
    char b[512];
    DWORD n = 0;
    HANDLE f = CreateFileA(all ? "Z:\\proc\\self\\io" : "Z:\\proc\\thread-self\\io",
                           GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, sizeof(b) - 1, &n, NULL) && n, "read /proc io");
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    b[n] = 0;
    char *p = strstr(b, field);
    CHECK(p != NULL, "missing field %s", field);
    return p ? strtoull(p + strlen(field) + 2, NULL, 10) : 0;
}

static void warm_page(const char *file, DWORD off)
{
    BYTE pg[4096];
    DWORD n = 0;
    HANDLE s = CreateFileA(file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "open warm %s", file);
    if (s == INVALID_HANDLE_VALUE) return;
    SetFilePointer(s, (LONG)off, NULL, FILE_BEGIN);
    CHECK(ReadFile(s, pg, sizeof(pg), &n, NULL) && n == sizeof(pg), "warm read off=%lu", off);
    CloseHandle(s);
}

static void test_stream6(const char *file)
{
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *want = (BYTE *)VirtualAlloc(NULL, 4 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf && want, "VirtualAlloc 4MB");
    if (!buf || !want) return;
    memset(buf, 0, 4 * MB);
    memset(want, 0, 4 * MB);

    HANDLE h = CreateFileA(file, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && ev != NULL, "open overlapped %s", file);

    /* Case A: ONLY the last page of [0, 4MB) is in page cache (the exact STREAM-6 bug). */
    warm_page(file, 4 * MB - 4096);
    {
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        ov.Offset = 0;
        ResetEvent(ev);
        ULONGLONG all0 = io_count("read_bytes", 1), own0 = io_count("read_bytes", 0);
        BOOL r = ReadFile(h, buf, 4 * MB, NULL, &ov);
        DWORD err = r ? 0 : GetLastError();
        ULONGLONG own = io_count("read_bytes", 0) - own0;
        DWORD n = 0;
        if (!r && err == ERROR_IO_PENDING) r = GetOverlappedResult(h, &ov, &n, TRUE);
        ULONGLONG all = io_count("read_bytes", 1) - all0;
        printf("stream6 last-page-cached: all=%llu KB own=%llu KB err=%lu n=%lu\n",
               all >> 10, own >> 10, err, n);
        CHECK(err == ERROR_IO_PENDING, "STREAM-6 case A expected PENDING, got err=%lu", err);
        CHECK(r && n == 4 * MB, "STREAM-6 case A result r=%d n=%lu", r, n);
        CHECK(all >= 2 * MB, "STREAM-6 case A file was cached (all=%llu KB)", all >> 10);
        CHECK(own == 0, "STREAM-6 case A ReadFile fetched %llu KB synchronously on caller thread", own >> 10);

        HANDLE s = CreateFileA(file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(s != INVALID_HANDLE_VALUE && ReadFile(s, want, 4 * MB, &n, NULL) && n == 4 * MB &&
              !memcmp(buf, want, 4 * MB), "STREAM-6 case A data match");
        if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    }

    /* Case B: first AND last pages of [6MB, 10MB) are cached, middle is NOT. */
    warm_page(file, 6 * MB);
    warm_page(file, 10 * MB - 4096);
    {
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        ov.Offset = 6 * MB;
        ResetEvent(ev);
        ULONGLONG all0 = io_count("read_bytes", 1), own0 = io_count("read_bytes", 0);
        BOOL r = ReadFile(h, buf, 4 * MB, NULL, &ov);
        DWORD err = r ? 0 : GetLastError();
        ULONGLONG own = io_count("read_bytes", 0) - own0;
        DWORD n = 0;
        if (!r && err == ERROR_IO_PENDING) r = GetOverlappedResult(h, &ov, &n, TRUE);
        ULONGLONG all = io_count("read_bytes", 1) - all0;
        printf("stream6 first+last-cached: all=%llu KB own=%llu KB err=%lu n=%lu\n",
               all >> 10, own >> 10, err, n);
        CHECK(err == ERROR_IO_PENDING, "STREAM-6 case B expected PENDING, got err=%lu", err);
        CHECK(r && n == 4 * MB, "STREAM-6 case B result r=%d n=%lu", r, n);
        CHECK(all >= 2 * MB, "STREAM-6 case B file was cached (all=%llu KB)", all >> 10);
        CHECK(own == 0, "STREAM-6 case B ReadFile fetched %llu KB synchronously on caller thread", own >> 10);

        HANDLE s = CreateFileA(file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        SetFilePointer(s, 6 * MB, NULL, FILE_BEGIN);
        CHECK(s != INVALID_HANDLE_VALUE && ReadFile(s, want, 4 * MB, &n, NULL) && n == 4 * MB &&
              !memcmp(buf, want, 4 * MB), "STREAM-6 case B data match");
        if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    }

    /* Case C: [0, 4MB) is now fully cached -> fast synchronous completion still works. */
    {
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        ov.Offset = 0;
        ResetEvent(ev);
        DWORD n = 0;
        BOOL r = ReadFile(h, buf, 4 * MB, &n, &ov);
        CHECK(r && n == 4 * MB, "STREAM-6 case C fully cached sync read r=%d n=%lu", r, n);
    }

    CloseHandle(ev);
    CloseHandle(h);
    VirtualFree(buf, 0, MEM_RELEASE);
    VirtualFree(want, 0, MEM_RELEASE);
    if (!fails) printf("TEST_BACKLOG_P1_PERF_1440 STREAM6 OK\n");
}

/* ================================================================ PRACE-2 (src/uring.cpp) */

typedef struct {
    OVERLAPPED ov;
    BOOL done;
    DWORD err;
    DWORD bytes;
} CowExOv;

static VOID WINAPI cow_ex_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    CowExOv *c = (CowExOv *)ov;
    c->err = err;
    c->bytes = bytes;
    c->done = TRUE;
}

typedef struct {
    HANDLE h;
    BYTE *base;
    int pages;
    int idx;
    volatile LONG *ready;
    volatile LONG *go;
    volatile LONG *done;
    int fails;
} UringCowArg;

static DWORD WINAPI uring_cow_worker(void *arg)
{
    UringCowArg *a = (UringCowArg *)arg;
    BYTE want_b = (BYTE)(0xA1 + a->idx);
    for (int r = 0; r < a->pages; r++) {
        /* Walk backwards so vm's sequential cow_open_ahead_locked does not pre-open pages. */
        int pg_idx = a->pages - 1 - r;
        BYTE *dst = a->base + (size_t)pg_idx * 4096 + (size_t)a->idx * 512;
        CowExOv cov;
        memset(&cov, 0, sizeof(cov));
        cov.ov.Offset = (DWORD)(a->idx * 64);
        InterlockedIncrement(a->ready);
        while (InterlockedCompareExchange(a->go, 0, 0) <= r) { /* tight spin */ }
        /* ReadFileEx enters tt_uring_file_io directly without pre-touching buf via tt_mem_writable. */
        BOOL ok = ReadFileEx(a->h, dst, 64, &cov.ov, cow_ex_apc);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) {
            while (!cov.done) SleepEx(100, TRUE);
            err = cov.err;
            ok = (err == 0);
        }
        if (!ok || cov.bytes != 64 || dst[0] != want_b || dst[63] != want_b) {
            a->fails++;
            if (a->fails <= 2)
                printf("PRACE-2 round %d th %d: ok=%d n=%lu err=%lu b=%02x (want %02x)\n",
                       r, a->idx, ok, cov.bytes, err, dst[0], want_b);
        }
        InterlockedIncrement(a->done);
    }
    return 0;
}

static DWORD WINAPI uring_cow_worker_single(void *arg)
{
    UringCowArg *a = (UringCowArg *)arg;
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE want_b = (BYTE)(0xA1 + a->idx);
    BYTE *dst = a->base + (size_t)a->idx * 512;
    for (int r = 0; r < a->pages; r++) {
        ov.Offset = (DWORD)(a->idx * 64);
        ov.OffsetHigh = 0;
        ResetEvent(ov.hEvent);
        InterlockedIncrement(a->ready);
        while (InterlockedCompareExchange(a->go, 0, 0) <= r) {}
        DWORD n = 0;
        BOOL ok = ReadFile(a->h, dst, 64, &n, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = GetOverlappedResult(a->h, &ov, &n, TRUE);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok || n != 64 || dst[0] != want_b || dst[63] != want_b) {
            a->fails++;
            if (a->fails <= 2)
                printf("PRACE-2 pause round %d th %d: ok=%d n=%lu err=%lu b=%02x (want %02x)\n",
                       r, a->idx, ok, n, err, dst[0], want_b);
        }
        InterlockedIncrement(a->done);
    }
    CloseHandle(ov.hEvent);
    return 0;
}

static void test_prace2(void)
{
    WCHAR tmp[MAX_PATH], map_fp[MAX_PATH], src_fp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(map_fp, MAX_PATH, L"%lsprace2_u_map_%lu.bin", tmp, GetCurrentProcessId());
    swprintf(src_fp, MAX_PATH, L"%lsprace2_u_src_%lu.bin", tmp, GetCurrentProcessId());

    enum { PAGES = 512, THS = 4 };
    HANDLE mf = CreateFileW(map_fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    BYTE z[4096];
    memset(z, 0x55, sizeof(z));
    DWORD wn = 0;
    for (int i = 0; i < PAGES; i++) WriteFile(mf, z, sizeof(z), &wn, NULL);

    HANDLE sf_w = CreateFileW(src_fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BYTE sdata[256];
    for (int k = 0; k < THS; k++) memset(sdata + k * 64, (BYTE)(0xA1 + k), 64);
    WriteFile(sf_w, sdata, sizeof(sdata), &wn, NULL);
    CloseHandle(sf_w);

    HANDLE hs[THS];
    for (int k = 0; k < THS; k++) {
        hs[k] = CreateFileW(src_fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hs[k] != INVALID_HANDLE_VALUE, "open overlapped %d", k);
    }
    HANDLE m = CreateFileMappingW(mf, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    BYTE *base = (BYTE *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0);
    CHECK(base != NULL, "setup PRACE-2 map");

    int cow_fails = 0;
    if (base) {
        volatile LONG ready = 0, go = 0, done = 0;
        UringCowArg args[THS];
        HANDLE ts[THS];
        for (int k = 0; k < THS; k++) {
            args[k].h = hs[k];
            args[k].base = base;
            args[k].pages = PAGES;
            args[k].idx = k;
            args[k].ready = &ready;
            args[k].go = &go;
            args[k].done = &done;
            args[k].fails = 0;
            ts[k] = CreateThread(NULL, 0, uring_cow_worker, &args[k], 0, NULL);
        }
        for (int r = 0; r < PAGES; r++) {
            while (InterlockedCompareExchange(&ready, 0, 0) < (LONG)(r + 1) * THS) { /* wait all ready */ }
            InterlockedIncrement(&go);
            while (InterlockedCompareExchange(&done, 0, 0) < (LONG)(r + 1) * THS) { /* wait all done */ }
        }
        WaitForMultipleObjects(THS, ts, TRUE, 5000);
        for (int k = 0; k < THS; k++) {
            CloseHandle(ts[k]);
            cow_fails += args[k].fails;
        }
        CHECK(cow_fails == 0, "PRACE-2 uring concurrent CoW reads failed %d times", cow_fails);
        UnmapViewOfFile(base);
    }

    /* Negative control: truly PAGE_READONLY page must still fail with ERROR_NOACCESS / STATUS_ACCESS_VIOLATION. */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(ro && VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "setup PAGE_READONLY");
    if (ro) {
        CowExOv cov;
        memset(&cov, 0, sizeof(cov));
        BOOL r = ReadFileEx(hs[0], ro, 64, &cov.ov, cow_ex_apc);
        DWORD err = r ? 0 : GetLastError();
        if (r) {
            while (!cov.done) SleepEx(100, TRUE);
            err = cov.err;
            r = (err == 0);
        }
        CHECK(!r && err == ERROR_NOACCESS, "PRACE-2 PAGE_READONLY must fail with ERROR_NOACCESS (r=%d err=%lu)", r, err);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    CloseHandle(m);
    CloseHandle(mf);
    for (int k = 0; k < THS; k++) if (hs[k] != INVALID_HANDLE_VALUE) CloseHandle(hs[k]);
    DeleteFileW(src_fp);
    if (!fails) printf("TEST_BACKLOG_P1_PERF_1440 PRACE2 OK\n");
}

static void test_prace2_pause(void)
{
    /* Deterministic PRACE-2 trigger using existing TITANIA_TEST_IO_PAUSE=0,0,50 + TITANIA_IO_URING=always:
     * 4 worker threads pass tt_mem_writable and pause at tt_test_io_pause(2) just before submit_locked;
     * while paused, main re-maps base as fresh armed PAGE_WRITECOPY (FILE_MAP_COPY). All 4 SQEs then
     * hit -EFAULT in io_uring across rings[0..3], so only the first reaper sees tt_vm_cow_materialize()==true. */
    WCHAR tmp[MAX_PATH], map_fp[MAX_PATH], src_fp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(map_fp, MAX_PATH, L"%lsprace2_p_map_%lu.bin", tmp, GetCurrentProcessId());
    swprintf(src_fp, MAX_PATH, L"%lsprace2_p_src_%lu.bin", tmp, GetCurrentProcessId());

    enum { ROUNDS = 16, THS = 4 };
    HANDLE mf = CreateFileW(map_fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    BYTE z[4096];
    memset(z, 0x55, sizeof(z));
    DWORD wn = 0;
    WriteFile(mf, z, sizeof(z), &wn, NULL);

    HANDLE sf_w = CreateFileW(src_fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BYTE sdata[256];
    for (int k = 0; k < THS; k++) memset(sdata + k * 64, (BYTE)(0xA1 + k), 64);
    WriteFile(sf_w, sdata, sizeof(sdata), &wn, NULL);
    CloseHandle(sf_w);

    HANDLE hs[THS];
    for (int k = 0; k < THS; k++) {
        hs[k] = CreateFileW(src_fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hs[k] != INVALID_HANDLE_VALUE, "open paused overlapped %d", k);
    }
    HANDLE m = CreateFileMappingW(mf, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    BYTE *base = (BYTE *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 4096);
    CHECK(base != NULL, "setup PRACE-2 pause map");

    int cow_fails = 0;
    if (base) {
        volatile LONG ready = 0, go = 0, done = 0;
        UringCowArg args[THS];
        HANDLE ts[THS];
        for (int k = 0; k < THS; k++) {
            args[k].h = hs[k];
            args[k].base = base;
            args[k].pages = ROUNDS;
            args[k].idx = k;
            args[k].ready = &ready;
            args[k].go = &go;
            args[k].done = &done;
            args[k].fails = 0;
            ts[k] = CreateThread(NULL, 0, uring_cow_worker_single, &args[k], 0, NULL);
        }
        for (int r = 0; r < ROUNDS; r++) {
            while (InterlockedCompareExchange(&ready, 0, 0) < (LONG)(r + 1) * THS) {}
            InterlockedIncrement(&go);
            /* All 4 workers enter ReadFile, pass tt_mem_writable, and pause 50ms at tt_test_io_pause(2). */
            Sleep(15);
            CHECK(UnmapViewOfFile(base), "UnmapViewOfFile r=%d", r);
            BYTE *re = (BYTE *)MapViewOfFileEx(m, FILE_MAP_COPY, 0, 0, 4096, base);
            CHECK(re == base, "MapViewOfFileEx r=%d got=%p want=%p", r, re, base);
            while (InterlockedCompareExchange(&done, 0, 0) < (LONG)(r + 1) * THS) {}
        }
        WaitForMultipleObjects(THS, ts, TRUE, 5000);
        for (int k = 0; k < THS; k++) {
            CloseHandle(ts[k]);
            cow_fails += args[k].fails;
        }
        CHECK(cow_fails == 0, "PRACE-2 paused CoW race failed %d times", cow_fails);
        UnmapViewOfFile(base);
    }

    CloseHandle(m);
    CloseHandle(mf);
    for (int k = 0; k < THS; k++) if (hs[k] != INVALID_HANDLE_VALUE) CloseHandle(hs[k]);
    DeleteFileW(src_fp);
    if (!fails) printf("TEST_BACKLOG_P1_PERF_1440 PRACE2_PAUSE OK\n");
}

/* ================================================================ REGSP-7 */

#define REGSP7_KEY "Software\\TTRegsp7"

static int run_regsp7_serve(void)
{
    HKEY k = NULL;
    DWORD v = 1;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, REGSP7_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) ||
        RegSetValueExA(k, "Old", 0, REG_DWORD, (const BYTE *)&v, sizeof(v))) {
        printf("ERR prep\n");
        fflush(stdout);
        return 1;
    }
    RegCloseKey(k);
    printf("READY\n");
    fflush(stdout);

    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        char cmd[32] = { 0 }, name[128] = { 0 };
        if (sscanf(line, "%31s %127s", cmd, name) < 1) continue;
        if (!strcmp(cmd, "quit")) break;
        if (!strcmp(cmd, "gu")) {
            DWORD out = 0, sz = sizeof(out);
            LONG r = RegGetValueA(HKEY_CURRENT_USER, REGSP7_KEY, name, RRF_RT_REG_DWORD, NULL, &out, &sz);
            if (r == ERROR_SUCCESS) printf("VAL %lu\n", (unsigned long)out);
            else printf("ERR %ld\n", (long)r);
            fflush(stdout);
        }
    }
    return 0;
}

static int run_regsp7_write(const char *name, DWORD val)
{
    HKEY k = NULL;
    LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, REGSP7_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    if (!r) {
        r = RegSetValueExA(k, name, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
        RegCloseKey(k);
    }
    return r ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s rsl2_9 | rsl2_9_lowstack PATH | stream6 FILE | prace2 | regsp7_serve | regsp7_write NAME VAL\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "rsl2_9")) {
        test_rsl2_9();
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "rsl2_9_lowstack") && argc >= 3) {
        return run_rsl2_9_lowstack(argv[2]);
    }
    if (!strcmp(argv[1], "stream6") && argc >= 3) {
        test_stream6(argv[2]);
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "prace2")) {
        test_prace2();
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "prace2_pause")) {
        test_prace2_pause();
        return fails ? 1 : 0;
    }
    if (!strcmp(argv[1], "regsp7_serve")) {
        return run_regsp7_serve();
    }
    if (!strcmp(argv[1], "regsp7_write") && argc >= 4) {
        return run_regsp7_write(argv[2], (DWORD)strtoul(argv[3], NULL, 10));
    }
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
