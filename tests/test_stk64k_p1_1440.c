/*
 * Regression test for SIB-STK64K P1 Tier 1B large guest-stack frames (Wave 1440):
 * Verifies that guest-callable APIs in loader, registry, hid, share, pipe,
 * mapi32, and rasapi32_pbk keep guest-thread stack consumption strictly bounded
 * on freshly created 4 KiB-commit threads (no >= 16 KiB single-frame blowups)
 * and succeed cleanly on 64 KiB-reserved stacks.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

static SIZE_T stack_committed_bytes(void)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    return (SIZE_T)((ULONG_PTR)tib->StackBase - (ULONG_PTR)tib->StackLimit);
}

struct small_wrap {
    LPTHREAD_START_ROUTINE fn;
    void *arg;
    SIZE_T before_bytes;
    SIZE_T after_bytes;
};

static DWORD WINAPI wrap_thread(void *p)
{
    struct small_wrap *w = (struct small_wrap *)p;
    w->before_bytes = stack_committed_bytes();
    DWORD r = w->fn(w->arg);
    w->after_bytes = stack_committed_bytes();
    return r;
}

static void run_on_small_stack(const char *label, LPTHREAD_START_ROUTINE fn, void *arg, SIZE_T max_commit)
{
    /* Fresh thread with 4 KiB initial commit (1-2 committed pages + guard pages + PROT_NONE below). */
    struct small_wrap w4 = { fn, arg, 0, 0 };
    HANDLE th = CreateThread(NULL, 4096, wrap_thread, &w4, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread(4096) failed: %lu", label, GetLastError());
    if (!th) return;
    DWORD wr = WaitForSingleObject(th, 15000);
    DWORD rc = 99;
    GetExitCodeThread(th, &rc);
    CloseHandle(th);
    CHECK(wr == WAIT_OBJECT_0 && rc == 0, "%s (4K commit): wait=%lu rc=0x%lx", label, wr, rc);
    CHECK(w4.after_bytes <= max_commit,
          "%s (4K commit): stack committed grew to %lu B (before=%lu B, max=%lu B)",
          label, (unsigned long)w4.after_bytes, (unsigned long)w4.before_bytes, (unsigned long)max_commit);

    /* Fresh thread with 64 KiB reserved stack. */
    struct small_wrap w64 = { fn, arg, 0, 0 };
    th = CreateThread(NULL, 65536, wrap_thread, &w64, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "%s: CreateThread(64K reserve) failed: %lu", label, GetLastError());
    if (!th) return;
    wr = WaitForSingleObject(th, 15000);
    rc = 99;
    GetExitCodeThread(th, &rc);
    CloseHandle(th);
    CHECK(wr == WAIT_OBJECT_0 && rc == 0, "%s (64K reserve): wait=%lu rc=0x%lx", label, wr, rc);
}

/* 1. loader.cpp: tt_load_library_impl + search_dll (was 15.5K/19.0K + 21.1K/20.8K = ~40 KiB) */
static DWORD WINAPI thr_loader_search(void *arg)
{
    (void)arg;
    SetLastError(0);
    HMODULE h = LoadLibraryA("nonexistent_stk64k_p1_1440_missing.dll");
    DWORD err = GetLastError();
    if (h != NULL || (err != ERROR_MOD_NOT_FOUND && err != ERROR_FILE_NOT_FOUND)) {
        printf("FAIL loader: h=%p err=%lu\n", (void *)h, err);
        return 1;
    }
    return 0;
}

/* 2. mapi32.cpp: MapiMemoryStream::Write & Read (was 16.5 KiB each, both fd & mem scopes) */
typedef struct IStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
} IStreamVtbl_;
typedef struct IStreamObj_ { const IStreamVtbl_ *lpVtbl; } IStreamObj_;

typedef HRESULT (WINAPI *pfn_OpenStreamOnFile)(void *, void *, ULONG, LPCSTR, LPCSTR, void **);

struct mapi_ctx {
    IStreamObj_ *stm;
    BYTE *wbuf;
    BYTE *rbuf;
    ULONG len;
};

static DWORD WINAPI thr_mapi_write(void *arg)
{
    struct mapi_ctx *c = (struct mapi_ctx *)arg;
    LARGE_INTEGER z; z.QuadPart = 0;
    c->stm->lpVtbl->Seek(c->stm, z, STREAM_SEEK_SET, NULL);
    ULONG nw = 0;
    HRESULT hr = c->stm->lpVtbl->Write(c->stm, c->wbuf, c->len, &nw);
    if (FAILED(hr) || nw != c->len) {
        printf("FAIL mapi write: hr=0x%lx nw=%lu\n", (unsigned long)hr, nw);
        return 1;
    }
    return 0;
}

static DWORD WINAPI thr_mapi_read(void *arg)
{
    struct mapi_ctx *c = (struct mapi_ctx *)arg;
    LARGE_INTEGER z; z.QuadPart = 0;
    c->stm->lpVtbl->Seek(c->stm, z, STREAM_SEEK_SET, NULL);
    memset(c->rbuf, 0, c->len);
    ULONG nr = 0;
    HRESULT hr = c->stm->lpVtbl->Read(c->stm, c->rbuf, c->len, &nr);
    if (FAILED(hr) || nr != c->len || memcmp(c->rbuf, c->wbuf, c->len) != 0) {
        printf("FAIL mapi read: hr=0x%lx nr=%lu\n", (unsigned long)hr, nr);
        return 1;
    }
    return 0;
}

static void test_mapi(const char *tmp_dir)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary(mapi32): %lu", GetLastError());
    if (!hm) return;
    pfn_OpenStreamOnFile pOpen = (pfn_OpenStreamOnFile)(void *)GetProcAddress(hm, "OpenStreamOnFile");
    CHECK(pOpen != NULL, "GetProcAddress(OpenStreamOnFile)");
    if (!pOpen) return;

    const ULONG N = 24576;
    BYTE *wb = (BYTE *)malloc(N);
    BYTE *rb = (BYTE *)malloc(N);
    for (ULONG i = 0; i < N; i++) wb[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    /* File-backed stream (fd_ >= 0) */
    char fpath[MAX_PATH];
    snprintf(fpath, sizeof fpath, "%s\\mapi_stk64k.bin", tmp_dir);
    void *stm_f = NULL;
    HRESULT hr = pOpen(NULL, NULL, 0x00001002u, fpath, NULL, &stm_f);
    CHECK(SUCCEEDED(hr) && stm_f != NULL, "OpenStreamOnFile(file): 0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stm_f) {
        struct mapi_ctx ctx = { (IStreamObj_ *)stm_f, wb, rb, N };
        run_on_small_stack("mapi_fd_write", thr_mapi_write, &ctx, 16384);
        run_on_small_stack("mapi_fd_read", thr_mapi_read, &ctx, 16384);
        ctx.stm->lpVtbl->Release(ctx.stm);
    }
    DeleteFileA(fpath);

    /* In-memory stream (fd_ < 0, tests second chunk[] scope in Read) */
    void *stm_m = NULL;
    hr = pOpen(NULL, NULL, 0, NULL, NULL, &stm_m);
    CHECK(SUCCEEDED(hr) && stm_m != NULL, "OpenStreamOnFile(mem): 0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stm_m) {
        struct mapi_ctx ctx = { (IStreamObj_ *)stm_m, wb, rb, N };
        run_on_small_stack("mapi_mem_write", thr_mapi_write, &ctx, 16384);
        run_on_small_stack("mapi_mem_read", thr_mapi_read, &ctx, 16384);
        ctx.stm->lpVtbl->Release(ctx.stm);
    }

    free(wb);
    free(rb);
}

/* 3. rasapi32_pbk.cpp: pbk::read_fd (was 16.4 KiB) */
typedef struct RASENTRYNAMEW_ {
    DWORD dwSize;
    WCHAR szEntryName[257];
    DWORD dwFlags;
    WCHAR szPhonebookPath[261];
} RASENTRYNAMEW_;
typedef DWORD (WINAPI *pfn_RasEnumEntriesW)(LPCWSTR, LPCWSTR, RASENTRYNAMEW_ *, DWORD *, DWORD *);

struct ras_ctx {
    pfn_RasEnumEntriesW fn;
    WCHAR pbk[MAX_PATH];
};

static DWORD WINAPI thr_ras_enum(void *arg)
{
    struct ras_ctx *c = (struct ras_ctx *)arg;
    RASENTRYNAMEW_ *ents = (RASENTRYNAMEW_ *)calloc(4, sizeof(RASENTRYNAMEW_));
    if (!ents) return 2;
    ents[0].dwSize = sizeof(RASENTRYNAMEW_);
    DWORD cb = 4 * sizeof(RASENTRYNAMEW_), cnt = 0;
    DWORD r = c->fn(NULL, c->pbk, ents, &cb, &cnt);
    int ok = (r == 0 && cnt == 1 && wcscmp(ents[0].szEntryName, L"Stk64kEntry") == 0);
    if (!ok) printf("FAIL ras: r=%lu cnt=%lu\n", r, cnt);
    free(ents);
    return ok ? 0 : 1;
}

static void test_ras(const char *tmp_dir)
{
    HMODULE hr = LoadLibraryA("rasapi32.dll");
    CHECK(hr != NULL, "LoadLibrary(rasapi32): %lu", GetLastError());
    if (!hr) return;
    pfn_RasEnumEntriesW pEnum = (pfn_RasEnumEntriesW)(void *)GetProcAddress(hr, "RasEnumEntriesW");
    CHECK(pEnum != NULL, "GetProcAddress(RasEnumEntriesW)");
    if (!pEnum) return;

    char pbk_a[MAX_PATH];
    snprintf(pbk_a, sizeof pbk_a, "%s\\test_stk64k.pbk", tmp_dir);
    HANDLE f = CreateFileA(pbk_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create pbk: %lu", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;
    const char *body = "[Stk64kEntry]\r\nType=1\r\nPhoneNumber=555-0100\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n";
    DWORD nw = 0;
    WriteFile(f, body, (DWORD)strlen(body), &nw, NULL);
    CloseHandle(f);

    struct ras_ctx ctx;
    ctx.fn = pEnum;
    MultiByteToWideChar(CP_UTF8, 0, pbk_a, -1, ctx.pbk, MAX_PATH);
    /* RasEnumEntriesW also calls tt_win_to_unix_ex (13.6 KiB, out-of-scope P2); keep <= 24 KiB on x64 / 20 KiB on i386. */
    run_on_small_stack("ras_pbk_read", thr_ras_enum, &ctx, sizeof(void *) == 8 ? 24576 : 20480);
    DeleteFileA(pbk_a);
}

/* 4. registry.cpp: load_text via RegLoadAppKeyW (was 19.0 KiB) */
typedef LONG (WINAPI *pfn_RegLoadAppKeyW)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);

struct reg_ctx {
    pfn_RegLoadAppKeyW fn;
    WCHAR hive[MAX_PATH];
};

static DWORD WINAPI thr_reg_load_app(void *arg)
{
    struct reg_ctx *c = (struct reg_ctx *)arg;
    HKEY hk = NULL;
    LONG r = c->fn(c->hive, &hk, KEY_READ, 0, 0);
    if (r != ERROR_SUCCESS || !hk) {
        printf("FAIL reg load_app: r=%ld\n", r);
        return 1;
    }
    HKEY sub = NULL;
    r = RegOpenKeyExW(hk, L"Sub", 0, KEY_READ, &sub);
    WCHAR val[32] = {0};
    DWORD cb = sizeof val, ty = 0;
    int ok = (r == ERROR_SUCCESS && sub &&
              RegQueryValueExW(sub, L"Val", NULL, &ty, (BYTE *)val, &cb) == ERROR_SUCCESS &&
              ty == REG_SZ && wcscmp(val, L"ok1440") == 0);
    if (!ok) printf("FAIL reg query: r=%ld ty=%lu\n", r, ty);
    if (sub) RegCloseKey(sub);
    RegCloseKey(hk);
    return ok ? 0 : 1;
}

static void test_registry(const char *tmp_dir)
{
    HMODULE ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "LoadLibrary(advapi32): %lu", GetLastError());
    if (!ha) return;
    pfn_RegLoadAppKeyW pLoad = (pfn_RegLoadAppKeyW)(void *)GetProcAddress(ha, "RegLoadAppKeyW");
    CHECK(pLoad != NULL, "GetProcAddress(RegLoadAppKeyW)");
    if (!pLoad) return;

    char hive_a[MAX_PATH];
    snprintf(hive_a, sizeof hive_a, "%s\\stk64k_app.reg", tmp_dir);
    HANDLE f = CreateFileA(hive_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create hive: %lu", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;
    const char *txt = "TITANIA REGISTRY 1\n\n[Sub]\n\"Val\"=\"ok1440\"\n";
    DWORD nw = 0;
    WriteFile(f, txt, (DWORD)strlen(txt), &nw, NULL);
    CloseHandle(f);

    struct reg_ctx ctx;
    ctx.fn = pLoad;
    MultiByteToWideChar(CP_UTF8, 0, hive_a, -1, ctx.hive, MAX_PATH);
    /* RegLoadAppKeyW calls load_text (was 19 KiB) + tt_win_to_unix_ex (13.6 KiB, out-of-scope P2). */
    run_on_small_stack("reg_load_text", thr_reg_load_app, &ctx, sizeof(void *) == 8 ? 24576 : 20480);
    DeleteFileA(hive_a);
}

/* 5. pipe.cpp: xpw_try_start_write (was 8.5 KiB) & ReadFile */
struct pipe_ctx {
    HANDLE hs, hc;
    BYTE *wbuf;
    DWORD len;
};

static DWORD WINAPI thr_pipe_xpw(void *arg)
{
    struct pipe_ctx *c = (struct pipe_ctx *)arg;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) return 1;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    DWORD nw = 0;
    BOOL ok = WriteFile(c->hs, c->wbuf, c->len, &nw, &ov);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok && err != ERROR_IO_PENDING) {
        printf("FAIL pipe write: err=%lu\n", err);
        CloseHandle(ev);
        return 1;
    }
    BYTE *rb = (BYTE *)malloc(c->len);
    DWORD got = 0;
    while (got < c->len) {
        DWORD nr = 0;
        if (!ReadFile(c->hc, rb + got, c->len - got, &nr, NULL) || nr == 0) {
            printf("FAIL pipe read: got=%lu err=%lu\n", got, GetLastError());
            free(rb);
            CloseHandle(ev);
            return 1;
        }
        got += nr;
    }
    if (!ok) {
        if (!GetOverlappedResult(c->hs, &ov, &nw, TRUE)) {
            printf("FAIL pipe ov: err=%lu\n", GetLastError());
            free(rb);
            CloseHandle(ev);
            return 1;
        }
    }
    int match = (nw == c->len && memcmp(rb, c->wbuf, c->len) == 0);
    if (!match) printf("FAIL pipe mismatch: nw=%lu\n", nw);
    free(rb);
    CloseHandle(ev);
    return match ? 0 : 1;
}

static void test_pipe(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\stk64k_p1_%lu", GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 4096, 4096, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipe: %lu", GetLastError());
    if (hs == INVALID_HANDLE_VALUE) return;
    HANDLE hc = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "CreateFile(pipe): %lu", GetLastError());
    if (hc == INVALID_HANDLE_VALUE) { CloseHandle(hs); return; }

    const DWORD N = 12288;
    BYTE *wb = (BYTE *)malloc(N);
    for (DWORD i = 0; i < N; i++) wb[i] = (BYTE)(i ^ 0x5Au);
    struct pipe_ctx ctx = { hs, hc, wb, N };
    run_on_small_stack("pipe_xpw_write", thr_pipe_xpw, &ctx, 16384);
    free(wb);
    CloseHandle(hc);
    CloseHandle(hs);
}

/* 6. share.cpp: tt_share_close -> for_each_lnk / doc_read via CloseHandle on delete-on-close file (was 8.5 KiB) */
struct share_ctx {
    HANDLE h;
};

static DWORD WINAPI thr_share_close(void *arg)
{
    struct share_ctx *c = (struct share_ctx *)arg;
    if (!CloseHandle(c->h)) {
        printf("FAIL share close: %lu\n", GetLastError());
        return 1;
    }
    return 0;
}

static void test_share(const char *dir)
{
    for (int mode = 0; mode < 2; mode++) {
        char p[MAX_PATH];
        snprintf(p, sizeof p, "%s\\share_stk64k_%lu_%d.tmp", dir, GetCurrentProcessId(), mode);
        HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE | DELETE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "share create: %lu", GetLastError());
        if (h == INVALID_HANDLE_VALUE) continue;
        DWORD nw = 0;
        WriteFile(h, "hi", 2, &nw, NULL);
        struct share_ctx ctx = { h };
        struct small_wrap w = { thr_share_close, &ctx, 0, 0 };
        HANDLE th = CreateThread(NULL, mode == 0 ? 4096 : 65536, wrap_thread, &w,
                                 mode == 0 ? 0 : STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th != NULL, "share CreateThread(%d): %lu", mode, GetLastError());
        if (th) {
            DWORD wr = WaitForSingleObject(th, 15000), rc = 99;
            GetExitCodeThread(th, &rc);
            CloseHandle(th);
            CHECK(wr == WAIT_OBJECT_0 && rc == 0, "share_close(%d): wait=%lu rc=0x%lx", mode, wr, rc);
            if (mode == 0) {
                CHECK(w.after_bytes <= 12288,
                      "share_close (4K commit): stack committed grew to %lu B (before=%lu B, max=12288 B)",
                      (unsigned long)w.after_bytes, (unsigned long)w.before_bytes);
            }
        } else {
            CloseHandle(h);
        }
        CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES, "share file still exists after delete-on-close");
        DeleteFileA(p);
    }
}

/* 7. hid.cpp: scan_one (was 18.0 KiB) via SetupDiGetClassDevsW(&hidGuid) with synthetic TITANIA_HID_ROOT */
typedef void (WINAPI *pfn_HidD_GetHidGuid)(GUID *);
typedef HANDLE (WINAPI *pfn_SetupDiGetClassDevsW)(const GUID *, LPCWSTR, HWND, DWORD);
typedef BOOL (WINAPI *pfn_SetupDiDestroyDeviceInfoList)(HANDLE);

struct hid_ctx {
    GUID guid;
    pfn_SetupDiGetClassDevsW pDevs;
    pfn_SetupDiDestroyDeviceInfoList pDestroy;
};

static DWORD WINAPI thr_hid_scan(void *arg)
{
    struct hid_ctx *c = (struct hid_ctx *)arg;
    HANDLE di = c->pDevs(&c->guid, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    if (di == INVALID_HANDLE_VALUE) {
        printf("FAIL hid SetupDiGetClassDevsW: %lu\n", GetLastError());
        return 1;
    }
    c->pDestroy(di);
    return 0;
}

static void test_hid(void)
{
    HMODULE hh = LoadLibraryA("hid.dll");
    HMODULE hs = LoadLibraryA("setupapi.dll");
    CHECK(hh != NULL && hs != NULL, "LoadLibrary(hid/setupapi)");
    if (!hh || !hs) return;
    pfn_HidD_GetHidGuid pGuid = (pfn_HidD_GetHidGuid)(void *)GetProcAddress(hh, "HidD_GetHidGuid");
    pfn_SetupDiGetClassDevsW pDevs = (pfn_SetupDiGetClassDevsW)(void *)GetProcAddress(hs, "SetupDiGetClassDevsW");
    pfn_SetupDiDestroyDeviceInfoList pDestroy = (pfn_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(hs, "SetupDiDestroyDeviceInfoList");
    CHECK(pGuid && pDevs && pDestroy, "GetProcAddress(hid/setupapi)");
    if (!pGuid || !pDevs || !pDestroy) return;

    struct hid_ctx ctx = { {0}, pDevs, pDestroy };
    pGuid(&ctx.guid);
    /* With synthetic TITANIA_HID_ROOT, scan_one() (was 18 KiB) + tt_hid_refresh() (was 4.8 KiB) runs here. */
    run_on_small_stack("hid_scan", thr_hid_scan, &ctx, 24576);
}

int main(void)
{
    char tmp_dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp_dir, tmp_dir);
    CHECK(n > 0 && n < sizeof tmp_dir, "GetTempPathA");
    char sub[MAX_PATH];
    snprintf(sub, sizeof sub, "%sstk64k_p1_%lu", tmp_dir, GetCurrentProcessId());
    CreateDirectoryA(sub, NULL);

    run_on_small_stack("loader_search", thr_loader_search, NULL, 24576);
    test_mapi(sub);
    test_ras(sub);
    test_registry(sub);
    test_pipe();
    test_share(sub);
    test_hid();

    RemoveDirectoryA(sub);
    if (fails == 0) {
        printf("TEST_STK64K_P1_1440 OK\n");
        return 0;
    }
    printf("TEST_STK64K_P1_1440 FAILED (%d)\n", fails);
    return 1;
}
