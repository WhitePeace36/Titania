/*
 * Regression test for Hunt 47 P2 unification / zero-limits (H47-UNI-08, H47-UNI-09, H47-UNI-10):
 *  - H47-UNI-08: WdsUnpackCollection >65536 items + truncated payload rejection;
 *                urlmon IUri IPersistStream::Load >32 properties + truncated stream rejection;
 *                mfplat MFCreateURLFromPath long path;
 *  - H47-UNI-09: winsqlite3 SqliteTrampPool slot recycling across 600 auto_extension/cancel cycles,
 *                reset_auto_extension, and custom guest destructor callback;
 *  - H47-UNI-10: actctx 0-byte manifest clean rejection, file SetEndOfFile (tt_ftruncate_eintr),
 *                clipboard Empty/SetClipboardData (tt_ftruncate_eintr), eventlog Open/Report/Clear.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s (line %d, gle=%lu)\n", (msg), __LINE__, (unsigned long)GetLastError()); g_fail++; } \
} while (0)

/* ---- H47-UNI-08: WdsUnpackCollection (>65536 items) ---- */
typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    };
} WDS_DATA_T;

static void test_wds_collection(void)
{
    HMODULE h = LoadLibraryA("wdscore.dll");
    CHECK(h != NULL, "LoadLibrary(wdscore.dll)");
    if (!h) return;
    typedef void *(WINAPI *fn_unpack)(const void *);
    typedef BOOL (WINAPI *fn_get)(void *, DWORD, void *);
    typedef BOOL (WINAPI *fn_free)(void *);
    fn_unpack pUnpack = (fn_unpack)GetProcAddress(h, "WdsUnpackCollection");
    fn_get pGet = (fn_get)GetProcAddress(h, "WdsCollectionGetValue");
    fn_free pFree = (fn_free)GetProcAddress(h, "WdsFreeCollection");
    CHECK(pUnpack && pGet && pFree, "wdscore exports");
    if (!pUnpack || !pGet || !pFree) { FreeLibrary(h); return; }

    /* Build a binary WDSC payload with 70,000 UINT64 items (> old 65,536 cap). */
    const DWORD N = 70000u;
    size_t total = 8u + (size_t)N * 16u;
    BYTE *buf = (BYTE *)malloc(total);
    CHECK(buf != NULL, "malloc WDS payload");
    if (buf) {
        DWORD magic = 0x43534457u;
        memcpy(buf, &magic, 4);
        memcpy(buf + 4, &N, 4);
        for (DWORD i = 0; i < N; i++) {
            BYTE *p = buf + 8u + (size_t)i * 16u;
            DWORD ty = 5u; /* WDS_DATA_UINT64 */
            ULONGLONG val = 0x100000000ULL + i;
            DWORD blen = 0;
            memcpy(p, &ty, 4);
            memcpy(p + 4, &val, 8);
            memcpy(p + 12, &blen, 4);
        }
        WDS_DATA_T gd;
        memset(&gd, 0, sizeof gd);
        gd.dwType = 3u; /* WDS_DATA_BINARY */
        gd.cbSize = (DWORD)total;
        gd.pvData = buf;
        void *col = pUnpack(&gd);
        CHECK(col != NULL, "WdsUnpackCollection succeeds with 70000 items");
        if (col) {
            WDS_DATA_T out;
            memset(&out, 0, sizeof out);
            BOOL ok = pGet(col, N - 1u, &out);
            CHECK(ok && out.dwType == 5u && out.ullVal == 0x100000000ULL + (N - 1u),
                  "WdsCollectionGetValue reads item 69999");
            CHECK(pFree(col), "WdsFreeCollection");
        }
        /* Truncated payload claiming 70,000 items in 24 bytes must fail cleanly. */
        gd.cbSize = 24u;
        SetLastError(0);
        void *bad = pUnpack(&gd);
        CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "WdsUnpackCollection rejects truncated count");
        free(buf);
    }
    FreeLibrary(h);
}

/* ---- H47-UNI-08: urlmon IUri IPersistStream::Load (>32 properties) ---- */
static const GUID IID_IPersistStream_t = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IUri_t           = { 0xA39EE748, 0x6A27, 0x4817, { 0xA6,0xF2,0x13,0x91,0x4B,0xEF,0x58,0x90 } };

typedef struct IUri_v {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPropertyBSTR)(void *, DWORD, BSTR *, DWORD);
} IUri_v;
typedef struct { IUri_v *lpVtbl; } IUri_t;

typedef struct IPersistStream_v {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, IStream *);
    HRESULT (WINAPI *Save)(void *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
} IPersistStream_v;
typedef struct { IPersistStream_v *lpVtbl; } IPersistStream_t;

static void test_urlmon_iuri_persist(void)
{
    HMODULE hu = LoadLibraryA("urlmon.dll");
    CHECK(hu != NULL, "LoadLibrary(urlmon.dll)");
    if (!hu) return;
    typedef HRESULT (WINAPI *fn_create_uri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    fn_create_uri pCreateUri = (fn_create_uri)GetProcAddress(hu, "CreateUri");
    CHECK(pCreateUri != NULL, "CreateUri export");
    if (!pCreateUri) { FreeLibrary(hu); return; }

    IUri_t *uri = NULL;
    HRESULT hr = pCreateUri(L"https://init.invalid/", 0, 0, (void **)&uri);
    CHECK(SUCCEEDED(hr) && uri != NULL, "CreateUri initial");
    if (uri) {
        IPersistStream_t *ps = NULL;
        hr = uri->lpVtbl->QueryInterface(uri, &IID_IPersistStream_t, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "IUri QI IPersistStream");
        if (ps) {
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal");
            if (stm) {
                /* Header: 7 DWORDs + prop_count = 40 (> old 32 cap): 39 unknown props + RAW_URI (11). */
                DWORD hdr[7] = { 0, 0, 0, 0, 0, 0, 0 };
                DWORD prop_count = 40u;
                ULONG wr = 0;
                stm->lpVtbl->Write(stm, hdr, sizeof hdr, &wr);
                stm->lpVtbl->Write(stm, &prop_count, sizeof prop_count, &wr);
                for (DWORD i = 0; i < 39u; i++) {
                    DWORD ph[2] = { 1000u + i, 4u };
                    DWORD dummy = i;
                    stm->lpVtbl->Write(stm, ph, sizeof ph, &wr);
                    stm->lpVtbl->Write(stm, &dummy, sizeof dummy, &wr);
                }
                const WCHAR raw[] = L"https://example.org/h47?ok=1";
                DWORD raw_bytes = (DWORD)sizeof(raw);
                DWORD raw_ph[2] = { 11u /* Uri_PROPERTY_RAW_URI */, raw_bytes };
                stm->lpVtbl->Write(stm, raw_ph, sizeof raw_ph, &wr);
                stm->lpVtbl->Write(stm, raw, raw_bytes, &wr);

                LARGE_INTEGER z = { { 0, 0 } };
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                hr = ps->lpVtbl->Load(ps, stm);
                CHECK(SUCCEEDED(hr), "IPersistStream::Load succeeds with 40 properties");
                if (SUCCEEDED(hr)) {
                    BSTR got = NULL;
                    hr = uri->lpVtbl->GetPropertyBSTR(uri, 11u, &got, 0);
                    CHECK(SUCCEEDED(hr) && got != NULL && wcscmp(got, raw) == 0,
                          "IUri RAW_URI matches loaded 40-prop stream");
                    if (got) SysFreeString(got);
                }
                stm->lpVtbl->Release(stm);
            }

            /* Truncated stream with huge prop_count must fail cleanly on EOF. */
            IStream *bad_stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &bad_stm)) && bad_stm) {
                DWORD hdr[7] = { 0 };
                DWORD huge_count = 100000u;
                ULONG wr = 0;
                bad_stm->lpVtbl->Write(bad_stm, hdr, sizeof hdr, &wr);
                bad_stm->lpVtbl->Write(bad_stm, &huge_count, sizeof huge_count, &wr);
                LARGE_INTEGER z = { { 0, 0 } };
                bad_stm->lpVtbl->Seek(bad_stm, z, STREAM_SEEK_SET, NULL);
                hr = ps->lpVtbl->Load(ps, bad_stm);
                CHECK(FAILED(hr), "IPersistStream::Load fails cleanly on truncated huge prop_count");
                bad_stm->lpVtbl->Release(bad_stm);
            }
            ps->lpVtbl->Release(ps);
        }
        uri->lpVtbl->Release(uri);
    }
    FreeLibrary(hu);
}

/* ---- H47-UNI-08: mfplat MFCreateURLFromPath ---- */
static void test_mf_url_from_path(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    CHECK(hm != NULL, "LoadLibrary(mfplat.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_u)(const WCHAR *, WCHAR **);
    fn_u pMFCreateURLFromPath = (fn_u)GetProcAddress(hm, "MFCreateURLFromPath");
    CHECK(pMFCreateURLFromPath != NULL, "MFCreateURLFromPath export");
    if (pMFCreateURLFromPath) {
        WCHAR *url = NULL;
        HRESULT hr = pMFCreateURLFromPath(L"C:\\dir with spaces\\video file.mp4", &url);
        CHECK(SUCCEEDED(hr) && url != NULL && wcsncmp(url, L"file:///", 8) == 0,
              "MFCreateURLFromPath normal path");
        if (url) CoTaskMemFree(url);

        /* Long path (~4000 chars with spaces that expand 3x in URL percent-encoding). */
        WCHAR *longp = (WCHAR *)malloc(4200 * sizeof(WCHAR));
        if (longp) {
            wcscpy(longp, L"C:\\");
            for (int i = 3; i < 4000; i++) longp[i] = (i % 7 == 0) ? L' ' : L'a';
            longp[4000] = 0;
            url = NULL;
            hr = pMFCreateURLFromPath(longp, &url);
            CHECK(SUCCEEDED(hr) && url != NULL && wcsncmp(url, L"file:///", 8) == 0,
                  "MFCreateURLFromPath long path with percent expansion");
            if (url) CoTaskMemFree(url);
            free(longp);
        }
    }
    FreeLibrary(hm);
}

/* ---- H47-UNI-09: winsqlite3 SqliteTrampPool slot recycling & callbacks ---- */
static volatile LONG g_auto_ext_calls = 0;
static volatile LONG g_dtor_calls = 0;
static volatile LONG g_cb_b_calls = 0;
static volatile LONG g_cb_c_calls = 0;
static int (WINAPI *g_pAuto)(void (WINAPI *)(void)) = NULL;
static int (WINAPI *g_pCancel)(void (WINAPI *)(void)) = NULL;

static int WINAPI my_auto_ext(void *db, char **pzErr, const void *pApi)
{
    (void)db; (void)pzErr; (void)pApi;
    InterlockedIncrement(&g_auto_ext_calls);
    return 0; /* SQLITE_OK */
}

static int WINAPI my_auto_ext_b(void *db, char **pzErr, const void *pApi)
{
    (void)db; (void)pzErr; (void)pApi;
    InterlockedIncrement(&g_cb_b_calls);
    return 0;
}

static int WINAPI my_auto_ext_c(void *db, char **pzErr, const void *pApi)
{
    (void)db; (void)pzErr; (void)pApi;
    InterlockedIncrement(&g_cb_c_calls);
    return 0;
}

static int WINAPI my_auto_ext_a_mutator(void *db, char **pzErr, const void *pApi)
{
    (void)db; (void)pzErr; (void)pApi;
    /* Cancel cb_B and register cb_C while sqlite3_open is in-flight: cb_C must not steal cb_B's active slot. */
    if (g_pCancel) g_pCancel((void (WINAPI *)(void))my_auto_ext_b);
    if (g_pAuto) g_pAuto((void (WINAPI *)(void))my_auto_ext_c);
    return 0;
}

static void WINAPI my_dtor(void *p)
{
    (void)p;
    InterlockedIncrement(&g_dtor_calls);
}

static void test_winsqlite3_tramp_recycle(void)
{
    HMODULE hs = LoadLibraryA("winsqlite3.dll");
    CHECK(hs != NULL, "LoadLibrary(winsqlite3.dll)");
    if (!hs) return;

    typedef int (WINAPI *fn_open)(const char *, void **);
    typedef int (WINAPI *fn_close)(void *);
    typedef int (WINAPI *fn_auto_ext)(void (WINAPI *)(void));
    typedef int (WINAPI *fn_cancel_ext)(void (WINAPI *)(void));
    typedef void (WINAPI *fn_reset_ext)(void);
    typedef int (WINAPI *fn_prep)(void *, const char *, int, void **, const char **);
    typedef int (WINAPI *fn_bind_text)(void *, int, const char *, int, void (WINAPI *)(void *));
    typedef int (WINAPI *fn_fin)(void *);

    fn_open pOpen = (fn_open)GetProcAddress(hs, "sqlite3_open");
    fn_close pClose = (fn_close)GetProcAddress(hs, "sqlite3_close");
    fn_auto_ext pAuto = (fn_auto_ext)GetProcAddress(hs, "sqlite3_auto_extension");
    fn_cancel_ext pCancel = (fn_cancel_ext)GetProcAddress(hs, "sqlite3_cancel_auto_extension");
    fn_reset_ext pReset = (fn_reset_ext)GetProcAddress(hs, "sqlite3_reset_auto_extension");
    fn_prep pPrep = (fn_prep)GetProcAddress(hs, "sqlite3_prepare_v2");
    fn_bind_text pBind = (fn_bind_text)GetProcAddress(hs, "sqlite3_bind_text");
    fn_fin pFin = (fn_fin)GetProcAddress(hs, "sqlite3_finalize");

    CHECK(pOpen && pClose && pAuto && pCancel && pReset && pPrep && pBind && pFin, "winsqlite3 exports");
    if (!pOpen || !pClose || !pAuto || !pCancel || !pReset || !pPrep || !pBind || !pFin) {
        FreeLibrary(hs);
        return;
    }

    /* Synthesize 200 distinct executable WINAPI stubs and cycle register/cancel 3 rounds (600 > 128 slots/page). */
    BYTE *stubs = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stubs != NULL, "VirtualAlloc stubs");
    if (stubs) {
        for (int i = 0; i < 200; i++) {
            BYTE *s = stubs + i * 16;
#ifdef _WIN64
            /* xor eax, eax; ret */
            s[0] = 0x31; s[1] = 0xC0; s[2] = 0xC3;
#else
            /* xor eax, eax; ret 12 (3 WINAPI args) */
            s[0] = 0x31; s[1] = 0xC0; s[2] = 0xC2; s[3] = 0x0C; s[4] = 0x00;
#endif
        }
        int reg_ok = 0, cancel_ok = 0;
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < 200; i++) {
                void (WINAPI *ep)(void) = (void (WINAPI *)(void))(stubs + i * 16);
                if (pAuto(ep) == 0) reg_ok++;
                if (pCancel(ep) == 1) cancel_ok++;
            }
        }
        CHECK(reg_ok == 600 && cancel_ok == 600, "600 sqlite3 auto_extension register/cancel cycles recycled cleanly");
        VirtualFree(stubs, 0, MEM_RELEASE);
    }

    /* Functional check: auto_extension fires when active, stops on cancel and reset. */
    g_auto_ext_calls = 0;
    CHECK(pAuto((void (WINAPI *)(void))my_auto_ext) == 0, "sqlite3_auto_extension(my_auto_ext)");
    void *db = NULL;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open #1");
    CHECK(g_auto_ext_calls == 1, "my_auto_ext invoked on open");
    if (db) {
        void *stmt = NULL;
        if (pPrep(db, "SELECT ?1", -1, &stmt, NULL) == 0 && stmt) {
            g_dtor_calls = 0;
            CHECK(pBind(stmt, 1, "hello", 5, my_dtor) == 0, "sqlite3_bind_text custom dtor");
            CHECK(pFin(stmt) == 0, "sqlite3_finalize");
            CHECK(g_dtor_calls == 1, "custom guest destructor invoked");
        }
        pClose(db);
    }

    CHECK(pCancel((void (WINAPI *)(void))my_auto_ext) == 1, "sqlite3_cancel_auto_extension returns 1");
    CHECK(pCancel((void (WINAPI *)(void))my_auto_ext) == 0, "second cancel returns 0");
    db = NULL;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open #2");
    CHECK(g_auto_ext_calls == 1, "cancelled auto_ext not invoked");
    if (db) pClose(db);

    CHECK(pAuto((void (WINAPI *)(void))my_auto_ext) == 0, "re-register auto_ext");
    pReset();
    db = NULL;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open #3");
    CHECK(g_auto_ext_calls == 1, "reset auto_ext not invoked");
    if (db) pClose(db);

    /* In-flight cancel + re-register must defer slot reuse so cb_C never hijacks cb_B's slot mid-open. */
    g_pAuto = pAuto;
    g_pCancel = pCancel;
    g_cb_b_calls = 0;
    g_cb_c_calls = 0;
    CHECK(pAuto((void (WINAPI *)(void))my_auto_ext_a_mutator) == 0, "register mutator A");
    CHECK(pAuto((void (WINAPI *)(void))my_auto_ext_b) == 0, "register B");
    db = NULL;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open #4 (in-flight cancel+register)");
    if (db) pClose(db);
    CHECK(g_cb_b_calls == 0, "cancelled B did not run");
    CHECK(g_cb_c_calls <= 1, "C never fired twice by hijacking B's retired slot");
    pReset();

    FreeLibrary(hs);
}

/* ---- H47-UNI-10: actctx 0-byte manifest, file SetEndOfFile, clipboard, eventlog ---- */
static void test_fd_io_unification(void)
{
    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n || n >= MAX_PATH) return;

    /* 1. 0-byte manifest file with CreateActCtxW fails cleanly without crash. */
    WCHAR mpath[MAX_PATH];
    if (GetTempFileNameW(tmpdir, L"h47", 0, mpath)) {
        ACTCTXW ac;
        memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ac);
        CHECK(hctx == INVALID_HANDLE_VALUE, "CreateActCtxW rejects 0-byte manifest cleanly");
        if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
        DeleteFileW(mpath);
    }

    /* 2. File SetEndOfFile (exercises file.cpp tt_ftruncate_eintr + tt_open_eintr). */
    WCHAR fpath[MAX_PATH];
    if (GetTempFileNameW(tmpdir, L"h47", 0, fpath)) {
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            const char msg[] = "0123456789ABCDEF";
            CHECK(WriteFile(hf, msg, 16, &wr, NULL) && wr == 16, "WriteFile 16B");
            CHECK(SetFilePointer(hf, 4096, NULL, FILE_BEGIN) == 4096, "SetFilePointer grow");
            CHECK(SetEndOfFile(hf), "SetEndOfFile grow 4096");
            CHECK(GetFileSize(hf, NULL) == 4096, "GetFileSize == 4096");
            CHECK(SetFilePointer(hf, 8, NULL, FILE_BEGIN) == 8, "SetFilePointer shrink");
            CHECK(SetEndOfFile(hf), "SetEndOfFile shrink 8");
            CHECK(GetFileSize(hf, NULL) == 8, "GetFileSize == 8");
            CloseHandle(hf);
        }
        DeleteFileW(fpath);
    }

    /* 3. Clipboard (exercises clipboard.cpp tt_ftruncate_eintr). */
    if (OpenClipboard(NULL)) {
        CHECK(EmptyClipboard(), "EmptyClipboard");
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg) {
            char *p = (char *)GlobalLock(hg);
            if (p) { strcpy(p, "h47-clip"); GlobalUnlock(hg); }
            HANDLE set = SetClipboardData(CF_TEXT, hg);
            CHECK(set != NULL, "SetClipboardData");
            if (!set) GlobalFree(hg);
        }
        CloseClipboard();
    }

    /* 4. EventLog (exercises eventlog.cpp tt_sync_parent_dir + tt_ftruncate_eintr). */
    HANDLE hel = RegisterEventSourceW(NULL, L"H47UniTestSrc");
    if (hel) {
        LPCWSTR strs[1] = { L"H47-UNI-10 eventlog test" };
        CHECK(ReportEventW(hel, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, strs, NULL), "ReportEventW");
        DeregisterEventSource(hel);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_wds_collection();
    test_urlmon_iuri_persist();
    test_mf_url_from_path();
    test_winsqlite3_tramp_recycle();
    test_fd_io_unification();
    CoUninitialize();

    if (g_fail) {
        printf("TEST_H47_P2_UNI08_09_10_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P2_UNI08_09_10_1440 OK\n");
    return 0;
}
