/* Regression tests for COM-DATALOSS-P2P3:
 *   tda1   TDA-1   URLDownloadToFileA/W preserves existing file on write/stream failure
 *   stl6   STL-6   Transacted CFB IStorage::Commit preserves rewrites & handles nodes realloc in WriteAt
 *   ktm4   KTM-4   Multi-file CommitTransaction killed mid-commit recovers atomically (with TRV-1..4 guards)
 *   clr55b CLR-55b OCSP gets half timeout budget for CRL fallback + negative cache avoids repeated stalls
 *   h7s10  H7S-10  IFolderView2::GetSortColumns/SetSortColumns/GetSortColumnCount
 *   scro4  SCRO-4  ADODB Connection/Command/Recordset/Parameter/Record/Fields/Field/Parameters/Properties/Errors IDispatch
 *   own5b  OWN-5b  SAFEARRAY cLocks >= 0xFFFF for Copy/CopyData/PutElement/GetElement across VT_I4/VT_BSTR/VT_VARIANT/VT_UNKNOWN
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CERT_REVOCATION_PARA_HAS_EXTRA_FIELDS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail, g_checks;
#define CHECK(cond, fmt, ...) do { \
    DWORD gle_ = GetLastError(); g_checks++; \
    if (!(cond)) { \
        g_fail++; \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); \
    } \
} while (0)

static WCHAR g_dir[MAX_PATH], g_self[MAX_PATH];

static const WCHAR *in_dir(WCHAR *buf, const WCHAR *name)
{
    swprintf(buf, MAX_PATH, L"%ls\\%ls", g_dir, name);
    return buf;
}

static BOOL write_file(const WCHAR *p, const void *d, DWORD n)
{
    HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, d, n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}

static BOOL file_holds(const WCHAR *p, const void *d, DWORD n)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD sz = GetFileSize(h, NULL);
    if (sz != n) { CloseHandle(h); return FALSE; }
    BYTE *b = (BYTE *)malloc(n ? n : 1);
    DWORD got = 0;
    BOOL ok = b && ReadFile(h, b, n, &got, NULL) && got == n && (!n || memcmp(b, d, n) == 0);
    free(b);
    CloseHandle(h);
    return ok;
}

static BOOL file_exists(const WCHAR *p)
{
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

/* ================================================================== TDA-1 */
typedef HRESULT (WINAPI *pfn_URLDownloadToFileW)(IUnknown *, LPCWSTR, LPCWSTR, DWORD, void *);
typedef HRESULT (WINAPI *pfn_URLDownloadToFileA)(IUnknown *, LPCSTR, LPCSTR, DWORD, void *);

static void test_tda1(const WCHAR *src_override)
{
    HMODULE hUrlmon = LoadLibraryA("urlmon.dll");
    CHECK(hUrlmon != NULL, "LoadLibrary urlmon.dll");
    if (!hUrlmon) return;
    pfn_URLDownloadToFileW dlW = (pfn_URLDownloadToFileW)(void *)GetProcAddress(hUrlmon, "URLDownloadToFileW");
    pfn_URLDownloadToFileA dlA = (pfn_URLDownloadToFileA)(void *)GetProcAddress(hUrlmon, "URLDownloadToFileA");
    CHECK(dlW && dlA, "URLDownloadToFileA/W exports");
    if (!dlW || !dlA) return;

    if (src_override) {
        /* Running under RLIMIT_FSIZE=8192 with a pre-created 32KB source file */
        WCHAR dst[MAX_PATH], url[MAX_PATH + 32], newdst[MAX_PATH];
        in_dir(dst, L"tda1_existing.dat");
        in_dir(newdst, L"tda1_fresh.dat");
        const char *orig = "KEEP-THIS-EXISTING-CONTENT";
        CHECK(write_file(dst, orig, (DWORD)strlen(orig)), "tda1 create existing");
        DeleteFileW(newdst);

        swprintf(url, MAX_PATH + 32, L"file:///%ls", src_override);
        for (WCHAR *q = url; *q; q++) if (*q == L'\\') *q = L'/';

        HRESULT hr = dlW(NULL, url, dst, 0, NULL);
        CHECK(FAILED(hr), "tda1 fsize-limited download should fail (hr=0x%08lx)", (unsigned long)hr);
        CHECK(file_exists(dst), "tda1 existing file must NOT be deleted on failed download");
        CHECK(file_holds(dst, orig, (DWORD)strlen(orig)), "tda1 existing file content must remain intact");

        /* Check no stray .tt-tmp.* files remain */
        WCHAR pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        in_dir(pat, L"tda1_existing.dat.tt-tmp.*");
        HANDLE hf = FindFirstFileW(pat, &fd);
        CHECK(hf == INVALID_HANDLE_VALUE, "tda1 no leftover .tt-tmp file");
        if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

        /* Non-existent target failing mid-write should not leave a partial file */
        hr = dlW(NULL, url, newdst, 0, NULL);
        CHECK(FAILED(hr), "tda1 fresh fsize-limited download should fail");
        CHECK(!file_exists(newdst), "tda1 fresh target cleaned up on failure");

        DeleteFileW(dst);
        return;
    }

    /* Normal success & edge cases */
    WCHAR src[MAX_PATH], dst[MAX_PATH], ro[MAX_PATH], lk[MAX_PATH], url[MAX_PATH + 32];
    in_dir(src, L"tda1_src.dat");
    in_dir(dst, L"tda1_dst.dat");
    in_dir(ro, L"tda1_ro.dat");
    in_dir(lk, L"tda1_lk.dat");
    const char *old_s = "OLD-PAYLOAD-1234";
    const char *new_s = "NEW-DOWNLOADED-PAYLOAD-567890";
    CHECK(write_file(src, new_s, (DWORD)strlen(new_s)), "tda1 write src");
    CHECK(write_file(dst, old_s, (DWORD)strlen(old_s)), "tda1 write dst");

    swprintf(url, MAX_PATH + 32, L"file:///%ls", src);
    for (WCHAR *q = url; *q; q++) if (*q == L'\\') *q = L'/';

    HRESULT hr = dlW(NULL, url, dst, 0, NULL);
    CHECK(hr == S_OK, "tda1 normal overwrite W hr=0x%08lx", (unsigned long)hr);
    CHECK(file_holds(dst, new_s, (DWORD)strlen(new_s)), "tda1 dst has new content");

    /* URLDownloadToFileA */
    char urlA[MAX_PATH * 2], dstA[MAX_PATH * 2];
    WideCharToMultiByte(CP_ACP, 0, url, -1, urlA, sizeof urlA, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dst, -1, dstA, sizeof dstA, NULL, NULL);
    CHECK(write_file(dst, old_s, (DWORD)strlen(old_s)), "tda1 reset dst");
    hr = dlA(NULL, urlA, dstA, 0, NULL);
    CHECK(hr == S_OK && file_holds(dst, new_s, (DWORD)strlen(new_s)), "tda1 normal overwrite A hr=0x%08lx", (unsigned long)hr);

    /* Read-only target must not be overwritten */
    CHECK(write_file(ro, old_s, (DWORD)strlen(old_s)), "tda1 write ro");
    SetFileAttributesW(ro, FILE_ATTRIBUTE_READONLY);
    hr = dlW(NULL, url, ro, 0, NULL);
    CHECK(FAILED(hr), "tda1 read-only target fails hr=0x%08lx", (unsigned long)hr);
    CHECK(file_holds(ro, old_s, (DWORD)strlen(old_s)), "tda1 read-only target preserved");
    SetFileAttributesW(ro, FILE_ATTRIBUTE_NORMAL);

    /* Exclusively locked target must not be overwritten */
    CHECK(write_file(lk, old_s, (DWORD)strlen(old_s)), "tda1 write lk");
    HANDLE hlk = CreateFileW(lk, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hlk != INVALID_HANDLE_VALUE, "tda1 open exclusive");
    hr = dlW(NULL, url, lk, 0, NULL);
    CHECK(FAILED(hr), "tda1 locked target fails hr=0x%08lx", (unsigned long)hr);
    CloseHandle(hlk);
    CHECK(file_holds(lk, old_s, (DWORD)strlen(old_s)), "tda1 locked target preserved");

    /* Target open with FILE_SHARE_READ|FILE_SHARE_WRITE (no FILE_SHARE_DELETE) must also fail and stay intact */
    hlk = CreateFileW(lk, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hlk != INVALID_HANDLE_VALUE, "tda1 open share_rw no_share_delete");
    hr = dlW(NULL, url, lk, 0, NULL);
    CHECK(FAILED(hr), "tda1 share_rw (no delete) target fails hr=0x%08lx", (unsigned long)hr);
    CloseHandle(hlk);
    CHECK(file_holds(lk, old_s, (DWORD)strlen(old_s)), "tda1 share_rw target preserved");

    DeleteFileW(src); DeleteFileW(dst); DeleteFileW(ro); DeleteFileW(lk);
}

/* ================================================================== STL-6 */
typedef struct {
    ILockBytesVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    SIZE_T len, cap;
    IStorage *stg;
    IStream *stm;
    int armed;
    int writes_seen;
    int reentered;
    HRESULT reenter_hr;
} ReentLockBytes;

static HRESULT WINAPI rlb_QI(ILockBytes *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ILockBytes)) {
        ILockBytes_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rlb_AddRef(ILockBytes *iface)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI rlb_Release(ILockBytes *iface)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) { free(s->buf); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI rlb_ReadAt(ILockBytes *iface, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    ULONG got = 0;
    if (off.QuadPart < s->len) {
        SIZE_T avail = s->len - (SIZE_T)off.QuadPart;
        got = cb < avail ? cb : (ULONG)avail;
        if (got) memcpy(pv, s->buf + (SIZE_T)off.QuadPart, got);
    }
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI rlb_WriteAt(ILockBytes *iface, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    SIZE_T end = (SIZE_T)off.QuadPart + cb;
    if (end > s->cap) {
        SIZE_T nc = s->cap ? s->cap * 2 : 65536;
        while (nc < end) nc *= 2;
        BYTE *nb = (BYTE *)realloc(s->buf, nc);
        if (!nb) return STG_E_MEDIUMFULL;
        memset(nb + s->cap, 0, nc - s->cap);
        s->buf = nb; s->cap = nc;
    }
    if (cb) memcpy(s->buf + (SIZE_T)off.QuadPart, pv, cb);
    if (end > s->len) s->len = end;
    if (pcbWritten) *pcbWritten = cb;

    if (s->armed && !s->reentered && ++s->writes_seen >= 2) {
        s->reentered = 1;
        /* Rewrite S1 AND create 40 sibling streams to force Overlay::nodes reallocation during Commit! */
        LARGE_INTEGER z = { { 0, 0 } };
        ULONG wr = 0;
        HRESULT hr = IStream_Seek(s->stm, z, STREAM_SEEK_SET, NULL);
        if (SUCCEEDED(hr)) hr = IStream_Write(s->stm, "v2-during-writeat", 17, &wr);
        for (int i = 0; SUCCEEDED(hr) && i < 40; i++) {
            WCHAR nm[32];
            swprintf(nm, 32, L"Extra%02d", i);
            IStream *es = NULL;
            hr = IStorage_CreateStream(s->stg, nm, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &es);
            if (SUCCEEDED(hr) && es) {
                if (i == 0) hr = IStream_Write(es, "extra-zero-data", 15, &wr);
                IStream_Release(es);
            }
        }
        s->reenter_hr = hr;
    }
    return S_OK;
}
static HRESULT WINAPI rlb_Flush(ILockBytes *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI rlb_SetSize(ILockBytes *iface, ULARGE_INTEGER cb)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    if (cb.QuadPart > s->cap) {
        SIZE_T nc = (SIZE_T)cb.QuadPart;
        BYTE *nb = (BYTE *)realloc(s->buf, nc);
        if (!nb) return STG_E_MEDIUMFULL;
        memset(nb + s->cap, 0, nc - s->cap);
        s->buf = nb; s->cap = nc;
    }
    if (cb.QuadPart > s->len) memset(s->buf + s->len, 0, (SIZE_T)cb.QuadPart - s->len);
    s->len = (SIZE_T)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI rlb_LockRegion(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI rlb_UnlockRegion(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI rlb_Stat(ILockBytes *iface, STATSTG *p, DWORD f)
{
    ReentLockBytes *s = (ReentLockBytes *)iface;
    (void)f;
    memset(p, 0, sizeof *p);
    p->type = STGTY_LOCKBYTES;
    p->cbSize.QuadPart = s->len;
    return S_OK;
}
static ILockBytesVtbl g_rlb_vtbl = {
    rlb_QI, rlb_AddRef, rlb_Release, rlb_ReadAt, rlb_WriteAt,
    rlb_Flush, rlb_SetSize, rlb_LockRegion, rlb_UnlockRegion, rlb_Stat
};

static void test_stl6(void)
{
    ReentLockBytes *lb = (ReentLockBytes *)calloc(1, sizeof *lb);
    lb->lpVtbl = &g_rlb_vtbl;
    lb->refs = 1;

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes((ILockBytes *)lb,
        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
    CHECK(hr == S_OK && stg, "stl6 StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (!stg) { ILockBytes_Release((ILockBytes *)lb); return; }

    IStream *s1 = NULL;
    hr = IStorage_CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1);
    CHECK(hr == S_OK && s1, "stl6 CreateStream S1");
    ULONG wr = 0;
    CHECK(IStream_Write(s1, "v1-initial-data!!", 17, &wr) == S_OK && wr == 17, "stl6 initial write");

    /* Arm reentrant WriteAt before first Commit */
    lb->stg = stg;
    lb->stm = s1;
    lb->armed = 1;
    hr = IStorage_Commit(stg, STGC_DEFAULT);
    lb->armed = 0;
    CHECK(hr == S_OK, "stl6 first Commit hr=0x%08lx", (unsigned long)hr);
    CHECK(lb->reentered == 1 && lb->reenter_hr == S_OK, "stl6 WriteAt reentered=%d hr=0x%08lx", lb->reentered, (unsigned long)lb->reenter_hr);

    /* Immediately after first Commit: S1 MUST still hold the rewrite done during WriteAt (finish() must NOT drop it!) */
    char got[32] = { 0 };
    ULONG rd = 0;
    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(IStream_Seek(s1, z, STREAM_SEEK_SET, NULL) == S_OK, "stl6 seek S1");
    CHECK(IStream_Read(s1, got, 17, &rd) == S_OK && rd == 17, "stl6 read S1 rd=%lu", (unsigned long)rd);
    CHECK(memcmp(got, "v2-during-writeat", 17) == 0, "stl6 S1 after Commit got='%.17s' expected='v2-during-writeat'", got);

    /* Second Commit persists the reentrant changes, then close and reopen to verify compound file integrity */
    hr = IStorage_Commit(stg, STGC_DEFAULT);
    CHECK(hr == S_OK, "stl6 second Commit hr=0x%08lx", (unsigned long)hr);
    IStream_Release(s1);
    IStorage_Release(stg);

    IStorage *stg2 = NULL;
    hr = StgOpenStorageOnILockBytes((ILockBytes *)lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg2);
    CHECK(hr == S_OK && stg2, "stl6 reopen after Commit hr=0x%08lx", (unsigned long)hr);
    if (stg2) {
        IStream *rs1 = NULL, *re0 = NULL;
        hr = IStorage_OpenStream(stg2, L"S1", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &rs1);
        CHECK(hr == S_OK && rs1, "stl6 reopen S1 hr=0x%08lx", (unsigned long)hr);
        if (rs1) {
            memset(got, 0, sizeof got); rd = 0;
            CHECK(IStream_Read(rs1, got, 17, &rd) == S_OK && rd == 17 && memcmp(got, "v2-during-writeat", 17) == 0,
                  "stl6 reopened S1='%.17s'", got);
            IStream_Release(rs1);
        }
        hr = IStorage_OpenStream(stg2, L"Extra00", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &re0);
        CHECK(hr == S_OK && re0, "stl6 reopen Extra00 hr=0x%08lx", (unsigned long)hr);
        if (re0) {
            memset(got, 0, sizeof got); rd = 0;
            CHECK(IStream_Read(re0, got, 15, &rd) == S_OK && rd == 15 && memcmp(got, "extra-zero-data", 15) == 0,
                  "stl6 reopened Extra00='%.15s'", got);
            IStream_Release(re0);
        }
        IStorage_Release(stg2);
    }
    ILockBytes_Release((ILockBytes *)lb);
}

/* ================================================================== KTM-4 */
typedef HANDLE (WINAPI *pfn_CreateTransaction)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef BOOL (WINAPI *pfn_CommitTransaction)(HANDLE);
typedef HANDLE (WINAPI *pfn_CreateFileTransactedW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);
typedef BOOL (WINAPI *pfn_DeleteFileTransactedW)(LPCWSTR, HANDLE);

static int ktm4_child(const WCHAR *sub, int mode)
{
    HMODULE hk = LoadLibraryA("ktmw32.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateTransaction createTx = (pfn_CreateTransaction)(void *)GetProcAddress(hk, "CreateTransaction");
    pfn_CommitTransaction commitTx = (pfn_CommitTransaction)(void *)GetProcAddress(hk, "CommitTransaction");
    pfn_CreateFileTransactedW cfTx = (pfn_CreateFileTransactedW)(void *)GetProcAddress(hk32, "CreateFileTransactedW");
    pfn_DeleteFileTransactedW dfTx = (pfn_DeleteFileTransactedW)(void *)GetProcAddress(hk32, "DeleteFileTransactedW");
    if (!createTx || !commitTx || !cfTx || !dfTx) return 10;

    HANDLE tx = createTx(NULL, NULL, 0, 0, 0, 0, NULL);
    if (tx == INVALID_HANDLE_VALUE) return 11;

    WCHAR p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
    swprintf(p1, MAX_PATH, L"%ls\\a.dat", sub);
    swprintf(p2, MAX_PATH, L"%ls\\b.dat", sub);
    swprintf(p3, MAX_PATH, L"%ls\\c.dat", sub);

    DWORD w = 0;
    HANDLE h1 = cfTx(p1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
    if (h1 == INVALID_HANDLE_VALUE || !WriteFile(h1, "NEW_A", 5, &w, NULL) || w != 5) return 12;
    CloseHandle(h1);

    if (mode != 3) {
        HANDLE h2 = cfTx(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
        if (h2 == INVALID_HANDLE_VALUE || !WriteFile(h2, "NEW_B", 5, &w, NULL) || w != 5) return 13;
        CloseHandle(h2);
    }
    if (mode == 0 || mode == 3) {
        if (!dfTx(p3, tx)) return 14;
    }
    commitTx(tx);
    CloseHandle(tx);
    return 0;
}

static DWORD run_ktm_child(const WCHAR *sub, int mode)
{
    WCHAR cmd[MAX_PATH * 2 + 64];
    swprintf(cmd, MAX_PATH * 2 + 64, L"\"%ls\" ktm4_child \"%ls\" %d", g_self, sub, mode);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    SetEnvironmentVariableA("TITANIA_TEST_KTM_KILL_MID", "1");
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("TITANIA_TEST_KTM_KILL_MID", NULL);
    if (!ok) return 999;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 998;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static int count_ktm_tmps(const WCHAR *sub)
{
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\.tt_ktm_*", sub);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do n++; while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return n;
}

static void trigger_ktm_recover(void)
{
    HMODULE hk = LoadLibraryA("ktmw32.dll");
    pfn_CreateTransaction createTx = (pfn_CreateTransaction)(void *)GetProcAddress(hk, "CreateTransaction");
    if (!createTx) return;
    HANDLE tx = createTx(NULL, NULL, 0, 0, 0, 0, NULL);
    if (tx != INVALID_HANDLE_VALUE) CloseHandle(tx);
}

static void test_ktm4(void)
{
    WCHAR sub[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];

    /* Case A: killed mid-commit -> recovery completes all writes & deletes and cleans .tt_ktm_* */
    in_dir(sub, L"ktm4_a");
    CreateDirectoryW(sub, NULL);
    swprintf(p1, MAX_PATH, L"%ls\\a.dat", sub);
    swprintf(p2, MAX_PATH, L"%ls\\b.dat", sub);
    swprintf(p3, MAX_PATH, L"%ls\\c.dat", sub);
    CHECK(write_file(p1, "OLD_A", 5) && write_file(p2, "OLD_B", 5) && write_file(p3, "OLD_C", 5), "ktm4 A setup");
    DWORD ec = run_ktm_child(sub, 0);
    CHECK(ec == 99, "ktm4 A child killed mid-commit ec=%lu", (unsigned long)ec);
    /* Before recovery: transaction was half-committed (c.dat is last so still exists) */
    CHECK(file_exists(p3), "ktm4 A half-committed before recovery");
    trigger_ktm_recover();
    CHECK(file_holds(p1, "NEW_A", 5), "ktm4 A a.dat recovered to NEW_A");
    CHECK(file_holds(p2, "NEW_B", 5), "ktm4 A b.dat recovered to NEW_B");
    CHECK(!file_exists(p3), "ktm4 A c.dat recovered (deleted)");
    CHECK(count_ktm_tmps(sub) == 0, "ktm4 A no leftover .tt_ktm_* (got %d)", count_ktm_tmps(sub));

    /* Case B (TRV-3): open file held by another handle must NOT be replaced during recovery; recovers after close */
    in_dir(sub, L"ktm4_b");
    CreateDirectoryW(sub, NULL);
    swprintf(p1, MAX_PATH, L"%ls\\a.dat", sub);
    swprintf(p2, MAX_PATH, L"%ls\\b.dat", sub);
    CHECK(write_file(p1, "OLD_A", 5) && write_file(p2, "OLD_B", 5), "ktm4 B setup");
    ec = run_ktm_child(sub, 1);
    CHECK(ec == 99, "ktm4 B child killed mid-commit ec=%lu", (unsigned long)ec);
    /* Find whichever file is still OLD and hold it open */
    const WCHAR *still_old = file_holds(p2, "OLD_B", 5) ? p2 : p1;
    const char *old_expect = (still_old == p2) ? "OLD_B" : "OLD_A";
    HANDLE hOpen = CreateFileW(still_old, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hOpen != INVALID_HANDLE_VALUE, "ktm4 B hold target open");
    trigger_ktm_recover();
    CHECK(file_holds(still_old, old_expect, 5), "ktm4 B TRV-3 open target NOT replaced while held open");
    CloseHandle(hOpen);
    trigger_ktm_recover();
    CHECK(file_holds(p1, "NEW_A", 5) && file_holds(p2, "NEW_B", 5), "ktm4 B recovers cleanly after handle closed");
    CHECK(count_ktm_tmps(sub) == 0, "ktm4 B no leftover .tt_ktm_*");

    /* Case C (TRV-1/TRV-2): target replaced by user before recovery -> recovery aborts without losing user file or stage */
    in_dir(sub, L"ktm4_c");
    CreateDirectoryW(sub, NULL);
    swprintf(p1, MAX_PATH, L"%ls\\a.dat", sub);
    swprintf(p2, MAX_PATH, L"%ls\\b.dat", sub);
    CHECK(write_file(p1, "OLD_A", 5) && write_file(p2, "OLD_B", 5), "ktm4 C setup");
    ec = run_ktm_child(sub, 1);
    CHECK(ec == 99, "ktm4 C child killed mid-commit ec=%lu", (unsigned long)ec);
    const WCHAR *unplaced = file_holds(p2, "OLD_B", 5) ? p2 : p1;
    DeleteFileW(unplaced);
    CHECK(write_file(unplaced, "USER_NEW", 8), "ktm4 C user replaced unplaced target");
    trigger_ktm_recover();
    CHECK(file_holds(unplaced, "USER_NEW", 8), "ktm4 C TRV-1/2 user replacement preserved");
    CHECK(count_ktm_tmps(sub) >= 1, "ktm4 C TRV-2 staged new content NOT unlinked when aborted");

    /* Case D (TRV-4): deleted target replaced by a new file before recovery -> NOT deleted */
    in_dir(sub, L"ktm4_d");
    CreateDirectoryW(sub, NULL);
    swprintf(p1, MAX_PATH, L"%ls\\a.dat", sub);
    swprintf(p3, MAX_PATH, L"%ls\\c.dat", sub);
    CHECK(write_file(p1, "OLD_A", 5) && write_file(p3, "OLD_C", 5), "ktm4 D setup");
    ec = run_ktm_child(sub, 3);
    CHECK(ec == 99, "ktm4 D child killed mid-commit ec=%lu", (unsigned long)ec);
    DeleteFileW(p3);
    CHECK(write_file(p3, "FRESH_C", 7), "ktm4 D user recreated c.dat");
    trigger_ktm_recover();
    CHECK(file_holds(p3, "FRESH_C", 7), "ktm4 D TRV-4 recreated c.dat NOT deleted by recovery");
}

/* ================================================================== CLR-55b */
typedef struct {
    SOCKET lsock;
    volatile LONG stop;
    volatile LONG hits;
    const BYTE *crl_der;
    DWORD crl_len;
    volatile LONG blackhole;
} RevServer;

static DWORD WINAPI rev_server_thread(void *arg)
{
    RevServer *srv = (RevServer *)arg;
    SOCKET held[32];
    int nheld = 0;
    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->lsock, &rfds);
        struct timeval tv = { 0, 20000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(srv->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        InterlockedIncrement(&srv->hits);
        if (InterlockedCompareExchange(&srv->blackhole, 0, 0)) {
            if (nheld < 32) held[nheld++] = c;
            else closesocket(c);
        } else {
            char req[1024];
            recv(c, req, sizeof req, 0);
            char hdr[256];
            int hl = snprintf(hdr, sizeof hdr,
                "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                (unsigned long)srv->crl_len);
            send(c, hdr, hl, 0);
            if (srv->crl_len) send(c, (const char *)srv->crl_der, (int)srv->crl_len, 0);
            closesocket(c);
        }
    }
    for (int i = 0; i < nheld; i++) closesocket(held[i]);
    return 0;
}

static SOCKET start_server(RevServer *srv, HANDLE *hth, unsigned short *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 8) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int sl = sizeof sa;
    getsockname(s, (struct sockaddr *)&sa, &sl);
    *port_out = ntohs(sa.sin_port);
    srv->lsock = s;
    srv->stop = 0;
    srv->hits = 0;
    *hth = CreateThread(NULL, 0, rev_server_thread, srv, 0, NULL);
    return s;
}

static PCCERT_CONTEXT make_leaf_cert(HCRYPTPROV hProv, PCCERT_CONTEXT ca, const WCHAR *ocsp_url, const WCHAR *crl_url)
{
    CERT_EXTENSION exts[2];
    DWORD nexts = 0;
    BYTE *aia_der = NULL, *cdp_der = NULL;

    if (ocsp_url) {
        CERT_ACCESS_DESCRIPTION ad;
        memset(&ad, 0, sizeof ad);
        ad.pszAccessMethod = (LPSTR)"1.3.6.1.5.5.7.48.1"; /* szOID_PKIX_OCSP */
        ad.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
        ad.AccessLocation.pwszURL = (LPWSTR)ocsp_url;
        CERT_AUTHORITY_INFO_ACCESS aia = { 1, &ad };
        DWORD cb = 0;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, 0, NULL, NULL, &cb)) {
            aia_der = (BYTE *)malloc(cb);
            if (aia_der && CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, 0, NULL, aia_der, &cb)) {
                exts[nexts].pszObjId = (LPSTR)"1.3.6.1.5.5.7.1.1";
                exts[nexts].fCritical = FALSE;
                exts[nexts].Value.cbData = cb;
                exts[nexts].Value.pbData = aia_der;
                nexts++;
            }
        }
    }
    if (crl_url) {
        CERT_ALT_NAME_ENTRY ae;
        memset(&ae, 0, sizeof ae);
        ae.dwAltNameChoice = CERT_ALT_NAME_URL;
        ae.pwszURL = (LPWSTR)crl_url;
        CRL_DIST_POINT dp;
        memset(&dp, 0, sizeof dp);
        dp.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
        dp.DistPointName.FullName.cAltEntry = 1;
        dp.DistPointName.FullName.rgAltEntry = &ae;
        CRL_DIST_POINTS_INFO dpi = { 1, &dp };
        DWORD cb = 0;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dpi, 0, NULL, NULL, &cb)) {
            cdp_der = (BYTE *)malloc(cb);
            if (cdp_der && CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dpi, 0, NULL, cdp_der, &cb)) {
                exts[nexts].pszObjId = (LPSTR)"2.5.29.31";
                exts[nexts].fCritical = FALSE;
                exts[nexts].Value.cbData = cb;
                exts[nexts].Value.pbData = cdp_der;
                nexts++;
            }
        }
    }

    BYTE subj_buf[256];
    DWORD subj_cb = sizeof subj_buf;
    CertStrToNameA(X509_ASN_ENCODING, "CN=CLR55B Leaf", CERT_X500_NAME_STR, NULL, subj_buf, &subj_cb, NULL);

    static BYTE serial[4] = { 0x11, 0x22, 0x33, 0x01 };
    serial[3]++;
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof serial;
    ci.SerialNumber.pbData = serial;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer = ca->pCertInfo->Subject;
    ci.Subject.cbData = subj_cb;
    ci.Subject.pbData = subj_buf;
    ci.NotBefore = ca->pCertInfo->NotBefore;
    ci.NotAfter = ca->pCertInfo->NotAfter;
    ci.SubjectPublicKeyInfo = ca->pCertInfo->SubjectPublicKeyInfo;
    ci.cExtension = nexts;
    ci.rgExtension = exts;

    CRYPT_ALGORITHM_IDENTIFIER sigAlg;
    memset(&sigAlg, 0, sizeof sigAlg);
    sigAlg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    DWORD der_cb = 0;
    PCCERT_CONTEXT leaf = NULL;
    if (CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
                                      &ci, &sigAlg, NULL, NULL, &der_cb)) {
        BYTE *der = (BYTE *)malloc(der_cb);
        if (der && CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
                                                 &ci, &sigAlg, NULL, der, &der_cb)) {
            leaf = CertCreateCertificateContext(X509_ASN_ENCODING, der, der_cb);
        }
        free(der);
    }
    free(aia_der);
    free(cdp_der);
    return leaf;
}

static void test_clr55b(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "clr55b WSAStartup");

    /* Create self-signed CA cert & acquire its private key */
    BYTE ca_subj[256];
    DWORD ca_subj_cb = sizeof ca_subj;
    CertStrToNameA(X509_ASN_ENCODING, "CN=CLR55B Test CA", CERT_X500_NAME_STR, NULL, ca_subj, &ca_subj_cb, NULL);
    CERT_NAME_BLOB ca_name = { ca_subj_cb, ca_subj };
    CRYPT_ALGORITHM_IDENTIFIER sigAlg;
    memset(&sigAlg, 0, sizeof sigAlg);
    sigAlg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    PCCERT_CONTEXT ca = CertCreateSelfSignCertificate(0, &ca_name, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(ca != NULL, "clr55b CA cert");
    if (!ca) { WSACleanup(); return; }
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hProv = 0;
    DWORD keySpec = 0;
    BOOL freeProv = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(ca, 0, NULL, &hProv, &keySpec, &freeProv) && hProv, "clr55b AcquireCAKey");
    if (!hProv) { CertFreeCertificateContext(ca); WSACleanup(); return; }

    /* Create signed valid empty CRL from CA */
    CRL_INFO crl_info;
    memset(&crl_info, 0, sizeof crl_info);
    crl_info.dwVersion = CRL_V2;
    crl_info.SignatureAlgorithm = sigAlg;
    crl_info.Issuer = ca->pCertInfo->Subject;
    GetSystemTimeAsFileTime(&crl_info.ThisUpdate);
    ULARGE_INTEGER nu;
    nu.LowPart = crl_info.ThisUpdate.dwLowDateTime;
    nu.HighPart = crl_info.ThisUpdate.dwHighDateTime;
    nu.QuadPart += 86400ULL * 10000000ULL; /* +1 day */
    crl_info.NextUpdate.dwLowDateTime = nu.LowPart;
    crl_info.NextUpdate.dwHighDateTime = nu.HighPart;

    DWORD crl_cb = 0;
    BYTE *crl_der = NULL;
    CHECK(CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED,
                                        &crl_info, &sigAlg, NULL, NULL, &crl_cb), "clr55b encode CRL size");
    crl_der = (BYTE *)malloc(crl_cb ? crl_cb : 1);
    CHECK(CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED,
                                        &crl_info, &sigAlg, NULL, crl_der, &crl_cb), "clr55b encode CRL");

    RevServer bh_srv, crl_srv;
    memset(&bh_srv, 0, sizeof bh_srv);
    memset(&crl_srv, 0, sizeof crl_srv);
    bh_srv.blackhole = 1;
    crl_srv.blackhole = 0;
    crl_srv.crl_der = crl_der;
    crl_srv.crl_len = crl_cb;

    HANDLE th_bh = NULL, th_crl = NULL;
    unsigned short bh_port = 0, crl_port = 0;
    CHECK(start_server(&bh_srv, &th_bh, &bh_port) != INVALID_SOCKET, "clr55b start blackhole");
    CHECK(start_server(&crl_srv, &th_crl, &crl_port) != INVALID_SOCKET, "clr55b start crl");

    WCHAR ocsp_url[128], crl_url[128], dead_crl_url[128];
    swprintf(ocsp_url, 128, L"http://127.0.0.1:%u/ocsp", (unsigned)bh_port);
    swprintf(crl_url, 128, L"http://127.0.0.1:%u/ca.crl", (unsigned)crl_port);
    swprintf(dead_crl_url, 128, L"http://127.0.0.1:%u/dead.crl", (unsigned)bh_port);

    /* Part A: Hanging OCSP must only consume half the timeout budget so working CRL fallback succeeds! */
    PCCERT_CONTEXT leaf_both = make_leaf_cert(hProv, ca, ocsp_url, crl_url);
    CHECK(leaf_both != NULL, "clr55b leaf_both");
    if (leaf_both) {
        CERT_REVOCATION_PARA rp;
        memset(&rp, 0, sizeof rp);
        rp.cbSize = sizeof rp;
        rp.pIssuerCert = ca;
        rp.dwUrlRetrievalTimeout = 600;
        CERT_REVOCATION_STATUS rs;
        memset(&rs, 0, sizeof rs);
        rs.cbSize = sizeof rs;
        void *ctxs[1] = { (void *)leaf_both };
        BOOL ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, &rp, &rs);
        CHECK(ok == TRUE && rs.dwError == 0, "clr55b OCSP-hang -> CRL fallback ok=%d err=0x%08lx (crl_hits=%ld)",
              ok, (unsigned long)rs.dwError, (long)crl_srv.hits);
        CHECK(crl_srv.hits >= 1, "clr55b CRL server was actually contacted (hits=%ld)", (long)crl_srv.hits);
        CertFreeCertificateContext(leaf_both);
    }

    /* Part B: Dead CRL server is negatively cached so 2nd check fails immediately without stalling */
    PCCERT_CONTEXT leaf_dead = make_leaf_cert(hProv, ca, NULL, dead_crl_url);
    CHECK(leaf_dead != NULL, "clr55b leaf_dead");
    if (leaf_dead) {
        CERT_REVOCATION_PARA rp;
        memset(&rp, 0, sizeof rp);
        rp.cbSize = sizeof rp;
        rp.pIssuerCert = ca;
        rp.dwUrlRetrievalTimeout = 300;
        CERT_REVOCATION_STATUS rs;
        void *ctxs[1] = { (void *)leaf_dead };

        LONG hits0 = bh_srv.hits;
        memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
        ULONGLONG t0 = GetTickCount64();
        BOOL ok1 = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, &rp, &rs);
        ULONGLONG dt1 = GetTickCount64() - t0;
        CHECK(!ok1 && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE, "clr55b 1st dead check offline (dt=%llu)", (unsigned long long)dt1);
        CHECK(bh_srv.hits > hits0, "clr55b 1st dead check hit wire");

        LONG hits1 = bh_srv.hits;
        memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
        t0 = GetTickCount64();
        BOOL ok2 = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, &rp, &rs);
        ULONGLONG dt2 = GetTickCount64() - t0;
        CHECK(!ok2 && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE, "clr55b 2nd dead check offline");
        CHECK(dt2 < 100 && bh_srv.hits == hits1,
              "clr55b 2nd dead check must hit negative cache (dt=%llums, wire_hits_delta=%ld)",
              (unsigned long long)dt2, (long)(bh_srv.hits - hits1));

        /* CRYPT_WIRE_ONLY_RETRIEVAL must bypass negative cache */
        HMODULE hcn = LoadLibraryA("cryptnet.dll");
        typedef BOOL (WINAPI *pfn_RetrW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, void *, void *);
        typedef BOOL (WINAPI *pfn_FlushTV)(LPCSTR, LPVOID, PCCERT_CONTEXT, DWORD, LPVOID);
        pfn_RetrW retrW = (pfn_RetrW)(void *)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
        pfn_FlushTV flushTV = (pfn_FlushTV)(void *)GetProcAddress(hcn, "CryptFlushTimeValidObject");
        if (retrW && flushTV) {
            void *obj = NULL;
            LONG hits2 = bh_srv.hits;
            CHECK(!retrW(dead_crl_url, CONTEXT_OID_CRL, 0, 200, &obj, NULL, NULL, NULL, NULL), "clr55b cached neg fail");
            CHECK(bh_srv.hits == hits2, "clr55b CryptRetrieveObjectByUrlW respects negative cache");

            CHECK(!retrW(dead_crl_url, CONTEXT_OID_CRL, CRYPT_WIRE_ONLY_RETRIEVAL, 150, &obj, NULL, NULL, NULL, NULL), "clr55b wire-only fail");
            CHECK(bh_srv.hits > hits2, "clr55b CRYPT_WIRE_ONLY_RETRIEVAL bypasses negative cache");

            /* CryptFlushTimeValidObject clears negative cache entry */
            CHECK(flushTV(TIME_VALID_OID_GET_CRL_FROM_CERT, (void *)leaf_dead, ca, 0, NULL), "clr55b CryptFlushTimeValidObject");
            LONG hits3 = bh_srv.hits;
            CHECK(!retrW(dead_crl_url, CONTEXT_OID_CRL, 0, 150, &obj, NULL, NULL, NULL, NULL), "clr55b post-flush fail");
            CHECK(bh_srv.hits > hits3, "clr55b CryptFlushTimeValidObject cleared negative cache");
        }
        CertFreeCertificateContext(leaf_dead);
    }

    /* Part C: Stale disk-cached CRL must respect negative cache on wire refresh failure */
    CRL_INFO stale_info;
    memset(&stale_info, 0, sizeof stale_info);
    stale_info.dwVersion = CRL_V2;
    stale_info.SignatureAlgorithm = sigAlg;
    stale_info.Issuer = ca->pCertInfo->Subject;
    {
        ULARGE_INTEGER tu, snu;
        tu.LowPart = crl_info.ThisUpdate.dwLowDateTime;
        tu.HighPart = crl_info.ThisUpdate.dwHighDateTime;
        tu.QuadPart -= 2ULL * 86400ULL * 10000000ULL;
        snu.QuadPart = tu.QuadPart + 86400ULL * 10000000ULL; /* expired 1 day ago */
        stale_info.ThisUpdate.dwLowDateTime = tu.LowPart;
        stale_info.ThisUpdate.dwHighDateTime = tu.HighPart;
        stale_info.NextUpdate.dwLowDateTime = snu.LowPart;
        stale_info.NextUpdate.dwHighDateTime = snu.HighPart;
    }
    DWORD stale_cb = 0;
    BYTE *stale_der = NULL;
    if (CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED,
                                      &stale_info, &sigAlg, NULL, NULL, &stale_cb) && stale_cb) {
        stale_der = (BYTE *)malloc(stale_cb);
        if (stale_der && CryptSignAndEncodeCertificate(hProv, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED,
                                                       &stale_info, &sigAlg, NULL, stale_der, &stale_cb)) {
            RevServer stale_srv;
            memset(&stale_srv, 0, sizeof stale_srv);
            stale_srv.crl_der = stale_der;
            stale_srv.crl_len = stale_cb;
            HANDLE th_stale = NULL;
            unsigned short stale_port = 0;
            if (start_server(&stale_srv, &th_stale, &stale_port) != INVALID_SOCKET) {
                WCHAR stale_url[128];
                swprintf(stale_url, 128, L"http://127.0.0.1:%u/stale.crl", (unsigned)stale_port);
                HMODULE hcn = LoadLibraryA("cryptnet.dll");
                typedef BOOL (WINAPI *pfn_RetrW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, void *, void *);
                pfn_RetrW retrW = (pfn_RetrW)(void *)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
                void *cached_crl = NULL;
                CHECK(retrW && retrW(stale_url, CONTEXT_OID_CRL, 0, 500, &cached_crl, NULL, NULL, NULL, NULL) && cached_crl,
                      "clr55b seed stale CRL into disk cache");
                if (cached_crl) CertFreeCRLContext((PCCRL_CONTEXT)cached_crl);

                /* Now turn the server into a blackhole while the expired CRL sits in the disk cache */
                InterlockedExchange(&stale_srv.blackhole, 1);
                PCCERT_CONTEXT leaf_stale = make_leaf_cert(hProv, ca, NULL, stale_url);
                CHECK(leaf_stale != NULL, "clr55b leaf_stale");
                if (leaf_stale) {
                    CERT_REVOCATION_PARA rp;
                    memset(&rp, 0, sizeof rp);
                    rp.cbSize = sizeof rp;
                    rp.pIssuerCert = ca;
                    rp.dwUrlRetrievalTimeout = 250;
                    CERT_REVOCATION_STATUS rs;
                    void *ctxs[1] = { (void *)leaf_stale };

                    LONG sh0 = stale_srv.hits;
                    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
                    BOOL ok1 = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, &rp, &rs);
                    CHECK(!ok1 && stale_srv.hits > sh0, "clr55b stale-cache 1st refresh attempts wire (ok=%d hits=%ld)",
                          ok1, (long)(stale_srv.hits - sh0));

                    LONG sh1 = stale_srv.hits;
                    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
                    ULONGLONG t0 = GetTickCount64();
                    BOOL ok2 = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, &rp, &rs);
                    ULONGLONG dt2 = GetTickCount64() - t0;
                    CHECK(!ok2 && dt2 < 100 && stale_srv.hits == sh1,
                          "clr55b stale-cache 2nd refresh must hit negative cache (dt=%llums, wire_hits_delta=%ld)",
                          (unsigned long long)dt2, (long)(stale_srv.hits - sh1));
                    CertFreeCertificateContext(leaf_stale);
                }
                InterlockedExchange(&stale_srv.stop, 1);
                closesocket(stale_srv.lsock);
                if (th_stale) { WaitForSingleObject(th_stale, 3000); CloseHandle(th_stale); }
            }
        }
        free(stale_der);
    }

    InterlockedExchange(&bh_srv.stop, 1);
    InterlockedExchange(&crl_srv.stop, 1);
    closesocket(bh_srv.lsock);
    closesocket(crl_srv.lsock);
    if (th_bh) { WaitForSingleObject(th_bh, 3000); CloseHandle(th_bh); }
    if (th_crl) { WaitForSingleObject(th_crl, 3000); CloseHandle(th_crl); }
    free(crl_der);
    if (freeProv) CryptReleaseContext(hProv, 0);
    if (ca) CertFreeCertificateContext(ca);
    WSACleanup();
}

/* ================================================================== H7S-10 */
typedef struct {
    GUID fmtid;
    DWORD pid;
    int direction;
} TT_SORTCOLUMN;

static const GUID kIID_IFolderView2_ = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };

typedef struct IFolderView2_MiniVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* IFolderView (14 methods, slots 3..16) + IFolderView2 (9 methods, slots 17..25) */
    void *fv_pad[14];
    void *fv2_pad[9];
    HRESULT (WINAPI *GetSortColumnCount)(void *, int *);                  /* slot 26 */
    HRESULT (WINAPI *SetSortColumns)(void *, const TT_SORTCOLUMN *, int); /* slot 27 */
    HRESULT (WINAPI *GetSortColumns)(void *, TT_SORTCOLUMN *, int);       /* slot 28 */
} IFolderView2_MiniVtbl;

typedef struct { IFolderView2_MiniVtbl *lpVtbl; } IFolderView2_Mini;

static void test_h7s10(void)
{
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk, "h7s10 SHGetDesktopFolder");
    if (!desk) return;
    IShellView *sv = NULL;
    HRESULT hr = IShellFolder_CreateViewObject(desk, NULL, &IID_IShellView, (void **)&sv);
    CHECK(hr == S_OK && sv, "h7s10 CreateViewObject hr=0x%08lx", (unsigned long)hr);
    if (sv) {
        IFolderView2_Mini *fv2 = NULL;
        hr = IShellView_QueryInterface(sv, &kIID_IFolderView2_, (void **)&fv2);
        CHECK(hr == S_OK && fv2, "h7s10 QI IFolderView2 hr=0x%08lx", (unsigned long)hr);
        if (fv2) {
            int cnt = -1;
            hr = fv2->lpVtbl->GetSortColumnCount(fv2, &cnt);
            CHECK(hr == S_OK && cnt == 0, "h7s10 initial GetSortColumnCount hr=0x%08lx cnt=%d", (unsigned long)hr, cnt);

            /* Fresh view: GetSortColumns(buf, 1) must NOT return S_OK with untouched 0xCC garbage! */
            TT_SORTCOLUMN out[2];
            memset(out, 0xCC, sizeof out);
            hr = fv2->lpVtbl->GetSortColumns(fv2, out, 1);
            CHECK(FAILED(hr) || (out[0].pid == 0 && out[0].direction == 0),
                  "h7s10 empty GetSortColumns must zero or fail (hr=0x%08lx pid=0x%lx dir=%d)",
                  (unsigned long)hr, (unsigned long)out[0].pid, out[0].direction);

            /* Validation: negative / zero / NULL */
            CHECK(FAILED(fv2->lpVtbl->GetSortColumns(fv2, NULL, 1)), "h7s10 GetSortColumns(NULL, 1) fails");
            CHECK(FAILED(fv2->lpVtbl->GetSortColumns(fv2, out, -1)), "h7s10 GetSortColumns(out, -1) fails");
            CHECK(FAILED(fv2->lpVtbl->SetSortColumns(fv2, NULL, 1)), "h7s10 SetSortColumns(NULL, 1) fails");
            CHECK(FAILED(fv2->lpVtbl->SetSortColumns(fv2, out, -1)), "h7s10 SetSortColumns(out, -1) fails");

            /* Round-trip SetSortColumns -> GetSortColumnCount -> GetSortColumns */
            TT_SORTCOLUMN in[2];
            in[0].fmtid = kIID_IFolderView2_; in[0].pid = 10; in[0].direction = 1;
            in[1].fmtid = IID_IShellView;     in[1].pid = 20; in[1].direction = -1;
            hr = fv2->lpVtbl->SetSortColumns(fv2, in, 2);
            CHECK(hr == S_OK, "h7s10 SetSortColumns(2) hr=0x%08lx", (unsigned long)hr);
            cnt = -1;
            hr = fv2->lpVtbl->GetSortColumnCount(fv2, &cnt);
            CHECK(hr == S_OK && cnt == 2, "h7s10 GetSortColumnCount==2 (hr=0x%08lx cnt=%d)", (unsigned long)hr, cnt);
            memset(out, 0xCC, sizeof out);
            hr = fv2->lpVtbl->GetSortColumns(fv2, out, 2);
            CHECK(hr == S_OK && IsEqualGUID(&out[0].fmtid, &in[0].fmtid) && out[0].pid == 10 && out[0].direction == 1 &&
                  IsEqualGUID(&out[1].fmtid, &in[1].fmtid) && out[1].pid == 20 && out[1].direction == -1,
                  "h7s10 GetSortColumns round-trip hr=0x%08lx", (unsigned long)hr);

            /* Buffer too small */
            CHECK(FAILED(fv2->lpVtbl->GetSortColumns(fv2, out, 1)), "h7s10 GetSortColumns too-small fails");

            /* Clear via SetSortColumns(NULL, 0) */
            CHECK(fv2->lpVtbl->SetSortColumns(fv2, NULL, 0) == S_OK, "h7s10 clear sort columns");
            cnt = -1;
            CHECK(fv2->lpVtbl->GetSortColumnCount(fv2, &cnt) == S_OK && cnt == 0, "h7s10 cleared count==0");

            fv2->lpVtbl->Release(fv2);
        }
        IShellView_Release(sv);
    }
    IShellFolder_Release(desk);
}

/* ================================================================== SCRO-4 */
static HRESULT disp_id(IDispatch *d, const WCHAR *name, DISPID *id)
{
    LPOLESTR n = (LPOLESTR)name;
    *id = DISPID_UNKNOWN;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, LOCALE_USER_DEFAULT, id);
}

static HRESULT disp_get(IDispatch *d, const WCHAR *name, VARIANT *res)
{
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = disp_id(d, name, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, res, NULL, NULL);
}

static HRESULT disp_put(IDispatch *d, const WCHAR *name, VARIANT *val, WORD flag)
{
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = disp_id(d, name, &id);
    if (FAILED(hr)) return hr;
    DISPID putid = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { val, &putid, 1, 1 };
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, flag, &dp, NULL, NULL, NULL);
}

static HRESULT disp_call(IDispatch *d, const WCHAR *name, VARIANT *args, UINT nargs, VARIANT *res)
{
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = disp_id(d, name, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, res, NULL, NULL);
}

static IDispatch *create_progid(const WCHAR *progid)
{
    CLSID clsid;
    if (FAILED(CLSIDFromProgID(progid, &clsid))) return NULL;
    IDispatch *d = NULL;
    if (FAILED(CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d))) return NULL;
    return d;
}

static void test_scro4(void)
{
    /* 1. ADODB.Connection */
    IDispatch *conn = create_progid(L"ADODB.Connection");
    CHECK(conn != NULL, "scro4 create ADODB.Connection");
    if (conn) {
        VARIANT v, r;
        VariantInit(&v); v.vt = VT_I4; v.lVal = 45;
        CHECK(disp_put(conn, L"CommandTimeout", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Conn.put CommandTimeout");
        CHECK(disp_get(conn, L"CommandTimeout", &r) == S_OK && r.vt == VT_I4 && r.lVal == 45, "scro4 Conn.get CommandTimeout");
        VariantClear(&r);

        v.lVal = 25;
        CHECK(disp_put(conn, L"ConnectionTimeout", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Conn.put ConnectionTimeout");
        CHECK(disp_get(conn, L"ConnectionTimeout", &r) == S_OK && r.vt == VT_I4 && r.lVal == 25, "scro4 Conn.get ConnectionTimeout");
        VariantClear(&r);

        v.lVal = 3; /* adUseClient */
        CHECK(disp_put(conn, L"CursorLocation", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Conn.put CursorLocation");
        CHECK(disp_get(conn, L"CursorLocation", &r) == S_OK && r.vt == VT_I4 && r.lVal == 3, "scro4 Conn.get CursorLocation");
        VariantClear(&r);

        v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"Provider=MSDASQL;");
        CHECK(disp_put(conn, L"ConnectionString", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Conn.put ConnectionString");
        VariantClear(&v);
        CHECK(disp_get(conn, L"ConnectionString", &r) == S_OK && r.vt == VT_BSTR && r.bstrVal && wcscmp(r.bstrVal, L"Provider=MSDASQL;") == 0,
              "scro4 Conn.get ConnectionString");
        VariantClear(&r);

        CHECK(disp_call(conn, L"BeginTrans", NULL, 0, &r) == S_OK && r.vt == VT_I4 && r.lVal == 1, "scro4 Conn.BeginTrans");
        VariantClear(&r);
        CHECK(disp_call(conn, L"CommitTrans", NULL, 0, NULL) == S_OK, "scro4 Conn.CommitTrans");

        /* Errors & Properties collections via dispatch */
        CHECK(disp_get(conn, L"Errors", &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal, "scro4 Conn.Errors");
        if (r.vt == VT_DISPATCH && r.pdispVal) {
            VARIANT cnt;
            CHECK(disp_get(r.pdispVal, L"Count", &cnt) == S_OK && cnt.vt == VT_I4 && cnt.lVal == 0, "scro4 Errors.Count");
            CHECK(disp_call(r.pdispVal, L"Clear", NULL, 0, NULL) == S_OK, "scro4 Errors.Clear");
        }
        VariantClear(&r);

        CHECK(disp_get(conn, L"Properties", &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal, "scro4 Conn.Properties");
        if (r.vt == VT_DISPATCH && r.pdispVal) {
            VARIANT cnt;
            CHECK(disp_get(r.pdispVal, L"Count", &cnt) == S_OK && cnt.vt == VT_I4 && cnt.lVal == 0, "scro4 Properties.Count");
        }
        VariantClear(&r);
    }

    /* 2. ADODB.Command + Parameters + Parameter */
    IDispatch *cmd = create_progid(L"ADODB.Command");
    CHECK(cmd != NULL, "scro4 create ADODB.Command");
    if (cmd) {
        VARIANT v, r;
        VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"SELECT 1");
        CHECK(disp_put(cmd, L"CommandText", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Cmd.put CommandText");
        VariantClear(&v);
        CHECK(disp_get(cmd, L"CommandText", &r) == S_OK && r.vt == VT_BSTR && r.bstrVal && wcscmp(r.bstrVal, L"SELECT 1") == 0,
              "scro4 Cmd.get CommandText");
        VariantClear(&r);

        v.vt = VT_I4; v.lVal = 1; /* adCmdText */
        CHECK(disp_put(cmd, L"CommandType", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Cmd.put CommandType");
        CHECK(disp_get(cmd, L"CommandType", &r) == S_OK && r.vt == VT_I4 && r.lVal == 1, "scro4 Cmd.get CommandType");
        VariantClear(&r);

        if (conn) {
            VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = conn;
            CHECK(disp_put(cmd, L"ActiveConnection", &v, DISPATCH_PROPERTYPUTREF) == S_OK, "scro4 Cmd.putref ActiveConnection");
            CHECK(disp_get(cmd, L"ActiveConnection", &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal != NULL,
                  "scro4 Cmd.get ActiveConnection");
            VariantClear(&r);
        }

        /* CreateParameter(Name="p1", Type=3, Direction=1, Size=4, Value=42) - reverse order in DISPPARAMS! */
        VARIANT pargs[5];
        for (int i = 0; i < 5; i++) VariantInit(&pargs[i]);
        pargs[4].vt = VT_BSTR; pargs[4].bstrVal = SysAllocString(L"p1");
        pargs[3].vt = VT_I4;   pargs[3].lVal = 3;
        pargs[2].vt = VT_I4;   pargs[2].lVal = 1;
        pargs[1].vt = VT_I4;   pargs[1].lVal = 4;
        pargs[0].vt = VT_I4;   pargs[0].lVal = 42;
        VARIANT pObj;
        CHECK(disp_call(cmd, L"CreateParameter", pargs, 5, &pObj) == S_OK && pObj.vt == VT_DISPATCH && pObj.pdispVal,
              "scro4 Cmd.CreateParameter");
        VariantClear(&pargs[4]);

        if (pObj.vt == VT_DISPATCH && pObj.pdispVal) {
            CHECK(disp_get(pObj.pdispVal, L"Name", &r) == S_OK && r.vt == VT_BSTR && r.bstrVal && wcscmp(r.bstrVal, L"p1") == 0,
                  "scro4 Param.Name");
            VariantClear(&r);
            CHECK(disp_get(pObj.pdispVal, L"Value", &r) == S_OK && r.vt == VT_I4 && r.lVal == 42,
                  "scro4 Param.Value");
            VariantClear(&r);
            CHECK(disp_get(pObj.pdispVal, L"Size", &r) == S_OK && r.vt == VT_I4 && r.lVal == 4,
                  "scro4 Param.Size must narrow ADO_LONGPTR to VT_I4 (vt=%u)", r.vt);
            VariantClear(&r);

            VARIANT params;
            CHECK(disp_get(cmd, L"Parameters", &params) == S_OK && params.vt == VT_DISPATCH && params.pdispVal,
                  "scro4 Cmd.Parameters");
            if (params.vt == VT_DISPATCH && params.pdispVal) {
                CHECK(disp_call(params.pdispVal, L"Append", &pObj, 1, NULL) == S_OK, "scro4 Parameters.Append");
                CHECK(disp_get(params.pdispVal, L"Count", &r) == S_OK && r.vt == VT_I4 && r.lVal == 1, "scro4 Parameters.Count==1");
                VariantClear(&r);

                VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
                DISPID itemId = DISPID_UNKNOWN;
                CHECK(disp_id(params.pdispVal, L"Item", &itemId) == S_OK && itemId == 0, "scro4 Parameters.Item DISPID=0");
                DISPPARAMS dp = { &idx, NULL, 1, 0 };
                VariantInit(&r);
                CHECK(IDispatch_Invoke(params.pdispVal, itemId, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
                                       &dp, &r, NULL, NULL) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                      "scro4 Parameters.Item(0)");
                VariantClear(&r);
            }
            VariantClear(&params);
        }
        VariantClear(&pObj);
        IDispatch_Release(cmd);
    }
    if (conn) IDispatch_Release(conn);

    /* 3. ADODB.Recordset + Fields + Field */
    IDispatch *rs = create_progid(L"ADODB.Recordset");
    CHECK(rs != NULL, "scro4 create ADODB.Recordset");
    if (rs) {
        VARIANT v, r;
        VariantInit(&v); v.vt = VT_I4; v.lVal = 3;
        CHECK(disp_put(rs, L"CursorLocation", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 RS.put CursorLocation");
        CHECK(disp_get(rs, L"CursorLocation", &r) == S_OK && r.vt == VT_I4 && r.lVal == 3, "scro4 RS.get CursorLocation");
        VariantClear(&r);

        v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"ColA ASC");
        CHECK(disp_put(rs, L"Sort", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 RS.put Sort");
        VariantClear(&v);
        CHECK(disp_get(rs, L"Sort", &r) == S_OK && r.vt == VT_BSTR && r.bstrVal && wcscmp(r.bstrVal, L"ColA ASC") == 0, "scro4 RS.get Sort");
        VariantClear(&r);
        {
            DISPID rcId = DISPID_UNKNOWN;
            DISPPARAMS rcDp = { NULL, NULL, 0, 0 };
            EXCEPINFO rcEi;
            memset(&rcEi, 0, sizeof(rcEi));
            VariantInit(&r);
            CHECK(disp_id(rs, L"RecordCount", &rcId) == S_OK, "scro4 RS.RecordCount DISPID");
            HRESULT rcHr = IDispatch_Invoke(rs, rcId, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
                                            &rcDp, &r, &rcEi, NULL);
            CHECK(rcHr == DISP_E_EXCEPTION && rcEi.scode == (HRESULT)0x800A0E78u,
                  "scro4 closed RS.RecordCount -> DISP_E_EXCEPTION/0x800A0E78 (hr=0x%08lx scode=0x%08lx)",
                  (unsigned long)rcHr, (unsigned long)rcEi.scode);
            VariantClear(&r);
        }

        VARIANT fields;
        CHECK(disp_get(rs, L"Fields", &fields) == S_OK && fields.vt == VT_DISPATCH && fields.pdispVal, "scro4 RS.Fields");
        if (fields.vt == VT_DISPATCH && fields.pdispVal) {
            /* Fields.Append(Name="ColA", Type=200, DefinedSize=32) using optional defaults for Attrib & FieldValue */
            VARIANT fargs[3];
            for (int i = 0; i < 3; i++) VariantInit(&fargs[i]);
            fargs[2].vt = VT_BSTR; fargs[2].bstrVal = SysAllocString(L"ColA");
            fargs[1].vt = VT_I4;   fargs[1].lVal = 200;
            fargs[0].vt = VT_I4;   fargs[0].lVal = 32;
            CHECK(disp_call(fields.pdispVal, L"Append", fargs, 3, NULL) == S_OK, "scro4 Fields.Append");
            VariantClear(&fargs[2]);
            CHECK(disp_get(fields.pdispVal, L"Count", &r) == S_OK && r.vt == VT_I4 && r.lVal == 1, "scro4 Fields.Count==1");
            VariantClear(&r);

            /* Access Field via Fields.Item("ColA") */
            VARIANT fn; VariantInit(&fn); fn.vt = VT_BSTR; fn.bstrVal = SysAllocString(L"ColA");
            DISPID itemId = DISPID_UNKNOWN;
            CHECK(disp_id(fields.pdispVal, L"Item", &itemId) == S_OK && itemId == 0, "scro4 Fields.Item DISPID=0");
            DISPPARAMS dp = { &fn, NULL, 1, 0 };
            VariantInit(&r);
            CHECK(IDispatch_Invoke(fields.pdispVal, itemId, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
                                   &dp, &r, NULL, NULL) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                  "scro4 Fields.Item('ColA')");
            VariantClear(&fn);
            if (r.vt == VT_DISPATCH && r.pdispVal) {
                VARIANT fv;
                CHECK(disp_get(r.pdispVal, L"Name", &fv) == S_OK && fv.vt == VT_BSTR && fv.bstrVal && wcscmp(fv.bstrVal, L"ColA") == 0,
                      "scro4 Field.Name");
                VariantClear(&fv);
                CHECK(disp_get(r.pdispVal, L"Type", &fv) == S_OK && fv.vt == VT_I4 && fv.lVal == 200, "scro4 Field.Type");
                VariantClear(&fv);
                CHECK(disp_get(r.pdispVal, L"DefinedSize", &fv) == S_OK && fv.vt == VT_I4 && fv.lVal == 32,
                      "scro4 Field.DefinedSize must narrow ADO_LONGPTR to VT_I4 (vt=%u)", fv.vt);
                VariantClear(&fv);
                CHECK(disp_get(r.pdispVal, L"ActualSize", &fv) == S_OK && fv.vt == VT_I4,
                      "scro4 Field.ActualSize must narrow ADO_LONGPTR to VT_I4 (vt=%u)", fv.vt);
                VariantClear(&fv);
            }
            VariantClear(&r);

            /* Open in-memory Recordset and verify RecordCount narrows ADO_LONGPTR to VT_I4 */
            CHECK(disp_call(rs, L"Open", NULL, 0, NULL) == S_OK, "scro4 RS.Open");
            CHECK(disp_get(rs, L"RecordCount", &r) == S_OK && r.vt == VT_I4,
                  "scro4 RS.RecordCount must narrow ADO_LONGPTR to VT_I4 (vt=%u)", r.vt);
            VariantClear(&r);
        }
        VariantClear(&fields);
        IDispatch_Release(rs);
    }

    /* 4. ADODB.Record */
    IDispatch *rec = create_progid(L"ADODB.Record");
    CHECK(rec != NULL, "scro4 create ADODB.Record");
    if (rec) {
        VARIANT v, r;
        VariantInit(&v); v.vt = VT_I4; v.lVal = 3;
        CHECK(disp_put(rec, L"Mode", &v, DISPATCH_PROPERTYPUT) == S_OK, "scro4 Record.put Mode");
        CHECK(disp_get(rec, L"Mode", &r) == S_OK && r.vt == VT_I4 && r.lVal == 3, "scro4 Record.get Mode");
        VariantClear(&r);
        CHECK(disp_get(rec, L"State", &r) == S_OK && r.vt == VT_I4 && r.lVal == 0, "scro4 Record.get State");
        VariantClear(&r);
        IDispatch_Release(rec);
    }
}

/* ================================================================== OWN-5b */
static void test_own5b_type(VARTYPE vt, const char *label)
{
    SAFEARRAYBOUND b = { 4, 0 };
    SAFEARRAY *sa = SafeArrayCreate(vt, 1, &b);
    SAFEARRAY *dst = SafeArrayCreate(vt, 1, &b);
    CHECK(sa != NULL && dst != NULL, "own5b create %s", label);
    if (!sa || !dst) return;

    LONG idx = 0;
    if (vt == VT_I4) {
        LONG v = 12345;
        CHECK(SafeArrayPutElement(sa, &idx, &v) == S_OK, "own5b init %s", label);
    } else if (vt == VT_BSTR) {
        BSTR s = SysAllocString(L"hello");
        CHECK(SafeArrayPutElement(sa, &idx, s) == S_OK, "own5b init %s", label);
        SysFreeString(s);
    } else if (vt == VT_VARIANT) {
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 77;
        CHECK(SafeArrayPutElement(sa, &idx, &v) == S_OK, "own5b init %s", label);
    }

    /* Recorded Win11 26100 (sweep183): cLocks in {0xFFFF, 0x10000, 0xFFFFFFFF} */
    const ULONG full_vals[3] = { 0xFFFFu, 0x10000u, 0xFFFFFFFFu };
    for (int k = 0; k < 3; k++) {
        ULONG fv = full_vals[k];
        SAFEARRAY *cp = NULL;
        void *p = NULL;

        sa->cLocks = fv;
        HRESULT hr = SafeArrayCopy(sa, &cp);
        CHECK(hr == E_UNEXPECTED && cp == NULL && sa->cLocks == fv,
              "own5b %s cLocks=0x%lx SafeArrayCopy hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);

        sa->cLocks = fv;
        hr = SafeArrayCopyData(sa, dst);
        CHECK(hr == E_UNEXPECTED && sa->cLocks == fv,
              "own5b %s cLocks=0x%lx SafeArrayCopyData(src) hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);

        sa->cLocks = 0;
        dst->cLocks = fv;
        hr = SafeArrayCopyData(sa, dst);
        CHECK(hr == E_UNEXPECTED && dst->cLocks == fv,
              "own5b %s cLocks=0x%lx SafeArrayCopyData(dst) hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)dst->cLocks);
        dst->cLocks = 0;

        sa->cLocks = fv;
        if (vt == VT_I4) {
            LONG nv = 99999;
            hr = SafeArrayPutElement(sa, &idx, &nv);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv && ((LONG *)sa->pvData)[0] == 12345,
                  "own5b %s cLocks=0x%lx PutElement hr=0x%08lx locks=0x%lx val=%ld",
                  label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks, (long)((LONG *)sa->pvData)[0]);
            LONG out = 0;
            hr = SafeArrayGetElement(sa, &idx, &out);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv - 1,
                  "own5b %s cLocks=0x%lx GetElement hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);
        } else if (vt == VT_BSTR) {
            BSTR ns = SysAllocString(L"other");
            hr = SafeArrayPutElement(sa, &idx, ns);
            SysFreeString(ns);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv && wcscmp(((BSTR *)sa->pvData)[0], L"hello") == 0,
                  "own5b %s cLocks=0x%lx PutElement hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);
            BSTR out = NULL;
            hr = SafeArrayGetElement(sa, &idx, &out);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv - 1,
                  "own5b %s cLocks=0x%lx GetElement hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);
            if (out) SysFreeString(out);
        } else if (vt == VT_VARIANT) {
            VARIANT nv; VariantInit(&nv); nv.vt = VT_I4; nv.lVal = 88;
            hr = SafeArrayPutElement(sa, &idx, &nv);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv && ((VARIANT *)sa->pvData)[0].lVal == 77,
                  "own5b %s cLocks=0x%lx PutElement hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);
            VARIANT out; VariantInit(&out);
            hr = SafeArrayGetElement(sa, &idx, &out);
            CHECK(hr == E_UNEXPECTED && sa->cLocks == fv - 1,
                  "own5b %s cLocks=0x%lx GetElement hr=0x%08lx locks=0x%lx", label, (unsigned long)fv, (unsigned long)hr, (unsigned long)sa->cLocks);
            VariantClear(&out);
        }

        sa->cLocks = fv;
        hr = SafeArrayPtrOfIndex(sa, &idx, &p);
        CHECK(hr == S_OK && p == sa->pvData && sa->cLocks == fv,
              "own5b %s cLocks=0x%lx PtrOfIndex hr=0x%08lx", label, (unsigned long)fv, (unsigned long)hr);
    }

    /* cLocks == 0xFFFE must SUCCEED and leave cLocks == 0xFFFE */
    sa->cLocks = 0xFFFEu;
    SAFEARRAY *cp = NULL;
    CHECK(SafeArrayCopy(sa, &cp) == S_OK && cp && sa->cLocks == 0xFFFEu, "own5b %s 0xFFFE Copy", label);
    if (cp) SafeArrayDestroy(cp);
    CHECK(SafeArrayCopyData(sa, dst) == S_OK && sa->cLocks == 0xFFFEu, "own5b %s 0xFFFE CopyData", label);
    if (vt == VT_I4) {
        LONG out = 0, nv = 54321;
        CHECK(SafeArrayGetElement(sa, &idx, &out) == S_OK && out == 12345 && sa->cLocks == 0xFFFEu, "own5b %s 0xFFFE Get", label);
        CHECK(SafeArrayPutElement(sa, &idx, &nv) == S_OK && sa->cLocks == 0xFFFEu, "own5b %s 0xFFFE Put", label);
    }
    sa->cLocks = 0;
    SafeArrayDestroy(sa);
    SafeArrayDestroy(dst);
}

static void test_own5b(void)
{
    test_own5b_type(VT_I4, "VT_I4");
    test_own5b_type(VT_BSTR, "VT_BSTR");
    test_own5b_type(VT_VARIANT, "VT_VARIANT");
}

int wmain(int argc, WCHAR **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(g_dir, MAX_PATH, L"%ls\\tt_com_dataloss_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    if (argc >= 4 && wcscmp(argv[1], L"ktm4_child") == 0) {
        return ktm4_child(argv[2], _wtoi(argv[3]));
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (argc >= 2 && wcscmp(argv[1], L"tda1_fsize") == 0) {
        test_tda1(argc >= 3 ? argv[2] : NULL);
    } else if (argc >= 2 && wcscmp(argv[1], L"ktm4") == 0) {
        test_ktm4();
    } else if (argc >= 2 && wcscmp(argv[1], L"clr55b") == 0) {
        test_clr55b();
    } else {
        test_tda1(NULL);
        test_stl6();
        test_h7s10();
        test_scro4();
        test_own5b();
    }

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_COM_DATALOSS_1440 FAILED (%d/%d)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_COM_DATALOSS_1440 OK (%d checks)\n", g_checks);
    return 0;
}
