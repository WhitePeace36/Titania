/* Focused dual-arch regression test for P3 scaling/cap fixes across:
 *   1. gdi_text (H32-SC-12): O(1) private_by_name lookup in find_file_uncached /
 *      known_family, O(N) compaction in remove_resource, and >1024 distinct font
 *      family lookups across GenCache without full-cache thrash.
 *   2. file_lock (H32-SC-13): overlapping/adjacent/shared-vs-exclusive multi-range
 *      locks and multi-file/multi-waiter cancellation via FlWakeSet.
 *   3. shell32_folder (SIB-P135-SH32-PIDL): IShellFolder::ParseDisplayName with
 *      >8192-char UNC and drive paths (>0x2000) + genuine 16-bit 0xFFFF wire bound. */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. gdi_text (H32-SC-12): private_by_name O(1) lookup, remove_resource
 *    compaction, and >1024 distinct font family lookups across GenCache
 * ========================================================================= */
static WORD be16(const BYTE *p) { return (WORD)((p[0] << 8) | p[1]); }
static DWORD be32(const BYTE *p) { return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) | ((DWORD)p[2] << 8) | p[3]; }

static HFONT make_font(int h, int weight, BOOL italic, const WCHAR *face)
{
    return CreateFontW(h, 0, 0, 0, weight, italic, 0, 0, DEFAULT_CHARSET,
                       0, 0, ANTIALIASED_QUALITY, 0, face);
}

static BYTE *renamed_font_prefix(int weight, const char *pat, DWORD *size, WCHAR *family)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = make_font(-12, weight, FALSE, L"Arial");
    HGDIOBJ old = SelectObject(dc, f);
    DWORD len = GetFontData(dc, 0, 0, NULL, 0);
    BYTE *b = (len != GDI_ERROR && len > 0) ? (BYTE *)malloc(len) : NULL;
    if (b && GetFontData(dc, 0, 0, b, len) != len) { free(b); b = NULL; }
    SelectObject(dc, old);
    DeleteObject(f);
    DeleteDC(dc);
    if (!b || len < 16 || !memcmp(b, "ttcf", 4)) { free(b); return NULL; }

    BYTE *name = NULL;
    WORD ntables = be16(b + 4);
    for (WORD i = 0; i < ntables; i++) {
        if (12u + 16u * (DWORD)i + 16u > len) break;
        if (!memcmp(b + 12 + 16 * i, "name", 4)) {
            DWORD off = be32(b + 12 + 16 * i + 8);
            if (off + 6 <= len) name = b + off;
            break;
        }
    }
    if (!name) { free(b); return NULL; }

    size_t plen = strlen(pat);
    WORD count = be16(name + 2);
    BYTE *str = name + be16(name + 4);
    int fam_len = 0, typo_len = 0;
    for (WORD j = 0; j < count; j++) {
        BYTE *r = name + 6 + 12 * j;
        if ((size_t)(r + 12 - b) > len) break;
        WORD plat = be16(r), id = be16(r + 6), l = be16(r + 8);
        BYTE *s = str + be16(r + 10);
        if ((size_t)(s + l - b) > len) continue;
        if (id != 1 && id != 4 && id != 16) continue;
        if (plat == 1) {
            for (WORD k = 0; k < l; k++) s[k] = (BYTE)pat[k % plen];
        } else {
            for (WORD k = 0; k < l / 2; k++) {
                s[2 * k] = 0;
                s[2 * k + 1] = (BYTE)pat[k % plen];
            }
        }
        if (plat == 3 && id == 1) fam_len = l / 2;
        if (plat == 3 && id == 16) typo_len = l / 2;
    }
    int n = typo_len ? typo_len : fam_len;
    if (n <= 0 || n > 31) { free(b); return NULL; }
    for (int k = 0; k < n; k++) family[k] = (WCHAR)pat[(size_t)k % plen];
    family[n] = 0;
    *size = len;
    return b;
}

static void query_realized(HDC dc, const WCHAR *face, int weight, WCHAR *out_fam, WCHAR *out_style, WCHAR *out_face)
{
    HFONT f = make_font(-16, weight, FALSE, face);
    HGDIOBJ old = SelectObject(dc, f);
    char buf[1024];
    OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)buf;
    out_fam[0] = 0;
    out_style[0] = 0;
    out_face[0] = 0;
    if (GetOutlineTextMetricsW(dc, sizeof buf, o)) {
        lstrcpynW(out_fam, (const WCHAR *)(buf + (UINT_PTR)o->otmpFamilyName), 64);
        lstrcpynW(out_style, (const WCHAR *)(buf + (UINT_PTR)o->otmpStyleName), 64);
    }
    GetTextFaceW(dc, 64, out_face);
    SelectObject(dc, old);
    DeleteObject(f);
}

static void test_gdi_text_scaling(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    enum { N_PRIV = 24 };
    HANDLE priv_h[N_PRIV] = { 0 };
    WCHAR priv_fam[N_PRIV][32];
    HANDLE priv_bold_h = NULL;
    int loaded = 0;

    for (int i = 0; i < N_PRIV; i++) {
        char pat[16];
        sprintf(pat, "Zq%02dX", i);
        DWORD sz = 0;
        BYTE *data = renamed_font_prefix(FW_NORMAL, pat, &sz, priv_fam[i]);
        if (!data) {
            priv_fam[i][0] = 0;
            continue;
        }
        DWORD cnt = 0;
        priv_h[i] = AddFontMemResourceEx(data, sz, NULL, &cnt);
        free(data);
        CHECK(priv_h[i] != NULL && cnt == 1, "AddFontMemResourceEx #%d (cnt=%lu)", i, (unsigned long)cnt);
        if (priv_h[i]) loaded++;
    }

    if (loaded == N_PRIV) {
        /* Add a bold variant of family 0 to verify private_by_name weight scoring. */
        WCHAR bold_fam[32];
        DWORD sz_b = 0;
        BYTE *bdata = renamed_font_prefix(FW_BOLD, "Zq00X", &sz_b, bold_fam);
        if (bdata && lstrcmpW(bold_fam, priv_fam[0]) == 0) {
            DWORD cnt = 0;
            priv_bold_h = AddFontMemResourceEx(bdata, sz_b, NULL, &cnt);
            CHECK(priv_bold_h != NULL && cnt == 1, "AddFontMemResourceEx bold");
        }
        free(bdata);

        /* Verify every private family resolves cleanly (including case-insensitive). */
        WCHAR got_fam[64], got_style[64], got_face[64];
        for (int i = 0; i < N_PRIV; i++) {
            query_realized(dc, priv_fam[i], FW_NORMAL, got_fam, got_style, got_face);
            CHECK(lstrcmpW(got_fam, priv_fam[i]) == 0, "private family #%d mismatch", i);
            CHECK(lstrcmpW(got_face, priv_fam[i]) == 0, "private GetTextFaceW #%d mismatch", i);
        }
        if (priv_bold_h) {
            WCHAR lower_fam[32];
            lstrcpynW(lower_fam, priv_fam[0], 32);
            CharLowerW(lower_fam);
            query_realized(dc, lower_fam, FW_NORMAL, got_fam, got_style, got_face);
            CHECK(lstrcmpW(got_fam, priv_fam[0]) == 0 && lstrcmpW(got_style, L"Bold") != 0,
                  "private_by_name normal weight selection");
            query_realized(dc, lower_fam, FW_BOLD, got_fam, got_style, got_face);
            CHECK(lstrcmpW(got_fam, priv_fam[0]) == 0 && lstrcmpW(got_style, L"Bold") == 0,
                  "private_by_name bold weight selection");
        }
    }

    /* Probe >1024 distinct nonexistent families to exercise GenCache rotation (no full wipe)
     * and O(1) negative lookup in private_by_name while private fonts are loaded. */
    for (int i = 0; i < 1200; i++) {
        WCHAR fname[32];
        wsprintfW(fname, L"TT_P3_NoSuch_%04d", i);
        HFONT tf = make_font(-12, FW_NORMAL, FALSE, fname);
        CHECK(tf != NULL, "CreateFontW iter %d", i);
        if (tf) {
            HGDIOBJ prev = SelectObject(dc, tf);
            WCHAR got[64] = { 0 };
            int r = GetTextFaceW(dc, 64, got);
            if (i == 0 || i == 1024 || i == 1199)
                CHECK(r > 0 && got[0] != 0 && lstrcmpW(got, fname) != 0, "fallback GetTextFaceW iter %d", i);
            SelectObject(dc, prev);
            DeleteObject(tf);
        }
    }
    /* Re-probe recent entries (in hot/warm GenCache) and a private family. */
    for (int i = 1100; i < 1200; i++) {
        WCHAR fname[32];
        wsprintfW(fname, L"TT_P3_NoSuch_%04d", i);
        HFONT tf = make_font(-12, FW_NORMAL, FALSE, fname);
        if (tf) {
            HGDIOBJ prev = SelectObject(dc, tf);
            WCHAR got[64] = { 0 };
            int r = GetTextFaceW(dc, 64, got);
            if (i == 1100 || i == 1199) CHECK(r > 0 && got[0] != 0, "warm re-probe iter %d", i);
            SelectObject(dc, prev);
            DeleteObject(tf);
        }
    }

    /* Remove even-indexed private fonts (tests O(N) remove_resource compaction + index rebuild). */
    if (loaded == N_PRIV) {
        if (priv_bold_h) {
            CHECK(RemoveFontMemResourceEx(priv_bold_h), "RemoveFontMemResourceEx bold");
            priv_bold_h = NULL;
        }
        for (int i = 0; i < N_PRIV; i += 2) {
            CHECK(RemoveFontMemResourceEx(priv_h[i]), "RemoveFontMemResourceEx #%d", i);
            priv_h[i] = NULL;
        }
        WCHAR got_fam[64], got_style[64], got_face[64];
        query_realized(dc, priv_fam[0], FW_NORMAL, got_fam, got_style, got_face);
        CHECK(lstrcmpW(got_fam, priv_fam[0]) != 0, "removed private family #0 must not resolve");
        query_realized(dc, priv_fam[1], FW_NORMAL, got_fam, got_style, got_face);
        CHECK(lstrcmpW(got_fam, priv_fam[1]) == 0, "surviving private family #1 must still resolve");
        query_realized(dc, priv_fam[N_PRIV - 1], FW_NORMAL, got_fam, got_style, got_face);
        CHECK(lstrcmpW(got_fam, priv_fam[N_PRIV - 1]) == 0, "surviving private family last must still resolve");
    }

    if (priv_bold_h) RemoveFontMemResourceEx(priv_bold_h);
    for (int i = 0; i < N_PRIV; i++) {
        if (priv_h[i]) CHECK(RemoveFontMemResourceEx(priv_h[i]), "cleanup RemoveFontMemResourceEx #%d", i);
    }
    DeleteDC(dc);
}

/* =========================================================================
 * 2. file_lock (H32-SC-13): multi-range overlapping/adjacent/shared locks
 *    + multi-file / multi-waiter CancelIoEx & CloseHandle (FlWakeSet)
 * ========================================================================= */
static void test_file_lock_ranges_and_cancel(void)
{
    WCHAR tmp[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    wsprintfW(p1, L"%stt_p3_flk1_%lu.bin", tmp, (unsigned long)pid);
    wsprintfW(p2, L"%stt_p3_flk2_%lu.bin", tmp, (unsigned long)pid);

    HANDLE h1a = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h1b = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1a != INVALID_HANDLE_VALUE && h1b != INVALID_HANDLE_VALUE, "open file 1 handles");
    if (h1a != INVALID_HANDLE_VALUE && h1b != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        /* 64 disjoint exclusive ranges on h1a: [i*16, i*16+8) */
        for (DWORD i = 0; i < 64; i++) {
            memset(&ov, 0, sizeof ov);
            ov.Offset = i * 16;
            CHECK(LockFileEx(h1a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov),
                  "LockFileEx excl #%lu", (unsigned long)i);
        }
        /* Overlapping subranges on h1b must fail with ERROR_LOCK_VIOLATION; adjacent gaps must succeed. */
        for (DWORD i = 0; i < 64; i++) {
            memset(&ov, 0, sizeof ov);
            ov.Offset = i * 16 + 4;
            SetLastError(0);
            BOOL ok = LockFileEx(h1b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 6, 0, &ov);
            CHECK(!ok && GetLastError() == ERROR_LOCK_VIOLATION, "overlap #%lu must fail", (unsigned long)i);

            memset(&ov, 0, sizeof ov);
            ov.Offset = i * 16 + 8;
            CHECK(LockFileEx(h1b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov),
                  "adjacent gap #%lu must succeed", (unsigned long)i);
            CHECK(UnlockFileEx(h1b, 0, 8, 0, &ov), "unlock gap #%lu", (unsigned long)i);
        }
        for (DWORD i = 0; i < 64; i++) {
            memset(&ov, 0, sizeof ov);
            ov.Offset = i * 16;
            CHECK(UnlockFileEx(h1a, 0, 8, 0, &ov), "unlock excl #%lu", (unsigned long)i);
        }
        /* Shared locks coexist; exclusive lock conflicts until all shared locks release. */
        memset(&ov, 0, sizeof ov);
        ov.Offset = 4096;
        CHECK(LockFileEx(h1a, LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov), "shared lock h1a");
        CHECK(LockFileEx(h1b, LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov), "shared lock h1b");
        SetLastError(0);
        CHECK(!LockFileEx(h1a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov) &&
              GetLastError() == ERROR_LOCK_VIOLATION, "excl conflicts with shared");
        CHECK(UnlockFileEx(h1a, 0, 32, 0, &ov), "unlock shared h1a");
        CHECK(UnlockFileEx(h1b, 0, 32, 0, &ov), "unlock shared h1b");
        CHECK(LockFileEx(h1a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov),
              "excl succeeds after shared release");
        CHECK(UnlockFileEx(h1a, 0, 32, 0, &ov), "unlock final excl");
    }
    if (h1a != INVALID_HANDLE_VALUE) CloseHandle(h1a);
    if (h1b != INVALID_HANDLE_VALUE) CloseHandle(h1b);

    /* Multi-file, multi-waiter overlapped LockFileEx cancellation (FlWakeSet dedup). */
    HANDLE hold[2], wait_h[2];
    const WCHAR *paths[2] = { p1, p2 };
    OVERLAPPED wov[2][6];
    HANDLE wev[2][6];
    memset(wov, 0, sizeof wov);
    memset(wev, 0, sizeof wev);
    for (int f = 0; f < 2; f++) {
        hold[f] = CreateFileW(paths[f], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        wait_h[f] = CreateFileW(paths[f], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hold[f] != INVALID_HANDLE_VALUE && wait_h[f] != INVALID_HANDLE_VALUE, "open cancel file %d", f);
        if (hold[f] != INVALID_HANDLE_VALUE) {
            OVERLAPPED hov = { 0 };
            CHECK(LockFileEx(hold[f], LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &hov),
                  "hold excl lock file %d", f);
        }
        for (int j = 0; j < 6; j++) {
            wev[f][j] = CreateEventW(NULL, TRUE, FALSE, NULL);
            wov[f][j].hEvent = wev[f][j];
            wov[f][j].Offset = (DWORD)(j * 4);
            SetLastError(0);
            BOOL ok = LockFileEx(wait_h[f], LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &wov[f][j]);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pending waiter [%d][%d]", f, j);
        }
    }
    CHECK(CancelIoEx(wait_h[0], NULL), "CancelIoEx file 0");
    CHECK(CloseHandle(wait_h[1]), "CloseHandle cancel file 1");
    wait_h[1] = INVALID_HANDLE_VALUE;
    for (int f = 0; f < 2; f++) {
        for (int j = 0; j < 6; j++) {
            CHECK(WaitForSingleObject(wev[f][j], 10000) == WAIT_OBJECT_0, "waiter signaled [%d][%d]", f, j);
            if (f == 0) {
                DWORD xfer = 0;
                SetLastError(0);
                BOOL ok = GetOverlappedResult(wait_h[0], &wov[0][j], &xfer, FALSE);
                CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED, "aborted [%d][%d]", f, j);
            }
            CloseHandle(wev[f][j]);
        }
        if (wait_h[f] != INVALID_HANDLE_VALUE) CloseHandle(wait_h[f]);
        if (hold[f] != INVALID_HANDLE_VALUE) CloseHandle(hold[f]);
    }
    DeleteFileW(p1);
    DeleteFileW(p2);
}

/* =========================================================================
 * 3. shell32_folder (SIB-P135-SH32-PIDL): IShellFolder::ParseDisplayName
 *    with >8192-char UNC and drive paths (>0x2000) + 0xFFFF wire bound
 * ========================================================================= */
static const GUID kIID_IFileSystemBindData =
    { 0x01e18d10, 0x4d8b, 0x11d2, { 0x85, 0x5d, 0x00, 0x60, 0x08, 0x05, 0x93, 0x67 } };

typedef struct FsBindData FsBindData;
typedef struct FsBindDataVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(FsBindData *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(FsBindData *);
    ULONG   (STDMETHODCALLTYPE *Release)(FsBindData *);
    HRESULT (STDMETHODCALLTYPE *SetFindData)(FsBindData *, const WIN32_FIND_DATAW *);
    HRESULT (STDMETHODCALLTYPE *GetFindData)(FsBindData *, WIN32_FIND_DATAW *);
} FsBindDataVtbl;

struct FsBindData {
    const FsBindDataVtbl *lpVtbl;
    LONG refs;
    WIN32_FIND_DATAW fd;
};

static HRESULT STDMETHODCALLTYPE fsbd_qi(FsBindData *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IFileSystemBindData)) {
        *out = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fsbd_addref(FsBindData *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG STDMETHODCALLTYPE fsbd_release(FsBindData *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT STDMETHODCALLTYPE fsbd_set(FsBindData *self, const WIN32_FIND_DATAW *pfd)
{
    if (!pfd) return E_INVALIDARG;
    self->fd = *pfd;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fsbd_get(FsBindData *self, WIN32_FIND_DATAW *pfd)
{
    if (!pfd) return E_INVALIDARG;
    *pfd = self->fd;
    return S_OK;
}
static const FsBindDataVtbl kFsBindDataVtbl = {
    fsbd_qi, fsbd_addref, fsbd_release, fsbd_set, fsbd_get
};

static void test_shell32_parse_long_path(void)
{
    typedef HRESULT (WINAPI *get_name_t)(LPCITEMIDLIST, DWORD, PWSTR *);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IShellFolder *desktop = NULL;
    hr = SHGetDesktopFolder(&desktop);
    CHECK(hr == S_OK && desktop != NULL, "SHGetDesktopFolder hr=0x%08lx", (unsigned long)hr);
    HMODULE sh32 = GetModuleHandleW(L"shell32.dll");
    get_name_t pSHGetNameFromIDList = sh32 ? (get_name_t)GetProcAddress(sh32, "SHGetNameFromIDList") : NULL;
    CHECK(pSHGetNameFromIDList != NULL, "SHGetNameFromIDList export");

    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    FsBindData fsbd;
    memset(&fsbd, 0, sizeof fsbd);
    fsbd.lpVtbl = &kFsBindDataVtbl;
    fsbd.refs = 1;
    fsbd.fd.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    if (bc) {
        hr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"File System Bind Data", (IUnknown *)&fsbd);
        CHECK(hr == S_OK, "RegisterObjectParam hr=0x%08lx", (unsigned long)hr);
    }

    if (desktop && bc && pSHGetNameFromIDList) {
        /* 1. >8192-char UNC path: \\srv\sh + 60 * 150-char segments (~9068 chars) */
        size_t segs = 60, seglen = 150;
        size_t cap = 16 + segs * (seglen + 1) + 1;
        WCHAR *long_unc = (WCHAR *)malloc(cap * sizeof(WCHAR));
        WCHAR *long_drv = (WCHAR *)malloc(cap * sizeof(WCHAR));
        CHECK(long_unc && long_drv, "malloc long paths");
        if (long_unc && long_drv) {
            WCHAR *p = long_unc;
            memcpy(p, L"\\\\srv\\sh", 8 * sizeof(WCHAR));
            p += 8;
            WCHAR *q = long_drv;
            memcpy(q, L"C:", 2 * sizeof(WCHAR));
            q += 2;
            for (size_t i = 0; i < segs; i++) {
                WCHAR ch = (WCHAR)(L'a' + (i % 26));
                *p++ = L'\\';
                *q++ = L'\\';
                for (size_t j = 0; j < seglen; j++) { *p++ = ch; *q++ = ch; }
            }
            *p = 0;
            *q = 0;
            size_t ulen = (size_t)(p - long_unc), dlen = (size_t)(q - long_drv);
            CHECK(ulen > 0x2000u && dlen > 0x2000u, "paths must exceed 0x2000 (unc=%zu drv=%zu)", ulen, dlen);

            LPITEMIDLIST pidl = NULL;
            hr = IShellFolder_ParseDisplayName(desktop, NULL, bc, long_unc, NULL, &pidl, NULL);
            CHECK(hr == S_OK && pidl != NULL, "ParseDisplayName >8192 UNC hr=0x%08lx", (unsigned long)hr);
            if (pidl) {
                PWSTR got = NULL;
                hr = pSHGetNameFromIDList(pidl, 0x80058000u /* SIGDN_FILESYSPATH */, &got);
                CHECK(hr == S_OK && got && wcscmp(got, long_unc) == 0, "UNC round-trip mismatch");
                if (got) CoTaskMemFree(got);
                CoTaskMemFree(pidl);
            }

            pidl = NULL;
            hr = IShellFolder_ParseDisplayName(desktop, NULL, bc, long_drv, NULL, &pidl, NULL);
            CHECK(hr == S_OK && pidl != NULL, "ParseDisplayName >8192 drive hr=0x%08lx", (unsigned long)hr);
            if (pidl) {
                PWSTR got = NULL;
                hr = pSHGetNameFromIDList(pidl, 0x80058000u /* SIGDN_FILESYSPATH */, &got);
                CHECK(hr == S_OK && got && wcscmp(got, long_drv) == 0, "drive round-trip mismatch");
                if (got) CoTaskMemFree(got);
                CoTaskMemFree(pidl);
            }
        }
        free(long_unc);
        free(long_drv);

        /* 2. Genuine 16-bit 0xFFFF wire limit rejection: 32758-char UNC share */
        size_t huge_len = 32754;
        WCHAR *huge_unc = (WCHAR *)malloc((huge_len + 16) * sizeof(WCHAR));
        if (huge_unc) {
            WCHAR *r = huge_unc;
            *r++ = L'\\'; *r++ = L'\\'; *r++ = L's'; *r++ = L'\\';
            for (size_t i = 0; i < huge_len; i++) *r++ = L'x';
            *r = 0;
            LPITEMIDLIST pidl = (LPITEMIDLIST)(UINT_PTR)0xdead;
            hr = IShellFolder_ParseDisplayName(desktop, NULL, bc, huge_unc, NULL, &pidl, NULL);
            CHECK(FAILED(hr) && pidl == NULL, "ParseDisplayName >0xFFFF wire must fail (hr=0x%08lx)", (unsigned long)hr);
            free(huge_unc);
        }
    }

    if (bc) {
        IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"File System Bind Data");
        IBindCtx_Release(bc);
    }
    if (desktop) IShellFolder_Release(desktop);
    CoUninitialize();
}

int main(void)
{
    test_gdi_text_scaling();
    test_file_lock_ranges_and_cancel();
    test_shell32_parse_long_path();
    if (g_fails) {
        fprintf(stderr, "TEST_P3_GDITEXT_FLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_GDITEXT_FLK_1440 OK\n");
    return 0;
}
