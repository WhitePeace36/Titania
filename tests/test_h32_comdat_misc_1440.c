/* Bug Hunt 32 COMDAT + Long-Path/Caps + WoW64 TEB64 + VM regression tests:
 *  1. H32-AV-05: DirectWrite TextLayout COMDAT-free probe/poke fault recovery
 *  2. H32-SC-09: GdipMeasureCharacterRanges & GdipAddPathString > (1 << 20) chars (n and n == -1)
 *  3. H32-SC-10: Long >1024-WCHAR paths in SHFileOperationW (full/verbatim_changes/cwd),
 *                StgCreateDocfile/StgOpenStorage (full_path & temp path), and shell32 #653 PathProcessCommand
 *  4. H32-ABI-03: WoW64 TEB64.SameTebFlags TEB_STF_IN_DEBUG_PRINT mirror during DbgPrintEx
 *  5. LONG-5: DiscardVirtualMemory off-lock madvise (1 MiB, 5 MiB, MEM_WRITE_WATCH latch+rearm, concurrency)
 *  6. H32-PERF-12: FlushProcessWriteBuffers zero-spill fast path + XMM6-15 preservation
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Helper: recursively create a >1100-WCHAR directory tree under %TEMP% ---- */
static BOOL make_long_dir(WCHAR *out, size_t out_cap, WCHAR *root_out, size_t root_cap)
{
    WCHAR tmp[512];
    DWORD n = GetTempPathW(512, tmp);
    if (!n || n >= 512) return FALSE;
    while (n > 0 && (tmp[n - 1] == L'\\' || tmp[n - 1] == L'/')) tmp[--n] = 0;

    WCHAR root[600];
    _snwprintf(root, 600, L"%ls\\tt_h32_%lu", tmp, (unsigned long)GetCurrentProcessId());
    if (wcslen(root) + 1 > root_cap) return FALSE;
    wcscpy(root_out, root);

    WCHAR cur[2048];
    _snwprintf(cur, 2048, L"\\\\?\\%ls", root);
    if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;

    const WCHAR *seg = L"\\seg_0123456789abcdef_0123456789abcdef_0123456789abcdef";
    for (int i = 0; i < 22; i++) {
        if (wcslen(cur) + wcslen(seg) + 1 >= 2048) break;
        wcscat(cur, seg);
        if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;
    }
    /* Return plain path (without \\?\) since Titania has long paths enabled (RH-2) */
    const WCHAR *plain = cur + 4;
    if (wcslen(plain) < 1100 || wcslen(plain) + 1 > out_cap) return FALSE;
    wcscpy(out, plain);
    return TRUE;
}

static void rm_tree_w(const WCHAR *path)
{
    size_t plen = wcslen(path);
    WCHAR *pat = (WCHAR *)malloc((plen + 16) * sizeof(WCHAR));
    if (!pat) return;
    if (wcsncmp(path, L"\\\\?\\", 4) == 0) swprintf(pat, plen + 16, L"%ls\\*", path);
    else swprintf(pat, plen + 16, L"\\\\?\\%ls\\*", path);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            size_t clen = plen + wcslen(fd.cFileName) + 16;
            WCHAR *child = (WCHAR *)malloc(clen * sizeof(WCHAR));
            if (!child) continue;
            if (wcsncmp(path, L"\\\\?\\", 4) == 0) swprintf(child, clen, L"%ls\\%ls", path, fd.cFileName);
            else swprintf(child, clen, L"\\\\?\\%ls\\%ls", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_w(child);
            else DeleteFileW(child);
            free(child);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (wcsncmp(path, L"\\\\?\\", 4) == 0) RemoveDirectoryW(path);
    else {
        swprintf(pat, plen + 16, L"\\\\?\\%ls", path);
        RemoveDirectoryW(pat);
    }
    free(pat);
}

/* ---- 1. H32-AV-05: DWrite TextLayout poke fault safety ---- */
static void test_dwrite_layout_poke(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll) failed");
    if (!hdw) return;
    typedef HRESULT (WINAPI *DWriteCreateFactory_fn)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    DWriteCreateFactory_fn pCreate = (DWriteCreateFactory_fn)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory) failed");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         16.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat hr=0x%lx", (unsigned long)hr);

    IDWriteTextLayout *lay = NULL;
    if (fmt) {
        hr = IDWriteFactory_CreateTextLayout(fac, L"Hello COMDAT", 12, fmt, 200.0f, 100.0f, &lay);
        CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout hr=0x%lx", (unsigned long)hr);
    }

    if (lay) {
        DWRITE_TEXT_METRICS tm;
        memset(&tm, 0, sizeof(tm));
        hr = IDWriteTextLayout_GetMetrics(lay, &tm);
        CHECK(SUCCEEDED(hr) && tm.lineCount >= 1, "GetMetrics hr=0x%lx lines=%u", (unsigned long)hr, (unsigned)tm.lineCount);

        void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
        if (noacc) {
            hr = IDWriteTextLayout_GetMetrics(lay, (DWRITE_TEXT_METRICS *)noacc);
            CHECK(hr == E_INVALIDARG, "GetMetrics(NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
            BOOL tr = FALSE, in = FALSE;
            DWRITE_HIT_TEST_METRICS hm;
            hr = IDWriteTextLayout_HitTestPoint(lay, 5.0f, 5.0f, (BOOL *)noacc, &in, &hm);
            CHECK(hr == E_INVALIDARG, "HitTestPoint(NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
            (void)tr;
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        IDWriteTextLayout_Release(lay);
    }
    if (fmt) IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(fac);
}

/* ---- 2. H32-SC-09: GDI+ > (1 << 20) chars in GdipMeasureCharacterRanges & GdipAddPathString ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef struct { int First, Length; } GpCharRange_;

static void test_gdiplus_uncapped(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!hgp) return;

    typedef int (WINAPI *Startup_fn)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *Shutdown_fn)(ULONG_PTR);
    typedef int (WINAPI *CreateBitmap_fn)(int, int, int, int, void *, void **);
    typedef int (WINAPI *GetImageGraphics_fn)(void *, void **);
    typedef int (WINAPI *CreateFontFamily_fn)(const WCHAR *, void *, void **);
    typedef int (WINAPI *CreateFont_fn)(const void *, float, int, int, void **);
    typedef int (WINAPI *CreateStrFmt_fn)(int, LANGID, void **);
    typedef int (WINAPI *SetRanges_fn)(void *, int, const GpCharRange_ *);
    typedef int (WINAPI *CreateRegion_fn)(void **);
    typedef int (WINAPI *MeasureRanges_fn)(void *, const WCHAR *, int, const void *, const GpRectF_ *, const void *, int, void **);
    typedef int (WINAPI *CreatePath_fn)(int, void **);
    typedef int (WINAPI *AddPathString_fn)(void *, const WCHAR *, int, const void *, int, float, const GpRectF_ *, const void *);
    typedef int (WINAPI *DeleteObj_fn)(void *);

    Startup_fn pStartup = (Startup_fn)GetProcAddress(hgp, "GdiplusStartup");
    Shutdown_fn pShutdown = (Shutdown_fn)GetProcAddress(hgp, "GdiplusShutdown");
    CreateBitmap_fn pCreateBmp = (CreateBitmap_fn)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    GetImageGraphics_fn pGetGfx = (GetImageGraphics_fn)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    CreateFontFamily_fn pCreateFam = (CreateFontFamily_fn)GetProcAddress(hgp, "GdipCreateFontFamilyFromName");
    CreateFont_fn pCreateFont = (CreateFont_fn)GetProcAddress(hgp, "GdipCreateFont");
    CreateStrFmt_fn pCreateFmt = (CreateStrFmt_fn)GetProcAddress(hgp, "GdipCreateStringFormat");
    SetRanges_fn pSetRanges = (SetRanges_fn)GetProcAddress(hgp, "GdipSetStringFormatMeasurableCharacterRanges");
    CreateRegion_fn pCreateRgn = (CreateRegion_fn)GetProcAddress(hgp, "GdipCreateRegion");
    MeasureRanges_fn pMeasure = (MeasureRanges_fn)GetProcAddress(hgp, "GdipMeasureCharacterRanges");
    CreatePath_fn pCreatePath = (CreatePath_fn)GetProcAddress(hgp, "GdipCreatePath");
    AddPathString_fn pAddPathStr = (AddPathString_fn)GetProcAddress(hgp, "GdipAddPathString");
    DeleteObj_fn pDelGfx = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeleteGraphics");
    DeleteObj_fn pDisposeImg = (DeleteObj_fn)GetProcAddress(hgp, "GdipDisposeImage");
    DeleteObj_fn pDelFont = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeleteFont");
    DeleteObj_fn pDelFam = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeleteFontFamily");
    DeleteObj_fn pDelFmt = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeleteStringFormat");
    DeleteObj_fn pDelRgn = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeleteRegion");
    DeleteObj_fn pDelPath = (DeleteObj_fn)GetProcAddress(hgp, "GdipDeletePath");

    CHECK(pStartup && pMeasure && pAddPathStr, "Missing gdiplus exports");
    if (!pStartup || !pMeasure || !pAddPathStr) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    void *bmp = NULL, *gfx = NULL, *fam = NULL, *font = NULL, *fmt = NULL, *rgn = NULL, *path = NULL;
    pCreateBmp(64, 64, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp);
    if (bmp) pGetGfx(bmp, &gfx);
    if (pCreateFam(L"Arial", NULL, &fam) != 0) {
        typedef int (WINAPI *Generic_fn)(void **);
        Generic_fn pGen = (Generic_fn)GetProcAddress(hgp, "GdipGetGenericFontFamilySansSerif");
        if (pGen) pGen(&fam);
    }
    if (fam) pCreateFont(fam, 12.0f, 0, 2 /* UnitPixel */, &font);
    pCreateFmt(0x1000 /* NoWrap */, 0, &fmt);
    pCreateRgn(&rgn);
    pCreatePath(0, &path);

    CHECK(gfx && fam && font && fmt && rgn && path, "GDI+ object setup failed");
    if (gfx && fam && font && fmt && rgn && path) {
        GpCharRange_ cr = { 0, 5 };
        CHECK(pSetRanges(fmt, 1, &cr) == 0, "SetRanges failed");

        const int big_n = (1 << 20) + 64;
        WCHAR *big = (WCHAR *)VirtualAlloc(NULL, (size_t)(big_n + 1) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc big string failed");
        if (big) {
            for (int i = 0; i < big_n; i++) big[i] = L' ';
            big[big_n] = 0;

            /* Fast path in GdipMeasureCharacterRanges (0x0 rect -> still runs full string validation + range check) */
            GpRectF_ zrect = { 0.0f, 0.0f, 0.0f, 0.0f };
            void *rgns[1] = { rgn };
            int st = pMeasure(gfx, big, big_n, font, &zrect, fmt, 1, rgns);
            CHECK(st == 0, "GdipMeasureCharacterRanges(n=%d) expected Ok got %d", big_n, st);

            st = pMeasure(gfx, big, -1, font, &zrect, fmt, 1, rgns);
            CHECK(st == 0, "GdipMeasureCharacterRanges(n=-1, len=%d) expected Ok got %d", big_n, st);

            st = pMeasure(gfx, big, -2, font, &zrect, fmt, 1, rgns);
            CHECK(st == 2 /* InvalidParameter */, "GdipMeasureCharacterRanges(n=-2) expected 2 got %d", st);

            /* GdipAddPathString with em=0 still validates s and n, then test with em=12 on spaces too */
            GpRectF_ rect = { 0.0f, 0.0f, 100.0f, 50.0f };
            st = pAddPathStr(path, big, big_n, fam, 0, 0.0f, &rect, fmt);
            CHECK(st == 0, "GdipAddPathString(n=%d, em=0) expected Ok got %d", big_n, st);

            st = pAddPathStr(path, big, -1, fam, 0, 0.0f, &rect, fmt);
            CHECK(st == 0, "GdipAddPathString(n=-1, len=%d, em=0) expected Ok got %d", big_n, st);

            st = pAddPathStr(path, big, -2, fam, 0, 12.0f, &rect, fmt);
            CHECK(st == 2 /* InvalidParameter */, "GdipAddPathString(n=-2) expected 2 got %d", st);

            VirtualFree(big, 0, MEM_RELEASE);
        }
    }

    if (path) pDelPath(path);
    if (rgn) pDelRgn(rgn);
    if (fmt) pDelFmt(fmt);
    if (font) pDelFont(font);
    if (fam) pDelFam(fam);
    if (gfx) pDelGfx(gfx);
    if (bmp) pDisposeImg(bmp);
    pShutdown(tok);
}

/* ---- 3. H32-SC-10: Long >1024-WCHAR paths (shell_fileop, ole32_storage, PathProcessCommand #653) ---- */
static void test_long_paths(void)
{
    WCHAR longdir[2048], rootdir[600];
    if (!make_long_dir(longdir, 2048, rootdir, 600)) {
        CHECK(0, "make_long_dir failed (err=%lu)", (unsigned long)GetLastError());
        return;
    }
    CHECK(wcslen(longdir) >= 1100, "longdir too short: %u", (unsigned)wcslen(longdir));

    /* 3A. shell_fileop: verbatim_changes & cwd on >1024-WCHAR paths */
    {
        WCHAR tmp[512];
        GetTempPathW(512, tmp);
        while (wcslen(tmp) > 0 && tmp[wcslen(tmp) - 1] == L'\\') tmp[wcslen(tmp) - 1] = 0;
        WCHAR src[600];
        _snwprintf(src, 600, L"%ls\\tt_h32_src_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW short src failed");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "abc", 3, &wr, NULL);
            CloseHandle(hf);
        }

        /* verbatim_changes on \\?\<longdir>\bad. must return ERROR_INVALID_NAME (123) */
        WCHAR from_zz[604];
        memset(from_zz, 0, sizeof(from_zz));
        wcscpy(from_zz, src);

        WCHAR to_zz[2100];
        memset(to_zz, 0, sizeof(to_zz));
        _snwprintf(to_zz, 2096, L"\\\\?\\%ls\\bad.", longdir);

        SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_COPY;
        op.pFrom = from_zz;
        op.pTo = to_zz;
        op.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        int rc = SHFileOperationW(&op);
        CHECK(rc == ERROR_INVALID_NAME, "SHFileOperationW verbatim_changes >1024 expected %d got %d", ERROR_INVALID_NAME, rc);

        /* Copy with empty pTo while CWD is longdir (>1100 chars) */
        WCHAR orig_cwd[1024];
        GetCurrentDirectoryW(1024, orig_cwd);
        WCHAR verb_dir[2100];
        _snwprintf(verb_dir, 2100, L"\\\\?\\%ls", longdir);
        BOOL sc = SetCurrentDirectoryW(verb_dir);
        CHECK(sc, "SetCurrentDirectoryW(longdir) failed err=%lu", (unsigned long)GetLastError());
        if (sc) {
            WCHAR empty_to[4] = { 0, 0, 0, 0 };
            memset(&op, 0, sizeof(op));
            op.wFunc = FO_COPY;
            op.pFrom = from_zz;
            op.pTo = empty_to;
            op.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
            rc = SHFileOperationW(&op);
            CHECK(rc == 0, "SHFileOperationW copy to >1100-char CWD expected 0 got %d", rc);
            WCHAR copied[2100];
            _snwprintf(copied, 2100, L"\\\\?\\%ls\\tt_h32_src_%lu.txt", longdir, (unsigned long)GetCurrentProcessId());
            CHECK(GetFileAttributesW(copied) != INVALID_FILE_ATTRIBUTES, "copied file not found in >1100-char CWD");
            SetCurrentDirectoryW(orig_cwd);
        }
        DeleteFileW(src);
    }

    /* 3B. ole32_storage: full_path & temp dir on >1100-WCHAR paths */
    {
        HMODULE hole = LoadLibraryA("ole32.dll");
        typedef HRESULT (WINAPI *StgCreateDocfile_fn)(const WCHAR *, DWORD, DWORD, IStorage **);
        typedef HRESULT (WINAPI *StgOpenStorage_fn)(const WCHAR *, IStorage *, DWORD, void *, DWORD, IStorage **);
        typedef void (WINAPI *CoTaskMemFree_fn)(void *);
        StgCreateDocfile_fn pCreate = hole ? (StgCreateDocfile_fn)GetProcAddress(hole, "StgCreateDocfile") : NULL;
        StgOpenStorage_fn pOpen = hole ? (StgOpenStorage_fn)GetProcAddress(hole, "StgOpenStorage") : NULL;
        CoTaskMemFree_fn pFree = hole ? (CoTaskMemFree_fn)GetProcAddress(hole, "CoTaskMemFree") : NULL;
        CHECK(pCreate && pOpen && pFree, "Missing ole32 storage exports");
        if (pCreate && pOpen && pFree) {
            WCHAR orig_cwd[1024];
            GetCurrentDirectoryW(1024, orig_cwd);
            WCHAR verb_dir[2100];
            _snwprintf(verb_dir, 2100, L"\\\\?\\%ls", longdir);
            if (SetCurrentDirectoryW(verb_dir)) {
                IStorage *stg = NULL;
                HRESULT hr = pCreate(L"rel_long.stg", STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, &stg);
                CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile(rel in >1100-char CWD) hr=0x%lx", (unsigned long)hr);
                if (stg) {
                    STATSTG st;
                    memset(&st, 0, sizeof(st));
                    hr = IStorage_Stat(stg, &st, STATFLAG_DEFAULT);
                    CHECK(SUCCEEDED(hr) && st.pwcsName && wcslen(st.pwcsName) >= 1100,
                          "IStorage::Stat full_path >1100 failed hr=0x%lx len=%u",
                          (unsigned long)hr, st.pwcsName ? (unsigned)wcslen(st.pwcsName) : 0u);
                    if (st.pwcsName) pFree(st.pwcsName);
                    IStorage_Release(stg);
                }

                /* Also test StgCreateDocfile(NULL, ...) with TMP pointing to >1100-char dir */
                WCHAR old_tmp[1024];
                DWORD old_tmp_n = GetEnvironmentVariableW(L"TMP", old_tmp, 1024);
                SetEnvironmentVariableW(L"TMP", longdir);
                IStorage *tstg = NULL;
                hr = pCreate(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, &tstg);
                CHECK(SUCCEEDED(hr) && tstg != NULL, "StgCreateDocfile(NULL) with >1100-char TMP hr=0x%lx", (unsigned long)hr);
                if (tstg) IStorage_Release(tstg);
                SetEnvironmentVariableW(L"TMP", old_tmp_n ? old_tmp : NULL);

                SetCurrentDirectoryW(orig_cwd);
            }
        }
    }

    /* 3C. ordinals_win26100: shell32 #653 PathProcessCommand on >1100-WCHAR paths */
    {
        HMODULE hsh = LoadLibraryA("shell32.dll");
        typedef LONG (WINAPI *PathProcessCommand_fn)(const WCHAR *, WCHAR *, int, DWORD);
        PathProcessCommand_fn pPPC = hsh ? (PathProcessCommand_fn)GetProcAddress(hsh, (LPCSTR)(uintptr_t)653) : NULL;
        CHECK(pPPC != NULL, "GetProcAddress(shell32 #653 PathProcessCommand) failed");
        if (pPPC) {
            WCHAR exe_verb[2100], exe_plain[2100], exe_noext[2100];
            _snwprintf(exe_plain, 2100, L"%ls\\mytool_h32.exe", longdir);
            _snwprintf(exe_noext, 2100, L"%ls\\mytool_h32", longdir);
            _snwprintf(exe_verb, 2100, L"\\\\?\\%ls", exe_plain);
            HANDLE hf = CreateFileW(exe_verb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW long exe failed err=%lu", (unsigned long)GetLastError());
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "MZ", 2, &wr, NULL);
                CloseHandle(hf);

                /* Quoted >1100-char path + args (PPCF_ADDARGUMENTS = 3) */
                WCHAR cmd[2200], out[2200];
                _snwprintf(cmd, 2200, L"\"%ls\" --flag", exe_plain);
                LONG n = pPPC(cmd, out, 2200, 3);
                CHECK(n > 1100 && wcsstr(out, L"mytool_h32.exe --flag") != NULL,
                      "PathProcessCommand quoted >1100 failed n=%ld", (long)n);

                /* Unquoted >1100-char path without .exe */
                n = pPPC(exe_noext, out, 2200, 0);
                CHECK(n > 1100 && _wcsicmp(out, exe_plain) == 0,
                      "PathProcessCommand unquoted no-ext >1100 failed n=%ld", (long)n);

                /* Relative name found along PATH containing >1100-char dir */
                WCHAR old_path[4096];
                DWORD opn = GetEnvironmentVariableW(L"PATH", old_path, 4096);
                WCHAR new_path[6400];
                if (opn && opn < 4096) _snwprintf(new_path, 6400, L"%ls;%ls", longdir, old_path);
                else _snwprintf(new_path, 6400, L"%ls", longdir);
                SetEnvironmentVariableW(L"PATH", new_path);

                n = pPPC(L"mytool_h32 --ok", out, 2200, 3);
                CHECK(n > 1100 && wcsstr(out, L"mytool_h32.exe --ok") != NULL,
                      "PathProcessCommand PATH >1100 failed n=%ld", (long)n);

                SetEnvironmentVariableW(L"PATH", opn ? old_path : NULL);
            }
        }
    }

    rm_tree_w(rootdir);
}

/* ---- 4. H32-ABI-03: WoW64 TEB64.SameTebFlags TEB_STF_IN_DEBUG_PRINT mirror ---- */
static volatile int g_veh_hit = 0;
static volatile uint16_t g_veh_stf32 = 0;
static volatile uint16_t g_veh_stf64 = 0;

static uint16_t read_teb_stf(void)
{
    const uint8_t *teb = (const uint8_t *)NtCurrentTeb();
#if defined(__x86_64__)
    return *(const volatile uint16_t *)(teb + 0x17EE);
#else
    return *(const volatile uint16_t *)(teb + 0x0FCA);
#endif
}

#if defined(__i386__)
static uint16_t read_teb64_stf(void)
{
    const uint8_t *teb32 = (const uint8_t *)NtCurrentTeb();
    const uint8_t *teb64 = teb32 - 0x2000;
    return *(const volatile uint16_t *)(teb64 + 0x17EE);
}
#endif

static LONG CALLBACK dbgprint_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0x40010006u) {
        g_veh_hit++;
        g_veh_stf32 = read_teb_stf();
#if defined(__i386__)
        g_veh_stf64 = read_teb64_stf();
#endif
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_teb64_dbgprint_flag(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *SetFilt_fn)(ULONG, ULONG, BOOLEAN);
    typedef ULONG (__cdecl *DbgPrintEx_fn)(ULONG, ULONG, const char *, ...);
    SetFilt_fn pSetFilt = hnt ? (SetFilt_fn)GetProcAddress(hnt, "NtSetDebugFilterState") : NULL;
    DbgPrintEx_fn pDbgEx = hnt ? (DbgPrintEx_fn)GetProcAddress(hnt, "DbgPrintEx") : NULL;
    CHECK(pSetFilt && pDbgEx, "Missing NtSetDebugFilterState / DbgPrintEx");
    if (!pSetFilt || !pDbgEx) return;

    pSetFilt(0, 3, TRUE);
    PVOID veh = AddVectoredExceptionHandler(1, dbgprint_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    g_veh_hit = 0;
    g_veh_stf32 = 0;
    g_veh_stf64 = 0;
    pDbgEx(0, 3, "h32-teb64-mirror-test\n");

    if (veh) RemoveVectoredExceptionHandler(veh);
    pSetFilt(0, 3, FALSE);

    CHECK(g_veh_hit >= 1, "DBG_PRINTEXCEPTION_C VEH did not fire");
    CHECK((g_veh_stf32 & 0x0002u) != 0, "TEB.SameTebFlags InDbgPrint not set inside VEH (0x%04x)", g_veh_stf32);
    CHECK((read_teb_stf() & 0x0002u) == 0, "TEB.SameTebFlags InDbgPrint still set after DbgPrintEx");
#if defined(__i386__)
    CHECK((g_veh_stf64 & 0x0002u) != 0, "WoW64 TEB64.SameTebFlags InDbgPrint not set inside VEH (0x%04x)", g_veh_stf64);
    CHECK((read_teb64_stf() & 0x0002u) == 0, "WoW64 TEB64.SameTebFlags InDbgPrint still set after DbgPrintEx");
#endif
}

/* ---- 5. LONG-5: DiscardVirtualMemory off-lock + write-watch + concurrency ---- */
struct vm_stress_ctx {
    void *target;
    SIZE_T size;
    volatile LONG stop;
    volatile LONG errs;
};

static DWORD WINAPI vm_query_worker(LPVOID arg)
{
    struct vm_stress_ctx *ctx = (struct vm_stress_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(ctx->target, &mbi, sizeof(mbi))) InterlockedIncrement(&ctx->errs);
        void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) { InterlockedIncrement(&ctx->errs); continue; }
        DWORD oldp = 0;
        if (!VirtualProtect(p, 65536, PAGE_READONLY, &oldp)) InterlockedIncrement(&ctx->errs);
        if (!VirtualFree(p, 0, MEM_RELEASE)) InterlockedIncrement(&ctx->errs);
    }
    return 0;
}

static void test_discard_vm_and_fpwb(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *DiscardVM_fn)(PVOID, SIZE_T);
    typedef void (WINAPI *FlushPWB_fn)(void);
    DiscardVM_fn pDiscard = hk32 ? (DiscardVM_fn)GetProcAddress(hk32, "DiscardVirtualMemory") : NULL;
    FlushPWB_fn pFlush = hk32 ? (FlushPWB_fn)GetProcAddress(hk32, "FlushProcessWriteBuffers") : NULL;
    CHECK(pDiscard && pFlush, "Missing DiscardVirtualMemory / FlushProcessWriteBuffers");
    if (!pDiscard || !pFlush) return;

    /* 1 MiB (>= 64 KiB VM_OFFLOCK_MIN) */
    {
        SIZE_T sz = 1024 * 1024;
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc 1 MiB failed");
        if (p) {
            memset(p, 0xA5, sz);
            DWORD r = pDiscard(p, sz);
            CHECK(r == ERROR_SUCCESS, "DiscardVirtualMemory 1 MiB failed: %lu", (unsigned long)r);
            CHECK(p[0] == 0 && p[sz / 2] == 0 && p[sz - 1] == 0, "1 MiB pages not zeroed after discard");
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* 5 MiB (>= 4 MiB away.LARGE) */
    {
        SIZE_T sz = 5 * 1024 * 1024;
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc 5 MiB failed");
        if (p) {
            for (SIZE_T o = 0; o < sz; o += 4096) p[o] = 0x5A;
            DWORD r = pDiscard(p, sz);
            CHECK(r == ERROR_SUCCESS, "DiscardVirtualMemory 5 MiB failed: %lu", (unsigned long)r);
            CHECK(p[0] == 0 && p[sz - 4096] == 0, "5 MiB pages not zeroed after discard");
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* 256 KiB MEM_WRITE_WATCH: dirty pages latched before discard, WP rearmed after discard */
    {
        SIZE_T sz = 256 * 1024;
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc MEM_WRITE_WATCH failed");
        if (p) {
            ResetWriteWatch(p, sz);
            p[0] = 1;
            p[16 * 4096] = 2;
            DWORD r = pDiscard(p, sz);
            CHECK(r == ERROR_SUCCESS, "DiscardVirtualMemory(WRITE_WATCH) failed: %lu", (unsigned long)r);
            CHECK(p[0] == 0 && p[16 * 4096] == 0, "WRITE_WATCH pages not zeroed after discard");

            void *addrs[64];
            ULONG_PTR cnt = 64;
            DWORD gran = 0;
            UINT gw = GetWriteWatch(0, p, sz, addrs, &cnt, &gran);
            CHECK(gw == 0 && cnt >= 2, "GetWriteWatch after discard lost dirty pages: gw=%u cnt=%lu", gw, (unsigned long)cnt);

            ResetWriteWatch(p, sz);
            p[8 * 4096] = 3;
            cnt = 64;
            gw = GetWriteWatch(0, p, sz, addrs, &cnt, &gran);
            CHECK(gw == 0 && cnt == 1 && addrs[0] == (void *)(p + 8 * 4096),
                  "GetWriteWatch after rearm failed: gw=%u cnt=%lu", gw, (unsigned long)cnt);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* Concurrency stress: DiscardVirtualMemory off-lock vs concurrent VM ops */
    {
        SIZE_T sz = 512 * 1024;
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc stress failed");
        if (p) {
            struct vm_stress_ctx ctx = { p, sz, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, vm_query_worker, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread failed");
            for (int i = 0; i < 64; i++) {
                p[(i * 4096) % sz] = (uint8_t)(i + 1);
                DWORD r = pDiscard(p, sz);
                if (r != ERROR_SUCCESS) InterlockedIncrement(&ctx.errs);
            }
            InterlockedExchange(&ctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(ctx.errs == 0, "VM concurrency stress errors=%ld", (long)ctx.errs);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* H32-PERF-12: FlushProcessWriteBuffers repeated calls + x64 XMM6-15 preservation */
    pFlush();
    for (int i = 0; i < 200; i++) pFlush();
#if defined(__x86_64__)
    {
        alignas(16) uint64_t want[20];
        alignas(16) uint64_t got[20];
        for (int i = 0; i < 20; i++) want[i] = 0x1122334455667700ULL + (uint64_t)i;
        memset(got, 0, sizeof(got));
        __asm__ volatile(
            "movdqa   0(%[w]), %%xmm6\n\t"
            "movdqa  16(%[w]), %%xmm7\n\t"
            "movdqa  32(%[w]), %%xmm8\n\t"
            "movdqa  48(%[w]), %%xmm9\n\t"
            "movdqa  64(%[w]), %%xmm10\n\t"
            "movdqa  80(%[w]), %%xmm11\n\t"
            "movdqa  96(%[w]), %%xmm12\n\t"
            "movdqa 112(%[w]), %%xmm13\n\t"
            "movdqa 128(%[w]), %%xmm14\n\t"
            "movdqa 144(%[w]), %%xmm15\n\t"
            "subq $40, %%rsp\n\t"
            "call *%[fn]\n\t"
            "addq $40, %%rsp\n\t"
            "movdqa %%xmm6,    0(%[g])\n\t"
            "movdqa %%xmm7,   16(%[g])\n\t"
            "movdqa %%xmm8,   32(%[g])\n\t"
            "movdqa %%xmm9,   48(%[g])\n\t"
            "movdqa %%xmm10,  64(%[g])\n\t"
            "movdqa %%xmm11,  80(%[g])\n\t"
            "movdqa %%xmm12,  96(%[g])\n\t"
            "movdqa %%xmm13, 112(%[g])\n\t"
            "movdqa %%xmm14, 128(%[g])\n\t"
            "movdqa %%xmm15, 144(%[g])\n\t"
            :
            : [w] "r"(want), [g] "r"(got), [fn] "r"(pFlush)
            : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
              "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
              "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
              "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc");
        CHECK(memcmp(want, got, sizeof(want)) == 0, "FlushProcessWriteBuffers clobbered XMM6-15");
    }
#endif
}

int main(void)
{
    test_dwrite_layout_poke();
    test_gdiplus_uncapped();
    test_long_paths();
    test_teb64_dbgprint_flag();
    test_discard_vm_and_fpwb();
    if (g_fail) {
        fprintf(stderr, "TEST_H32_COMDAT_MISC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_COMDAT_MISC_1440 OK\n");
    return 0;
}
